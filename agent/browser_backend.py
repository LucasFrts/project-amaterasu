"""The browser abstraction (SP4 §3). ALL co-pilot logic talks to BrowserBackend,
never to chrome-devtools-mcp directly, so the backend is swappable — this is
now exercised for real: LightpandaBackend (below) is the default driver
returned by get_browser_backend(), with CDPBackend as the quota-exhausted/
connect-failure fallback."""
from __future__ import annotations

import re
import time
from typing import Protocol

from amaterasu.agent import browser as B

_NET_PAGE_SIZE = 200

# DOM-XSS oracle render-settle: a client-rendered SPA inserts the payload into the
# DOM *asynchronously* after the navigation resolves, so a single read-back right
# after navigate() races the framework's render and misses an onerror/onload that
# fires a moment later (measured live on juice-shop: a cold full-load confirmed, but
# every subsequent warm hash-route nav read the global BEFORE Angular re-rendered ->
# false 0). The oracle therefore polls the execution side-effect for a short bounded
# window instead of reading once. This NEVER weakens the FP guard: it only ever
# confirms on a real side-effect (global token / fired dialog), and a payload that
# never executes simply polls out and returns False after the budget.
DOM_ORACLE_SETTLE_S = 6.0
DOM_ORACLE_STEP_S = 0.5
# One-time per-origin SPA bootstrap before the FIRST probe on that origin: load
# the app root so its JS (and any client transport it opens, e.g. a websocket /
# socket.io channel a client-side XSS solve or a victim path rides on) is live by
# the time the payload-carrying URL renders. A cold single-nav straight to the
# payload URL loses an emit that fires before the transport connects (measured
# live against a hash-router SPA: cold nav never solved; bootstrap-first solved).
# Generic — just warms the app; no target-specific knowledge.
DOM_ORACLE_BOOTSTRAP_S = 4.0

# Per-call timeout for the DOM-oracle's own chrome-devtools-mcp session. A loopback
# DOM navigate/evaluate answers in <5s; the crawl's 180s cap (CRAWL_TIMEOUT_S) is for
# a slow real-internet crawl, and on a WEDGED chrome (e.g. a payload dialog that
# chrome-devtools-mcp does not auto-dismiss blocks the follow-up evaluate) that 180s
# per call x 24 dom-sink candidates x the payload battery is the 2026-11-29 ~2.4h
# slow-grind. A short cap makes each wedged call fail fast; DomOracleGuard then latches.
DOM_ORACLE_CALL_TIMEOUT_S = 25.0
# Consecutive backend-error (None) results that latch the oracle dead. A real
# non-executing candidate returns a {global_set:False} dict (not None), so only a run
# of Nones — navigate/evaluate timeouts from a wedged backend — trips this.
DOM_ORACLE_DEAD_STREAK = 3


class DomOracleGuard:
    """Latches a DOM oracle 'dead' after `dead_streak` consecutive backend-error
    (None) results, so a wedged/slow chrome stops the hunt from grinding every
    candidate x the payload battery at the per-call timeout. `make_dom_oracle`'s
    `_fn` returns None ONLY on a backend error (navigate/evaluate raised or the page
    was never read); a real non-executing payload returns a dict, so consecutive
    Nones specifically mean the backend died — not that a candidate was clean."""

    def __init__(self, dead_streak: int = DOM_ORACLE_DEAD_STREAK):
        self.dead_streak = dead_streak
        self._streak = 0
        self.dead = False

    def record(self, res):
        if res is None:
            self._streak += 1
            if self._streak >= self.dead_streak:
                self.dead = True
        else:
            self._streak = 0
        return res

# A chrome-devtools-mcp tool response surfaces an OPEN JavaScript dialog (the MCP
# server does NOT auto-dismiss alert()/confirm()/prompt()/beforeunload — it leaves
# it open and tells the caller to use handle_dialog). These two shapes cover the
# notice: a line typed `alert: <message>` (the dialog-type header), or the prose
# "open dialog" / "dialog is open" marker. Deliberately specific so ordinary page
# text mentioning the word "dialog" (e.g. an ARIA role in a snapshot) never trips it.
_DIALOG_TYPE_RE = re.compile(
    r"^\s*(?:#+\s*)?(?:alert|confirm|prompt|beforeunload)\b\s*[:\-]\s*(.*)$", re.I)
_DIALOG_OPEN_RE = re.compile(r"(open dialog|dialog is open|a dialog is open)", re.I)


def _parse_dialog_notice(text: str) -> str | None:
    """Return the message of an open JS dialog reported in a chrome-devtools-mcp
    tool response, or None if the response reports no open dialog. The message may
    be the empty string (a bare `alert()` / an unlabelled notice) — that is still a
    FIRED dialog, distinct from None (no dialog). Never raises."""
    if not text:
        return None
    msg = None
    saw = bool(_DIALOG_OPEN_RE.search(text))
    for line in text.splitlines():
        m = _DIALOG_TYPE_RE.match(line)
        if m:
            saw = True
            msg = (m.group(1) or "").strip().strip('"').strip("'")
            break
    if not saw:
        return None
    return msg if msg is not None else ""


class BrowserBackend(Protocol):
    # read-only observation (always available)
    def observe_network(self, since=None) -> list[dict]: ...   # [{reqid,method,url,status}]
    def get_request(self, ref) -> dict: ...                    # {url, headers}
    def snapshot_dom(self) -> str: ...                         # a11y/DOM tree text
    def current_url(self) -> str: ...                          # the page's ACTUAL current URL
    # driving (Slice 2 — only while the caller holds the control lock)
    def navigate(self, url: str) -> None: ...
    def click(self, uid: str) -> None: ...
    def fill(self, uid: str, value: str) -> None: ...   # narrow text-input only, never evaluate
    def evaluate(self, script: str) -> str: ...
    def set_cookies(self, cookies: dict, domain: str) -> int: ...  # inject identity into the jar
    # lifecycle
    def close(self) -> None: ...


class TrafficSource(Protocol):
    """The read-only traffic half of a backend (SP4 §4). CDPBackend and
    AgentBrowserBackend already satisfy it; BurpBackend implements ONLY this (Burp is
    a traffic source, not a driver). Lets the co-pilot merge several sources."""
    def observe_network(self, since=None) -> list[dict]: ...   # [{reqid,method,url,status}]
    def get_request(self, ref) -> dict: ...                    # {url, headers}


class CDPBackend:
    """chrome-devtools-mcp implementation over a LiveBrowser-like `.call(tool,args)`.

    `captures_request_body`: get_request() returns the request BODY (the
    chrome-devtools `get_network_request` tool exposes it). LightpandaBackend /
    AgentBrowserBackend do not -- callers that need bodies (explore_bot's IIV
    capture) key off this flag to tell a body-blind backend from a capable one."""

    captures_request_body = True

    def __init__(self, live):
        self._live = live
        # Last auto-dismissed JS dialog, consumed by pop_dialog(): {"message": str}
        # or None. chrome-devtools-mcp does NOT auto-dismiss dialogs; an open one
        # blocks every follow-up tool call until the MCP timeout. navigate/evaluate
        # detect the notice, record it (a fired dialog IS an XSS execution side-
        # effect — see make_dom_oracle's dialog_fired channel) and dismiss it.
        self._dialog = None

    # ── read-only (exercised in Slice 1) ──────────────────────────────────────
    def observe_network(self, since=None) -> list[dict]:
        txt = self._live.call("list_network_requests", {"pageSize": _NET_PAGE_SIZE})
        return B.parse_network_rows(txt)

    def get_request(self, ref) -> dict:
        return B.parse_network_request(self._live.call("get_network_request", {"reqid": ref}))

    def snapshot_dom(self) -> str:
        return self._live.call("take_snapshot", {})

    def current_url(self) -> str:
        """The REAL current page URL, queried fresh via take_snapshot — never the
        requested/target URL of the action that ran. This is what the drive_loop
        post-action scope audit keys off (a click's destination is unknowable
        pre-action, and its landed_url is unreliable/unset)."""
        return B.parse_current_url(self._live.call("take_snapshot", {}))

    # ── driving (defined for Slice 2 — NO Slice-1 caller invokes these) ────────
    def navigate(self, url: str) -> None:
        self._guard_dialog(self._live.call("navigate_page", {"url": url}))

    def click(self, uid: str) -> None:
        self._live.call("click", {"uid": uid})

    def fill(self, uid: str, value: str) -> None:
        self._live.call("fill", {"uid": uid, "value": value})

    def evaluate(self, script: str) -> str:
        txt = self._live.call("evaluate_script", {"function": script})
        self._guard_dialog(txt)
        return txt

    def _guard_dialog(self, tool_text) -> None:
        """If a chrome-devtools-mcp tool response reports an OPEN JS dialog, record
        it (for the DOM-XSS oracle's dialog_fired channel) and DISMISS it via the
        handle_dialog tool so it stops blocking the next call. Without this an
        alert()/confirm() payload wedges the whole chrome MCP session until the
        per-call timeout (the CDP-level Page.javascriptDialogOpening ->
        Page.handleJavaScriptDialog dance, driven here through the MCP tool seam
        because chrome-devtools-mcp owns the browser and exposes no raw CDP port).
        Best-effort: any parse/dismiss error leaves driving unaffected."""
        try:
            msg = _parse_dialog_notice(tool_text if isinstance(tool_text, str) else "")
        except Exception:
            return
        if msg is None:
            return
        self._dialog = {"message": msg}
        try:
            self._live.call("handle_dialog", {"action": "dismiss"})
        except Exception:
            pass

    def pop_dialog(self):
        """Return and CLEAR the last recorded auto-dismissed dialog
        ({"message": str}) or None. Consuming semantics: a dialog is reported to a
        caller exactly once, so a stale dialog from an earlier navigation can never
        leak into a later probe's verdict."""
        d, self._dialog = self._dialog, None
        return d

    def set_cookies(self, cookies: dict, domain: str) -> int:
        # chrome-devtools-mcp lazy-launches Chrome with no standalone CDP port here,
        # so out-of-band Storage.setCookies isn't reachable — no-op (agent-browser is
        # the default transport). The post-nav scope audit is unaffected.
        return 0

    def close(self) -> None:
        # LiveBrowser owns its own lifecycle (context manager); nothing to close here.
        return None


class AgentBrowserBackend:
    """agent-browser implementation of BrowserBackend over an AgentBrowserSession-
    like `.call(name, args) -> text`. current_url() uses agent_browser_get_url
    (cheap) instead of a full snapshot (token goal). Element refs are opaque
    @-tokens passed as the `selector` arg (D2)."""

    def __init__(self, session):
        self._session = session

    @property
    def port(self) -> int:
        # CDP debug port — the browser transport drives raw CDP (navigate + fetch) here.
        return self._session.port

    def observe_network(self, since=None) -> list[dict]:
        # The pinned agent-browser dropped the passive request-list tool
        # (agent_browser_network_requests) — only network_route/_unroute remain — so
        # calling it blocked each observation on AgentBrowserSession's call timeout
        # (CRAWL_TIMEOUT_S) and hung the crawl. Read the page Resource Timing buffer via
        # agent_browser_eval (a tool that exists) instead; fail-open to [] so a future
        # tool rename can never re-hang (consumers already tolerate an empty list).
        try:
            return B.parse_ab_resource_timing(
                self._session.call("agent_browser_eval", {"script": B.AB_RESOURCE_TIMING_JS}))
        except Exception:
            return []

    def get_request(self, ref) -> dict:
        # Resource Timing carries no per-request headers, and the dropped detail tool
        # would block; return the URL best-effort (never a blocking tool call) so the
        # capture path still records the endpoint.
        return {"url": str(ref or ""), "headers": {}}

    def snapshot_dom(self) -> str:
        return self._session.call("agent_browser_snapshot", {})

    def current_url(self) -> str:
        return B.parse_ab_current_url(self._session.call("agent_browser_get_url", {}))

    def navigate(self, url: str) -> None:
        self._session.call("agent_browser_open", {"url": url})

    def click(self, uid: str) -> None:
        self._session.call("agent_browser_click", {"selector": uid})

    def fill(self, uid: str, value: str) -> None:
        self._session.call("agent_browser_fill", {"selector": uid, "value": value})

    def evaluate(self, script: str) -> str:
        return self._session.call("agent_browser_eval", {"script": script})

    def set_cookies(self, cookies: dict, domain: str) -> int:
        # Out-of-band CDP injection over the session's own debug port (agent-browser
        # exposes no per-request cookie tool). Bridges the AuthContext jar so the
        # in-page probe/sweep read logged-in.
        return B.cdp_set_cookies(self._session.port, cookies, domain)

    def close(self) -> None:
        return None


class LightpandaBackend:
    """Lightpanda Cloud implementation of BrowserBackend, driven over raw CDP
    against the cloud wss endpoint (lightpanda_browser.LightpandaSession) —
    same role as CDPBackend/AgentBrowserBackend, just a different transport.
    `close()` reports the session's wall-clock duration to lightpanda_quota so
    the free-tier monthly pool stays tracked across the whole hunt."""

    def __init__(self, session):
        self._session = session

    @classmethod
    def connect(cls, *, token: str = "", region: str = "") -> "LightpandaBackend":
        from amaterasu.agent import config as cfg
        from amaterasu.agent.lightpanda_browser import LightpandaSession
        session = LightpandaSession(cfg.lightpanda_ws_url(token, region))
        session.connect()
        return cls(session)

    def observe_network(self, since=None) -> list[dict]:
        return self._session.observe_network()

    def get_request(self, ref) -> dict:
        return self._session.get_request(ref)

    def snapshot_dom(self) -> str:
        return self._session.dom_text()

    def current_url(self) -> str:
        return self._session.current_url()

    def navigate(self, url: str) -> None:
        self._session.navigate(url)

    def click(self, uid: str) -> None:
        self._session.click(uid)

    def fill(self, uid: str, value: str) -> None:
        self._session.fill(uid, value)

    def evaluate(self, script: str) -> str:
        return self._session.evaluate(script)

    def set_cookies(self, cookies: dict, domain: str) -> int:
        return self._session.set_cookies(cookies, domain)

    def close(self) -> None:
        from amaterasu.agent import lightpanda_quota as quota
        elapsed = self._session.elapsed()
        try:
            self._session.close()
        finally:
            quota.record_seconds(elapsed)


def make_dom_oracle(backend, *, settle_s: float = DOM_ORACLE_SETTLE_S,
                    step_s: float = DOM_ORACLE_STEP_S,
                    bootstrap_s: float = DOM_ORACLE_BOOTSTRAP_S):
    """Adapt a BrowserBackend into xss_dom_oracle's `dom_oracle_fn(url, probe)`
    seam: navigate to `url` (the benign execution-proof payload is already encoded
    in it) and report whether the payload actually EXECUTED in the page's JS
    context — NOT whether its text appears in the DOM.

    `probe` is `{"global": <js global name>, "expect": <unique token>}`. When the
    injected `onerror` handler runs, it assigns `expect` to `window[global]`; this
    adapter reads that back out-of-band via the browser's `Runtime.evaluate` seam
    (`backend.evaluate`) and confirms ONLY when the evaluate result carries the
    `expect` token. Reflection (the payload landing as inert text / an escaped
    entity / an inert custom element in the DOM) never runs the handler, so the
    global stays unset and `global_set` is False — this is the FP guard: reflection
    cannot confirm.

    The read-back sentinel (`expect`) is a SEPARATE random token that never appears
    in the read-back expression's own source, so even a backend that echoed its
    evaluate source back could not spuriously match it.

    Returns `{"global_set": bool, "console_seen": bool, "dialog_fired": bool}`, or
    None on ANY backend error (navigation or evaluate) -> the oracle reads None as
    UNKNOWN, never a false confirm. The CALLER (xss_dom_check) scope-gates `url`
    fail-closed before this ever runs, so this adapter never re-checks scope.

    CDP backend note: two execution side-effect channels are wired here. The primary
    is `Runtime.evaluate` (global read-back) — the most robust and least intrusive
    (non-blocking, non-destructive). The second is `dialog_fired`: a backend that
    records an auto-dismissed JS dialog (CDPBackend.pop_dialog — a dialog that fired
    while navigating the PAYLOAD-carrying probe URL) reports it here. A `javascript:`-
    dialog / `alert()` payload that actually fires a dialog thus CONFIRMS via this
    channel instead of wedging the session. The dialog slot is cleared BEFORE the
    navigation so only a dialog from THIS probe's payload counts — an incidental,
    pre-existing dialog can never false-confirm (FP guard; the oracle additionally
    pairs the fired dialog with the injected payload by only ever navigating the
    probe URL). `console_seen` stays False (not wired). A backend without pop_dialog
    simply reports `dialog_fired` False. A fake backend in tests can script any
    channel."""
    _pop = getattr(backend, "pop_dialog", None)
    _booted: set[str] = set()

    def _origin(u: str) -> str:
        try:
            from urllib.parse import urlsplit, urlunsplit
            p = urlsplit(u)
            return urlunsplit((p.scheme, p.netloc, "", "", "")) if p.netloc else ""
        except Exception:
            return ""

    def _fn(url, probe):
        gname = (probe or {}).get("global") if isinstance(probe, dict) else None
        expect = (probe or {}).get("expect") if isinstance(probe, dict) else None
        if not gname or not expect:
            return None
        # One-time per-origin bootstrap: warm the SPA (and any client transport a
        # solve/victim path rides on) BEFORE the first payload nav on this origin,
        # so an emit that fires during render actually lands (see the constant's
        # note). Best-effort: a bootstrap failure never fails the probe.
        orig = _origin(url)
        if orig and orig not in _booted and bootstrap_s > 0:
            try:
                backend.navigate(orig + "/")
                time.sleep(bootstrap_s)
            except Exception:
                pass
            _booted.add(orig)   # don't retry a flaky bootstrap every probe
        # Clear any stale dialog so only a dialog fired by THIS probe's navigation
        # counts toward dialog_fired (consume-and-discard).
        if callable(_pop):
            try:
                _pop()
            except Exception:
                pass
        try:
            backend.navigate(url)
        except Exception:
            return None
        # Poll the execution side-effect for a bounded settle window: a client-
        # rendered SPA inserts the payload asynchronously, so a single read right
        # after navigate races the render. Each iteration reads the global AND
        # drains any fired dialog; the first real side-effect wins and returns fast.
        global_set = False
        dialog_fired = False
        got_read = False
        deadline = time.monotonic() + max(0.0, settle_s)
        while True:
            try:
                # Read the global's value back as the return value of a JS
                # expression. Only a real execution of the injected handler can
                # have set it to `expect`; the expression's own source contains
                # `gname` but NOT `expect`, so a source-echoing evaluate can never
                # false-confirm.
                raw = backend.evaluate("() => (window[%r] || '')" % gname)
                got_read = True
                if str(expect) in str(raw or ""):
                    global_set = True
            except Exception:
                pass  # transient read during nav/render — keep polling until budget
            if callable(_pop):
                try:
                    if _pop():
                        dialog_fired = True
                except Exception:
                    pass
            if global_set or dialog_fired or time.monotonic() >= deadline:
                break
            time.sleep(max(0.0, step_s))
        if not got_read and not dialog_fired:
            return None   # never read the page and nothing fired -> UNKNOWN
        return {"global_set": global_set, "console_seen": False,
                "dialog_fired": dialog_fired}
    return _fn


def get_browser_backend(live=None, *, force: str | None = None):
    """Default browser-backend selector. Prefers Lightpanda Cloud (faster/
    lighter — see config.py) while LPD_TOKEN is set and the local free-tier
    quota tracker (lightpanda_quota.py) has budget left this month; falls
    back to the existing CDPBackend (chrome-devtools-mcp) — with a printed
    warning — once the quota is spent OR Lightpanda refuses the connection
    (e.g. a 429 from exceeding the account's concurrency/hour limits server-
    side, which is the real, authoritative backstop behind this local
    estimate). `force` ("lightpanda" | "chrome") bypasses the quota check,
    for tests/debugging."""
    from amaterasu.agent import config as cfg
    from amaterasu.agent import lightpanda_quota as quota

    use_lightpanda = force == "lightpanda" or (
        force is None and cfg.lightpanda_token() and not quota.exhausted())
    if use_lightpanda:
        try:
            return LightpandaBackend.connect()
        except Exception as exc:
            print(f"lightpanda: connect failed ({exc!r}) — falling back to Chrome MCP")
    return CDPBackend(live=live)


class _OwnedCDPBackend(CDPBackend):
    """A CDPBackend that owns the LiveBrowser it was built over: close() tears the
    chrome-devtools-mcp session (and its Chrome) down. Plain CDPBackend.close() is a
    no-op because its callers (crawl/copilot) manage the LiveBrowser themselves."""

    def __init__(self, live):
        super().__init__(live)
        self._closed = False

    def close(self) -> None:
        if self._closed:
            return None
        self._closed = True
        try:
            self._live.__exit__(None, None, None)
        except Exception:
            pass  # teardown is best-effort; never masks the caller's own result
        return None


def open_cdp_backend(apex: str, apex_dir, in_patterns: list[str], *, live_factory=None,
                     call_timeout=None):
    """Open a USABLE body-capable CDP backend: spawn a chrome-devtools-mcp
    LiveBrowser (egress-proxied, per-apex profile, scope-pattern-gated -- same argv
    the crawl's chrome-devtools driver uses) and wrap it in a CDPBackend that owns
    it. Raises if chrome-devtools-mcp does not start (caller decides the fallback).
    NOTE `get_browser_backend(force="chrome")` is NOT a substitute: it returns
    CDPBackend(live=None), which has no browser behind it and fails on first use.
    `live_factory(argv)` is the injection seam (tests); default = crawl.LiveBrowser.

    Hardened after the 2026-11-29 eval hang (two generic, version-independent guards):
    1. `clear_stale_profile_locks` removes a prior run's Chrome SingletonLock before
       launch, so a fresh chrome-devtools-mcp chrome child never blocks on it.
    2. A bounded readiness probe: one navigate that FORCES Chrome's lazy launch. A
       healthy (or merely scope-blocked) backend answers and the nav returns; a
       locked/unreachable backend blocks until the LiveBrowser per-call cap and
       RAISES. Raising here (instead of returning a wedged backend) lets the caller's
       existing exception path degrade — e.g. `_dom_oracle_fn` latches the oracle
       `failed` and skips the remaining candidates, rather than hanging the hunt on
       every one of N dom candidates x the payload battery."""
    from amaterasu.agent import browser as B
    B.clear_stale_profile_locks(apex_dir)
    argv = B.launch_argv(apex, apex_dir, in_patterns, headless=True)
    if live_factory is None:
        from amaterasu.agent import crawl as _crawl
        def live_factory(a):
            return _crawl.LiveBrowser(a, call_timeout=call_timeout)
    live = live_factory(argv)
    live.__enter__()
    be = _OwnedCDPBackend(live)
    try:
        # about:blank is never scope-blocked into an EXCEPTION — a gated backend
        # returns a refusal string (nav returns), so only a true hang/transport
        # death (the per-call timeout) raises here.
        be.navigate("about:blank")
    except Exception as exc:  # noqa: BLE001 - a hung/locked chrome must fail fast
        be.close()
        raise RuntimeError(
            f"chrome-devtools-mcp backend failed its readiness probe "
            f"({exc!r}); treating as unavailable") from exc
    return be


class BurpBackend:
    """A read-only TrafficSource over Burp's proxy history (SP4 §4 redundant channel).
    Thin adapter over injected seams — history_fn() -> [{reqid,method,url,status}] and
    detail_fn(reqid) -> {url,headers} — that ALREADY return the normalized shapes. The
    real Burp-MCP SSE calls + Burp-history format normalization are the deferred
    live-wiring seam (the Burp MCP Server output format is not known here), NOT a
    speculative parser. No driving methods: Burp is a source, never a driver."""

    def __init__(self, history_fn, detail_fn):
        self._history_fn = history_fn
        self._detail_fn = detail_fn

    def observe_network(self, since=None) -> list[dict]:
        return list(self._history_fn() or [])

    def get_request(self, ref) -> dict:
        return self._detail_fn(ref) or {"url": "", "headers": {}}
