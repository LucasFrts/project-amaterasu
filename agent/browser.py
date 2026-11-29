"""Browser layer (SP1 §2.3/§2.4): stand up chrome-devtools-mcp egress-proxied,
scope-gated, WebRTC-off, leak-tested; capture an authenticated session from a
real Chrome into an AuthContext.

Pure builders + a capture transform are unit-testable offline. The live paths
(spawn Chrome / attach / navigate / read network) are behind injectable module
seams (`_HOST_IP_FN`, `_default_browser_ip_fn`, `_default_extract_fn`, `_now_fn`)
so the core is tested without a browser; the seams drive chrome-devtools-mcp over
stdio via the `mcp` client SDK.

Egress: chrome-devtools-mcp launches a LOCAL Chrome on the host (the host has NO
VPN). It MUST egress through the proxy pool, published on host loopback
(127.0.0.1:8888 -> haproxy). WebRTC is disabled so a STUN handshake cannot leak
the real IP past the proxy. A leak-test (`browser doctor`) fails closed."""
from __future__ import annotations

import argparse
import json as _json
import os
import re
import sys
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

from amaterasu.agent import session as _session
from amaterasu.agent.login_config import load as _login_config_load
from amaterasu.arsenal.egress.config import EGRESS_IP_ECHO_URL, HAPROXY_PINNED_PORT

CDP_MCP_PIN = "chrome-devtools-mcp@1.5.0"
AB_PIN = "agent-browser"  # npm-global; pin the version in install_tools.sh per spike AB_PIN

# The PINNED proxy front (haproxy's second bind) — published on loopback for a
# host-launched Chrome. Pinned, not the rotating pool: this browser solves the
# Cloudflare challenge and the cf_clearance cookie it earns is bound to the exit
# IP, so every later authed request (replay, impact validation) has to leave from
# this same relay or the target answers 403. Overridable for other topologies.
BROWSER_PROXY_URL = os.environ.get("AMATERASU_BROWSER_PROXY",
                                   f"http://127.0.0.1:{HAPROXY_PINNED_PORT}")

_WEBRTC_ARGS = (
    "--chromeArg=--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--chromeArg=--disable-features=WebRtcHideLocalIpsWithMdns",
)

_IP_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


# ── pure builders ─────────────────────────────────────────────────────────────

def _bare_host(pattern: str) -> str:
    p = (pattern or "").strip()
    if not p or p.startswith("!"):
        return ""
    if "://" in p:
        p = urlparse(p).hostname or ""
    p = p.lstrip("*").lstrip(".")
    return p.rstrip("/").lower()


def allowed_url_patterns(in_patterns: list[str]) -> list[str]:
    """URLPattern globs for --allowedUrlPattern, from the apex scope patterns.
    A bare apex -> apex + wildcard-subdomain; an already-globbed *.apex -> just
    the wildcard form. Exclusions (leading '!') and empties are dropped."""
    out: list[str] = []
    for raw in in_patterns or []:
        host = _bare_host(raw)
        if not host:
            continue
        globbed = (raw or "").strip().startswith(("*.", "."))
        forms = [f"https://*.{host}/*"] if globbed else [f"https://{host}/*", f"https://*.{host}/*"]
        for pat in forms:
            if pat not in out:
                out.append(pat)
    return out


def _profile_dir(apex_dir: Path, context: str | None = None) -> Path:
    base = Path(apex_dir) / "chrome-profile"
    return base / context if context else base


# Chrome's single-instance lock artifacts in a user-data-dir. SingletonLock is a
# symlink to "<host>-<pid>"; the others are a socket/cookie beside it.
_PROFILE_LOCK_NAMES = ("SingletonLock", "SingletonCookie", "SingletonSocket")


def clear_stale_profile_locks(apex_dir: Path, context: str | None = None) -> None:
    """Remove Chrome's Singleton* lock artifacts from the persistent per-apex
    profile before a fresh chrome-devtools-mcp launch.

    A chrome killed or crashed in a PRIOR run leaves `SingletonLock` (a symlink to
    `<host>-<pid>`) behind; the next chrome-devtools-mcp chrome child then BLOCKS on
    launch waiting for that lock. That was the 2026-11-29 eval hang: a locked
    profile made every `navigate_page` time out at the LiveBrowser per-call cap
    (`CRAWL_TIMEOUT_S`=180s), and the DOM oracle ground through 24 dom candidates x
    the full payload battery for ~3h. `open_cdp_backend` calls this immediately
    before spawning its OWN chrome against this profile, so no live chrome is using
    it. Best-effort: a profile that does not exist yet, or a lock file that cannot
    be removed, is silently skipped (the launch, or the readiness probe, still
    guards correctness)."""
    prof = _profile_dir(apex_dir, context)
    for name in _PROFILE_LOCK_NAMES:
        p = prof / name
        try:
            if p.is_symlink() or p.exists():
                p.unlink()
        except OSError:
            pass


def launch_argv(apex: str, apex_dir: Path, in_patterns: list[str], *,
                headless: bool, remote_debug_port: int | None = None,
                scope_gate: bool = True, context: str | None = None) -> list[str]:
    """Full `npx chrome-devtools-mcp@PIN …` argv: egress via the proxy, persistent
    per-apex profile, WebRTC off, telemetry off, and (scope_gate) one
    --allowedUrlPattern per in-scope pattern. NOTE: --allowedUrlPattern needs
    Chrome 149+; on older Chrome it is inert and the post-nav scope audit remains
    the active gate."""
    from amaterasu.agent.targeturl import chrome_should_egress_proxy, loopback_host_egress
    argv = ["npx", CDP_MCP_PIN]
    # Real target: proxy ALWAYS (host has no VPN — bare chrome leaks the real IP).
    # Loopback --target-base + egress off (eval): the proxy fronts a VPN exit whose
    # own localhost is not this host's target, so a proxied nav 500s/hangs.
    if chrome_should_egress_proxy():
        argv.append(f"--proxyServer={BROWSER_PROXY_URL}")
    argv += [f"--userDataDir={_profile_dir(apex_dir, context)}",
             "--no-usage-statistics"]
    # SAME loopback exemption as the proxy above. allowed_url_patterns only emits
    # https://<host>/* forms; a loopback eval target is http://127.0.0.1:PORT, which
    # mismatches on scheme/host/port, so Chrome 149+ would block EVERY navigation and
    # the page never loads (measured: about:blank). A loopback nav never leaves the
    # host, so the post-nav scope audit remains the active gate here — identical to
    # Chrome <149, where --allowedUrlPattern is inert anyway.
    if scope_gate and not loopback_host_egress():
        for pat in allowed_url_patterns(in_patterns):
            argv.append(f"--allowedUrlPattern={pat}")
    argv.extend(_WEBRTC_ARGS)
    if headless:
        argv.append("--headless")
    if remote_debug_port:
        argv.append(f"--remote-debugging-port={remote_debug_port}")
    return argv


CHROME_BIN = os.environ.get("AMATERASU_CHROME_BIN", "google-chrome")


def chrome_launch_argv(apex: str, apex_dir: Path, in_patterns: list[str], *,
                       headless: bool, remote_debug_port: int,
                       context: str | None = None) -> list[str]:
    """Native google-chrome argv that opens a CDP port for agent-browser to attach
    over --cdp. Mirrors launch_argv's hardening (egress proxy + WebRTC-off +
    per-apex persistent profile) but targets the REAL Chrome binary — because the
    chrome-devtools-mcp argv from launch_argv() lazy-launches Chrome only on its
    first MCP tool call and never opens a standalone CDP port (Task 1 spike).
    NOTE: --allowedUrlPattern (the native browser scope-gate) is a
    chrome-devtools-mcp-only flag needing Chrome 149+; it is dropped here, so the
    existing post-nav / post-PoC scope audit remains the active gate — same as it
    already is on any Chrome < 149 (see agent/mcp/BROWSER.md)."""
    from amaterasu.agent.targeturl import chrome_should_egress_proxy
    argv = [CHROME_BIN]
    if chrome_should_egress_proxy():   # same loopback exemption as launch_argv
        argv.append(f"--proxy-server={BROWSER_PROXY_URL}")
    argv += [f"--user-data-dir={_profile_dir(apex_dir, context)}",
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
            "--disable-features=WebRtcHideLocalIpsWithMdns",
            "--no-first-run", "--no-default-browser-check",
            f"--remote-debugging-port={remote_debug_port}",
            "--remote-debugging-address=127.0.0.1"]
    if headless:
        argv.append("--headless=new")
    argv.append("about:blank")
    return argv


def attach_argv(port: int) -> list[str]:
    """Attach chrome-devtools-mcp to an already-running real Chrome (assisted
    capture: the operator logged in by hand in that Chrome)."""
    return ["npx", CDP_MCP_PIN, "--browserUrl", f"http://127.0.0.1:{port}"]


def ab_mcp_argv(port: int, *, tools: str = "all") -> list[str]:
    """agent-browser MCP server (stdio) attached to OUR Chrome via --cdp (D1).
    `tools` selects the tool profile ('all' = full surface for hunting)."""
    return [AB_PIN, "mcp", "--tools", tools, "--cdp", str(port)]


def ab_cli_argv(port: int, *subcmd: str) -> list[str]:
    """agent-browser one-shot CLI attached via --cdp (fallback transport + HAR opt-in)."""
    return [AB_PIN, "--cdp", str(port), *subcmd]


# ── egress leak-test ──────────────────────────────────────────────────────────

def egress_leak_ok(browser_ip: str, host_ip: str) -> bool:
    """True iff the browser's observed exit IP is non-empty AND differs from the
    host's real IP — i.e. the browser egresses through the proxy, not the host.
    Fail-closed: empty or equal => leak."""
    return bool((browser_ip or "").strip()) and (browser_ip or "").strip() != (host_ip or "").strip()


def _host_ip() -> str:
    """The host's own public IP (NO proxy) — the value the browser must NOT show."""
    with urllib.request.urlopen(EGRESS_IP_ECHO_URL, timeout=15) as resp:  # noqa: S310
        return _first_ip(resp.read(64).decode("utf-8", "replace"))


def _first_ip(text: str) -> str:
    m = _IP_RE.search(text or "")
    return m.group(0) if m else ""


# ── capture transform (pure) ──────────────────────────────────────────────────

def _in_scope_host(host: str, apex: str) -> bool:
    host = (host or "").lower().lstrip(".")
    apex = (apex or "").lower()
    return bool(apex) and (host == apex or host.endswith("." + apex))


_CSRF_PREFIXES = ("x-csrf", "x-xsrf")


def _parse_cookie_header(value: str) -> dict:
    out: dict = {}
    for pair in (value or "").split(";"):
        k, _, v = pair.strip().partition("=")
        if k:
            out[k] = v
    return out


# ── CDP cookie injection (auth_hunt browser transport) ────────────────────────
# Bridge the AuthContext JSON cookie jar INTO the per-identity browser context so
# the in-page probe/sweep read logged-in. HttpOnly cookies (e.g. session ids) cannot
# be set via document.cookie, so this uses CDP Storage.setCookies over the browser's
# debug websocket (browser-level; no page-target attach needed).

def _cdp_cookie_list(cookies: dict, domain: str) -> list[dict]:
    return [{"name": k, "value": v, "domain": domain, "path": "/"}
            for k, v in (cookies or {}).items() if k and v]


def _default_resolve_ws(port: int) -> str:  # pragma: no cover - integration
    import json as _json
    import urllib.request
    with urllib.request.urlopen(  # noqa: S310
            f"http://127.0.0.1:{port}/json/version", timeout=5) as resp:
        return _json.loads(resp.read())["webSocketDebuggerUrl"]


def _default_ws_send(ws_url: str, payload: dict) -> dict:  # pragma: no cover - integration
    import json as _json
    from websocket import create_connection
    # suppress_origin: Chrome (>=111) rejects a CDP websocket whose Origin header is
    # not in --remote-allow-origins; a request with NO Origin is allowed. Sending no
    # Origin avoids broadening the browser's allowed-origins (keeps the debug port
    # closed to real cross-origin callers).
    ws = create_connection(ws_url, timeout=5, suppress_origin=True)
    try:
        ws.send(_json.dumps(payload))
        return _json.loads(ws.recv())
    finally:
        ws.close()


def _cookies_from_cdp(cdp_cookies: list, apex: str) -> dict:
    """name->value for the in-scope cookies in a CDP Storage.getCookies result.
    Filters by cookie DOMAIN (a token for another apex is never captured) and
    drops nameless entries."""
    out: dict = {}
    for c in cdp_cookies or []:
        name = (c.get("name") or "").strip()
        host = (c.get("domain") or "").lstrip(".")
        if name and _in_scope_host(host, apex):
            out[name] = c.get("value", "")
    return out


def cdp_get_cookies(port: int, *, resolve_ws_fn=None, send_fn=None) -> list:
    """Read ALL cookies from the browser at CDP `port` via Storage.getCookies.
    Unlike the MCP network buffer this does NOT depend on requests made after
    attach, so it works for a session the operator logged in earlier. Returns the
    raw CDP cookie list. Seams injected for tests."""
    resolve_ws_fn = resolve_ws_fn or _default_resolve_ws
    send_fn = send_fn or _default_ws_send
    ws_url = resolve_ws_fn(port)
    resp = send_fn(ws_url, {"id": 1, "method": "Storage.getCookies", "params": {}})
    return ((resp or {}).get("result") or {}).get("cookies") or []


def cdp_set_cookies(port: int, cookies: dict, domain: str, *,
                    resolve_ws_fn=None, send_fn=None) -> int:
    """Inject `cookies` (name->value) for `domain` into the browser at CDP `port` via
    Storage.setCookies. Returns the number set. No-op (and never touches the browser)
    when there is nothing to set. Seams injected for tests."""
    cookie_list = _cdp_cookie_list(cookies, domain)
    if not cookie_list:
        return 0
    resolve_ws_fn = resolve_ws_fn or _default_resolve_ws
    send_fn = send_fn or _default_ws_send
    ws_url = resolve_ws_fn(port)
    send_fn(ws_url, {"id": 1, "method": "Storage.setCookies",
                     "params": {"cookies": cookie_list}})
    return len(cookie_list)


# ── CDP page driving for the browser transport ────────────────────────────────
# The auth_hunt in-page fetch must run in a PAGE context (has fetch/DOM/origin) on
# the SAME target we navigate — the agent-browser backend's own evaluate/navigate
# can't do this reliably (evaluate doesn't invoke/await a function; navigate drives a
# different target). So the transport drives raw CDP over a persistent per-port page
# websocket: navigate to the request origin, then Runtime.evaluate the fetch.

class _CDPPage:  # pragma: no cover - integration (validated by live auth_hunt)
    """A persistent CDP connection to ONE page target of the Chrome at `port`.
    Reused across navigate + evaluate so both hit the same target/origin."""

    def __init__(self, port: int):
        self.port = port
        self._ws = None
        self._id = 0

    def _ensure(self):
        if self._ws is None:
            import json as _json
            import urllib.request
            from websocket import create_connection
            targets = _json.loads(urllib.request.urlopen(  # noqa: S310
                f"http://127.0.0.1:{self.port}/json", timeout=5).read())
            page = next(t for t in targets
                        if t.get("type") == "page" and t.get("webSocketDebuggerUrl"))
            self._ws = create_connection(page["webSocketDebuggerUrl"], timeout=30,
                                         suppress_origin=True)
            self._send("Page.enable", {})

    def _send(self, method: str, params: dict) -> dict:
        import json as _json
        self._id += 1
        mid = self._id
        self._ws.send(_json.dumps({"id": mid, "method": method, "params": params or {}}))
        while True:  # skip streamed events; return the matching command reply
            m = _json.loads(self._ws.recv())
            if m.get("id") == mid:
                return m

    def navigate(self, url: str, *, settle: float = 7.0) -> None:
        import time
        self._ensure()
        self._send("Page.navigate", {"url": url})
        time.sleep(settle)  # let the load + any CF JS challenge settle

    def evaluate(self, expression: str):
        self._ensure()
        r = self._send("Runtime.evaluate",
                       {"expression": expression, "awaitPromise": True,
                        "returnByValue": True})
        res = r.get("result", {})
        if res.get("exceptionDetails"):
            return None
        return res.get("result", {}).get("value")

    def insert_text(self, text: str) -> None:
        """Input.insertText: types `text` into the focused element as real input
        (React-visible), unlike assigning .value. _send is the generic raw CDP call."""
        self._ensure()
        self._send("Input.insertText", {"text": text})

    def close(self) -> None:
        if self._ws is not None:
            try:
                self._ws.close()
            except Exception:
                pass
            self._ws = None


_PAGE_CONNS: dict = {}


def _page_conn(port: int) -> "_CDPPage":  # pragma: no cover - integration
    c = _PAGE_CONNS.get(port)
    if c is None:
        c = _CDPPage(port)
        _PAGE_CONNS[port] = c
    return c


def cdp_navigate(port: int, url: str, *, settle: float = 7.0) -> None:  # pragma: no cover - integration
    """Navigate the transport's page target (at CDP `port`) to `url` and settle."""
    _page_conn(port).navigate(url, settle=settle)


def cdp_eval(port: int, expression: str):  # pragma: no cover - integration
    """Runtime.evaluate `expression` (awaitPromise, returnByValue) on the page target
    at CDP `port`; returns the resolved value (None on exception)."""
    return _page_conn(port).evaluate(expression)


def cdp_focus_and_insert_text(port: int, selector: str, text: str) -> bool:  # pragma: no cover - integration
    """Focus+select the field at `selector`, then Input.insertText `text` into it.
    Returns False (and types nothing) if the field is not on the page."""
    conn = _page_conn(port)
    if not conn.evaluate(_cdp_focus_and_clear_js(selector)):
        return False
    conn.insert_text(text)
    return True


def cdp_close_page(port: int) -> None:  # pragma: no cover - integration
    c = _PAGE_CONNS.pop(port, None)
    if c is not None:
        c.close()


def capture_session(network_requests: list[dict], *, name: str, origin_apex: str,
                    cdp_cookies: list | None = None,
                    note: str = "", created_at: str = "",
                    login_cfg: dict | None = None) -> dict:
    """Build a Slice-1 AuthContext from the browser session. Cookies come from two
    sources, both in-scope-filtered: CDP Storage.getCookies (the reliable source —
    present even when the operator logged in before this attach, and includes
    HttpOnly cookies) and the `Cookie:` header of any buffered in-scope requests.
    Auth/CSRF come from Authorization / X-CSRF* request headers. Out-of-scope hosts
    are ignored entirely (a token for another apex is never captured).

    `login_cfg` (the apex's login.json, read by the caller) contributes `probe_url`
    and `credential_label` so `session doctor` probes the real authed endpoint, not
    the apex homepage. An out-of-scope probe_url is silently dropped (capture is not
    a hard gate; the session.probe_url apex fallback applies)."""
    cookies: dict = _cookies_from_cdp(cdp_cookies or [], origin_apex)
    headers: dict = {}
    for req in network_requests or []:
        host = urlparse(req.get("url", "")).hostname or ""
        if not _in_scope_host(host, origin_apex):
            continue
        raw = req.get("headers") or {}
        low = {str(k).lower(): v for k, v in raw.items()}
        if "cookie" in low:
            cookies.update(_parse_cookie_header(low["cookie"]))
        for k, v in raw.items():
            kl = str(k).lower()
            if kl == "authorization" or kl.startswith(_CSRF_PREFIXES):
                headers[k] = v
    out = {"name": name, "origin_apex": origin_apex, "cookies": cookies,
           "headers": headers, "created_at": created_at, "note": note}
    # login.json -> session.json merge (FIX E). apply_live_marker runs separately in
    # the capture handler and only touches live_marker/live_marker_source, so the
    # two never interact.
    if login_cfg:
        pu = (login_cfg.get("probe_url") or "").strip()
        if pu and _in_scope_host(urlparse(pu).hostname or "", origin_apex):
            out["probe_url"] = pu
        if login_cfg.get("credential_label"):
            out["credential_label"] = login_cfg["credential_label"]
    return out


def _hand_set_live_marker(apex_dir: Path, ctx: dict) -> tuple[str, str] | None:
    """An operator-set live_marker as (value, source). session.json (per-session,
    tagged source='manual') beats login.json. Derived markers are tagged
    source='derived' and never count as an override on the next capture.

    KNOWN RISK (documented, not changed; see the login-fixes spec, judgment call 1):
    the prior manual marker is inherited unconditionally, so re-capturing a DIFFERENT
    real account under the same --name silently keeps the old account's marker and
    yields a false STALE. Workflow rule: reuse --name per real-world identity, never
    recycle a name across accounts."""
    prior = _session.load(apex_dir, ctx["name"]) if ctx.get("name") else None
    if prior and prior.get("live_marker") and prior.get("live_marker_source") in (None, "manual"):
        return prior["live_marker"], "manual"
    cfg = _login_config_load(apex_dir)
    if cfg and cfg.get("live_marker"):
        return cfg["live_marker"], "login"
    return None


def apply_live_marker(ctx: dict, *, apex_dir: Path, derived_candidates: list[str]) -> dict:
    """Stamp ctx['live_marker'] (hand-set override, else the derived candidate)."""
    from amaterasu.agent import live_marker as _lm
    hand = _hand_set_live_marker(Path(apex_dir), ctx)
    marker = _lm.pick_live_marker(derived_candidates, override=hand[0] if hand else None)
    out = dict(ctx)
    out["live_marker"] = marker
    out["live_marker_source"] = hand[1] if hand else ("derived" if marker else "none")
    return out


def save_capture(apex_dir: Path, ctx: dict) -> Path:
    return _session.save(apex_dir, ctx)


# ── chrome-devtools-mcp text parsers (for the live seams) ─────────────────────

def parse_network_list(text: str) -> list[int]:
    """reqids from `list_network_requests` output lines: `reqid=N GET url [200]`."""
    return [int(x) for x in re.findall(r"reqid=(\d+)\s", text or "")]


_NET_ROW = re.compile(r"reqid=(\d+)\s+(\w+)\s+(\S+)\s+\[(\d+)\]")


def parse_network_rows(text: str) -> list[dict]:
    """Richer parse of `list_network_requests`: one row per line
    `reqid=N METHOD url [status]` -> {reqid, method, url, status}. Method + status
    come straight from the list line, so the crawl needs no per-request detail
    call for basic endpoint harvest."""
    out: list[dict] = []
    for m in _NET_ROW.finditer(text or ""):
        out.append({"reqid": int(m.group(1)), "method": m.group(2),
                    "url": m.group(3), "status": int(m.group(4))})
    return out


def parse_network_request(text: str) -> dict:
    """`{url, headers}` from a `get_network_request` detail block. The header block
    is `### Request Headers` followed by `- key:value` lines until the next `###`."""
    if not isinstance(text, str):
        text = ""
    url = ""
    m = re.search(r"^## Request (\S+)", text or "", re.MULTILINE)
    if m:
        url = m.group(1)
    headers: dict = {}
    in_block = False
    for line in (text or "").splitlines():
        if line.strip().lower().startswith("### request headers"):
            in_block = True
            continue
        if in_block:
            if line.startswith("###"):
                break
            if line.startswith("- "):
                k, _, v = line[2:].partition(":")
                k = k.strip()
                if k and not k.startswith(":"):   # drop HTTP/2 pseudo-headers (:method…)
                    headers[k] = v.strip()
    out = {"url": url, "headers": headers}
    body = parse_request_body(text)
    if body is not None:
        out["body"] = body     # verbatim; body_shape reduction/redaction is corpus.from_capture's job
    return out


_ROOT_URL_RE = re.compile(r'RootWebArea\b.*?url="([^"]*)"')


def parse_current_url(snapshot_text: str) -> str:
    """The page's current URL from a `take_snapshot` a11y tree. chrome-devtools-mcp
    puts it on the root node, e.g. `uid=1_0 RootWebArea "App" url="https://x/"` —
    that `url=` is the PAGE's own location (link/button nodes elsewhere in the
    tree carry their own `url=` for their target, which is NOT the current page).
    Empty string if the root line / url attr isn't present (fail-closed: the
    drive_loop scope audit treats '' as \"unknown, don't block\")."""
    m = _ROOT_URL_RE.search(snapshot_text or "")
    return m.group(1) if m else ""


def parse_request_body(text: str):
    """The `### Request Body` section of a `get_network_request` detail block, verbatim
    (everything after the header to the next `### ` or EOF). None when the section is
    absent/empty or the input is malformed — fail-open, never raises."""
    try:
        out: list[str] = []
        in_block = False
        for line in (text if isinstance(text, str) else "").splitlines():
            if line.strip().lower().startswith("### request body"):
                in_block = True
                continue
            if in_block:
                if line.startswith("### "):
                    break
                out.append(line)
        body = "\n".join(out).strip()
        return body or None
    except Exception:
        return None


def parse_response_body(text: str) -> str:
    """The `### Response Body` section of a `get_network_request` detail block —
    the JS bundle source the 403-leaklens bridge scans. Everything after the
    `### Response Body` header to the end (or next `###`)."""
    out: list[str] = []
    in_block = False
    for line in (text or "").splitlines():
        if line.strip().lower().startswith("### response body"):
            in_block = True
            continue
        if in_block:
            if line.startswith("### "):
                break
            out.append(line)
    return "\n".join(out).strip()


def _ab_json(text):
    try:
        return _json.loads(text or "")
    except Exception:
        return {}


def _ab_data(text: str) -> dict:
    """Unwrap the agent-browser `{"success",...,"data":{...}}` envelope to its `data`
    object (or {} on malformed/non-dict input)."""
    obj = _ab_json(text)
    if not isinstance(obj, dict):
        return {}
    data = obj.get("data", obj)
    return data if isinstance(data, dict) else {}


def parse_ab_network_rows(text: str) -> list[dict]:
    """agent-browser `network requests --json` -> [{reqid,method,url,status}].
    Envelope is {"success",...,"data":{"requests":[...]}}; reqid is the opaque
    STRING `requestId` (hex OR pid.ordinal — never assume a regex)."""
    data = _ab_data(text)
    reqs = data.get("requests", []) if isinstance(data, dict) else []
    out = []
    for r in reqs or []:
        if not isinstance(r, dict):
            continue
        out.append({"reqid": str(r.get("requestId", "")), "method": r.get("method", ""),
                    "url": r.get("url", ""), "status": int(r.get("status") or 0)})
    return out


# Version-stable network surface: the pinned agent-browser dropped the passive
# `network requests` tool (only network_route/_unroute remain), so observe_network
# reads the page Resource Timing buffer via agent_browser_eval (a tool that exists).
AB_RESOURCE_TIMING_JS = (
    "JSON.stringify((performance.getEntriesByType('resource')||[])"
    ".map(function(e){return {url:e.name,type:e.initiatorType};}))"
)


def parse_ab_resource_timing(text: str) -> list[dict]:
    """agent_browser_eval(AB_RESOURCE_TIMING_JS) payload -> [{reqid,method,url,status}].
    Resource Timing exposes no request id / method / status, so reqid := the URL
    (opaque string), method := GET, status := 0. Fail-open: anything unparseable or
    non-list -> [] (the crawl must never hang or raise on a browser quirk)."""
    obj = _ab_json(text)
    if isinstance(obj, dict):                         # envelope {"data": <value>}
        obj = obj.get("data", obj)
    if isinstance(obj, str):                          # data was the JSON.stringify string
        try:
            obj = _json.loads(obj)
        except Exception:
            obj = None
    if not isinstance(obj, list):                     # last resort: pull first [...] from raw
        raw = (text or "").strip()
        i, j = raw.find("["), raw.rfind("]")
        if i == -1 or j <= i:
            return []
        try:
            obj = _json.loads(raw[i:j + 1])
        except Exception:
            return []
    out = []
    seen = set()
    for e in obj:
        url = str((e.get("url") if isinstance(e, dict) else e) or "")
        if not url or url in seen:
            continue
        seen.add(url)
        out.append({"reqid": url, "method": "GET", "url": url, "status": 0})
    return out


def parse_ab_network_request(text: str) -> dict:
    """agent-browser `network request <id> --json` -> {url, headers} (request side).
    Fields live under `data`; request headers are `data.headers`."""
    data = _ab_data(text)
    if not data:
        return {"url": "", "headers": {}}
    return {"url": data.get("url", ""), "headers": dict(data.get("headers") or {})}


def parse_ab_response_body(text: str) -> str:
    """Response body from agent-browser `network request <id> --json` -> data.responseBody."""
    data = _ab_data(text)
    if not data:
        return ""
    return str(data.get("responseBody") or "").strip()


def parse_ab_current_url(text: str) -> str:
    """agent-browser `get-url` -> current URL. Bare text line, or {"url":...} if --json."""
    t = (text or "").strip()
    if t.startswith("{"):
        d = _ab_json(t)
        return str(d.get("url", "")) if isinstance(d, dict) else ""
    return t


_AB_LINK_RE = re.compile(r'-\s+link\s+"([^"]*)"\s+\[ref=(e\d+)(?:,\s*url=([^\]]+))?\]')


def parse_ab_snapshot_links(text: str) -> list[dict]:
    """Link nodes from agent-browser `snapshot` text: `- link "name" [ref=eN]` or,
    when the snapshot was taken with includeUrls:true, `- link "name" [ref=eN, url=URL]`.
    Returns [{role,ref,name}] plus a `url` key ONLY when the line carried one (D2 +
    the includeUrls route-discovery path)."""
    out = []
    for m in _AB_LINK_RE.finditer(text or ""):
        d = {"role": "link", "ref": m.group(2), "name": m.group(1)}
        if m.group(3):
            d["url"] = m.group(3).strip()
        out.append(d)
    return out


# ── live seams (mcp SDK -> chrome-devtools-mcp over stdio) ─────────────────────

def _run_mcp(argv: list[str], steps):
    """Open a stdio MCP session to chrome-devtools-mcp (argv), run the async
    `steps(session)` coroutine, return its result. Imported lazily so the pure
    core has no hard dep on the mcp SDK."""
    import asyncio

    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    async def _go():
        params = StdioServerParameters(command=argv[0], args=argv[1:], env=None)
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                return await steps(session)

    return asyncio.run(_go())


def _text_of(result) -> str:
    return "\n".join(getattr(c, "text", "") for c in getattr(result, "content", []) or [])


def _default_browser_ip_fn(apex: str, apex_dir: Path, in_patterns: list[str]) -> str:
    """Launch a headless proxied Chrome, navigate to the IP echo, return the exit
    IP the page reports. Spawns a real browser — monkeypatched in unit tests."""
    argv = launch_argv(apex, apex_dir, in_patterns, headless=True, scope_gate=False)

    async def steps(session):
        await session.call_tool("navigate_page", {"url": EGRESS_IP_ECHO_URL})
        r = await session.call_tool(
            "evaluate_script", {"function": "() => document.body.innerText"})
        return _first_ip(_text_of(r))

    return _run_mcp(argv, steps)


def _default_extract_fn(port: int):
    """Attach to the operator's real Chrome and read its in-flight network
    requests (with the Cookie/Authorization headers the browser sent). Returns a
    list of {url, headers}. Real MCP attach — monkeypatched in unit tests."""
    argv = attach_argv(port)

    async def steps(session):
        lst = await session.call_tool("list_network_requests", {"pageSize": 200})
        reqids = parse_network_list(_text_of(lst))
        out = []
        for rid in reqids:
            det = await session.call_tool("get_network_request", {"reqid": rid})
            out.append(parse_network_request(_text_of(det)))
        return out

    return _run_mcp(argv, steps)


def _default_cookies_fn(port: int):  # pragma: no cover - thin CDP wrapper
    """CDP Storage.getCookies for the capture CLI (the reliable cookie source)."""
    return cdp_get_cookies(port)


def _now_fn() -> str:
    """ISO-8601 UTC stamp. Injectable so capture tests stay deterministic."""
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# Injection seams (monkeypatched in tests).
_HOST_IP_FN = _host_ip


def _default_spawn(argv: list[str]):
    """Launch the login Chrome detached (its own session) so it outlives this CLI
    call — the operator logs in interactively, then captures from another shell."""
    import subprocess
    return subprocess.Popen(argv, start_new_session=True)


_SPAWN_FN = _default_spawn   # injectable for tests


def _wait_for_cdp_ready(port: int, *, tries: int = 40, interval: float = 0.5,
                        urlopen_fn=None) -> bool:
    """Poll the login Chrome's CDP endpoint until it answers (FIX A). Spawn returns
    before Chrome opens its port, so the first CDP call would otherwise hit
    ConnectionRefused. Bounded: `tries` attempts, `interval` seconds apart."""
    import time
    opener = urlopen_fn or urllib.request.urlopen
    for attempt in range(tries):
        try:
            opener(f"http://127.0.0.1:{port}/json/version", timeout=2)  # noqa: S310
            return True
        except OSError:  # URLError / ConnectionRefused / TimeoutError are all OSError
            pass
        if attempt < tries - 1:
            time.sleep(interval)
    return False


# ── CLI ───────────────────────────────────────────────────────────────────────

# ── login pre-fill (authed-session automation §1) ─────────────────────────────

def detect_login_fields_js() -> str:
    """JS expression: every <input> on the page as {type, selector, index}. The
    selector is an id/name-based CSS selector where possible, else nth-of-type."""
    return """(() => Array.from(document.querySelectorAll('input')).map((el, i) => {
  let sel;
  if (el.id) sel = '#' + CSS.escape(el.id);
  else if (el.name) sel = el.tagName.toLowerCase() + '[name="' + el.name.replace(/"/g, '\\"') + '"]';
  else sel = 'input:nth-of-type(' + (Array.from(el.parentNode.children)
      .filter(c => c.tagName === el.tagName).indexOf(el) + 1) + ')';
  return {type: (el.type || 'text').toLowerCase(), selector: sel, index: i,
          visible: el.offsetParent !== null};
}))()"""


def pick_login_fields(inputs: list[dict], *, user_selector: str | None = None,
                      pass_selector: str | None = None) -> dict:
    """Username/password selectors. Explicit login.json overrides win outright; else
    the first password input and the nearest preceding text/email input before it."""
    if user_selector and pass_selector:
        return {"user_selector": user_selector, "pass_selector": pass_selector}
    pw = next((e for e in inputs or [] if e.get("type") == "password"), None)
    if pw is None:
        return {"user_selector": user_selector or "", "pass_selector": pass_selector or ""}
    user = user_selector or ""
    if not user:
        for e in reversed([x for x in inputs if x.get("index", 0) < pw.get("index", 0)]):
            if e.get("type") in ("text", "email"):
                user = e["selector"]
                break
    return {"user_selector": user, "pass_selector": pass_selector or pw["selector"]}


def build_fill_js(user_selector: str, pass_selector: str, username: str, password: str) -> str:
    """JS that fills both fields and dispatches input/change so framework-bound
    forms see the value. Never submits -- the human clicks submit."""
    u, p, us, ps = (_json.dumps(v) for v in (user_selector, pass_selector, username, password))
    return f"""(() => {{
  const fill = (sel, val) => {{
    const el = document.querySelector(sel);
    if (!el) return false;
    el.focus();
    el.value = val;
    el.dispatchEvent(new Event('input', {{bubbles: true}}));
    el.dispatchEvent(new Event('change', {{bubbles: true}}));
    return true;
  }};
  return [fill({us}, {u}), fill({ps}, {p})];
}})()"""


# Login-trigger matcher (FIX C). Regex SOURCE strings, interpolated into the page JS
# (not compiled in Python). Word-bounded so a substring inside unrelated text does not
# match, and combined with a short-text bound + visible-only check in the JS.
LOGIN_TRIGGER_PATTERNS: list[str] = [
    r"\blog ?in\b", r"\bsign ?in\b", r"\bentrar\b", r"\bfazer login\b",
    r"\biniciar sesi[oó]n\b", r"\bconnexion\b", r"\banmelden\b", r"\baccedi\b",
    r"\binloggen\b",
]
# Elements whose text matches any of these are never clicked, even if a login
# pattern also matches (defensive: a "Sign up" button is not the login trigger).
SIGNUP_EXCLUDE_PATTERNS: list[str] = [
    r"\bsign ?up\b", r"\bregister\b", r"\bcriar conta\b", r"\bcadastr",
    r"\binscreve", r"\bs'inscrire\b", r"\bregistrieren\b",
]
_MAX_OPENER_TEXT = 40          # chars; mirrors the short()-style bound in live_marker
_PREFILL_OPENER_SETTLE_S = 2.5  # wait after an opener click before re-detecting fields


def find_login_opener_js(patterns: list[str] = LOGIN_TRIGGER_PATTERNS,
                         exclude: list[str] = SIGNUP_EXCLUDE_PATTERNS) -> str:
    """JS expression: click the first VISIBLE, short, login-looking control (DOM
    order) that does not look like a sign-up control. Returns true iff it clicked."""
    inc, exc = _json.dumps(list(patterns)), _json.dumps(list(exclude))
    return f"""(() => {{
  const inc = {inc}.map(p => new RegExp(p, 'i'));
  const exc = {exc}.map(p => new RegExp(p, 'i'));
  const cands = Array.from(document.querySelectorAll('a, button, [role=button], [role=link]'));
  for (const el of cands) {{
    if (el.offsetParent === null) continue;
    const t = (el.textContent || '').replace(/\\s+/g, ' ').trim();
    if (!t || t.length > {_MAX_OPENER_TEXT}) continue;
    if (exc.some(r => r.test(t))) continue;
    if (inc.some(r => r.test(t))) {{ el.click(); return true; }}
  }}
  return false;
}})()"""


def _selector_opener_js(selector: str) -> str:
    """JS expression: click the element matching the operator's explicit opener_selector."""
    return (f"(() => {{ const el = document.querySelector({_json.dumps(selector)}); "
            f"if (el) {{ el.click(); return true; }} return false; }})()")


def _cdp_focus_and_clear_js(selector: str) -> str:
    """JS: focus the field and select its existing text, so the following
    Input.insertText replaces it. Never assigns .value (React-unsafe)."""
    return f"""(() => {{
  const el = document.querySelector({_json.dumps(selector)});
  if (!el) return false;
  el.focus();
  if (typeof el.select === 'function') el.select();
  return true;
}})()"""


def _has_password_field(inputs: list[dict]) -> bool:
    # VISIBLE password only: a display:none pre-rendered modal (or a hidden
    # anti-autofill decoy) must NOT suppress the login-opener. `visible` is set by
    # detect_login_fields_js (offsetParent !== null); dicts without it (older tests,
    # hand-built inputs) default to visible so behavior there is unchanged.
    return any(e.get("type") == "password" and e.get("visible", True)
               for e in inputs or [])


def _prefill_login(port: int, apex_dir: Path, *, explicit: bool) -> None:  # pragma: no cover - integration
    import time
    from amaterasu.agent import credentials, login_config
    cfg = login_config.load(apex_dir)
    if cfg is None:
        if explicit:
            print(f"--login: no login.json under {apex_dir}; nothing to pre-fill")
        return
    cdp_navigate(port, cfg["login_url"])
    # Operator-set opener_selector is honored first (explicit intent beats the matcher).
    clicked = False
    if cfg.get("opener_selector"):
        clicked = bool(cdp_eval(port, _selector_opener_js(cfg["opener_selector"])))
        if clicked:
            time.sleep(_PREFILL_OPENER_SETTLE_S)
    inputs = cdp_eval(port, detect_login_fields_js()) or []
    # Deterministic i18n opener: only when no password field is visible yet, so a
    # login form that is already on the page is never clicked for no reason.
    if not clicked and not _has_password_field(inputs):
        if cdp_eval(port, find_login_opener_js()):
            time.sleep(_PREFILL_OPENER_SETTLE_S)
            inputs = cdp_eval(port, detect_login_fields_js()) or []
    user = credentials.pick(credentials.load(apex_dir), cfg.get("credential_label") or None)
    if user is None:
        print("login pre-fill skipped: credentials.json has no users")
        return
    sels = pick_login_fields(inputs, user_selector=cfg.get("user_selector") or None,
                             pass_selector=cfg.get("pass_selector") or None)
    if not (sels["user_selector"] and sels["pass_selector"]):
        print("login pre-fill skipped: could not find username/password fields")
        return
    # React-safe fill (FIX D): focus, then CDP Input.insertText (real key-input path).
    if cdp_focus_and_insert_text(port, sels["user_selector"], user["username"]) is False:
        print("login pre-fill skipped: username field not focusable")
        return
    if cdp_focus_and_insert_text(port, sels["pass_selector"], user["password"]) is False:
        print("login pre-fill skipped: password field not focusable")
        return
    print(f"pre-filled login as '{user['label'] or user['username']}' -- "
          f"solve CAPTCHA/2FA and click submit yourself")


def _do_capture(apex_dir: Path, apex: str, port: int, name: str, note: str) -> int:
    """Shared body of `capture` and `up --capture-on` (FIX G). Reads the operator's
    HEADFUL login Chrome at `port`. Do not redirect identity derivation through a
    headless render: a CF-walled page is unreadable headless (see session_refresh)."""
    from amaterasu.agent import login_config
    cdp_cookies = _default_cookies_fn(port)
    requests = _default_extract_fn(port)
    # login.json -> session.json (FIX E). Re-capture under the same --name fully
    # overwrites session.json, so a stale hand-edited probe_url is replaced here.
    ctx = capture_session(requests, name=name, origin_apex=apex,
                          cdp_cookies=cdp_cookies, note=note, created_at=_now_fn(),
                          login_cfg=login_config.load(apex_dir))
    from amaterasu.agent import live_marker as _lm
    derived = cdp_eval(port, _lm.derive_marker_js())
    ctx = apply_live_marker(ctx, apex_dir=apex_dir,
                            derived_candidates=derived if isinstance(derived, list) else [])
    p = save_capture(apex_dir, ctx)
    n_ck, n_hd = len(ctx["cookies"]), len(ctx["headers"])
    print(f"saved session: {p} ({n_ck} cookies, {n_hd} headers)")
    if not n_ck and not n_hd:
        print("WARNING: no in-scope cookies/headers captured — is the browser "
              "logged in and did you exercise an authenticated request?")
    return 0


def _scope_patterns(apex_dir: Path, apex: str) -> list[str]:
    from amaterasu.agent.orchestrator import _read_scope
    scope_file = apex_dir / "00-scope.md"
    return _read_scope(scope_file) if scope_file.exists() else [apex]


def main(argv: list[str] | None = None) -> int:
    from amaterasu.agent.config import TARGETS_DIR
    ap = argparse.ArgumentParser(prog="python3 -m amaterasu.agent.browser")
    sub = ap.add_subparsers(dest="cmd", required=True)

    dr = sub.add_parser("doctor", help="egress leak-test the browser layer for an apex")
    dr.add_argument("apex")

    up = sub.add_parser("up", help="launch the egress-proxied login Chrome for assisted capture")
    up.add_argument("apex")
    up.add_argument("--port", type=int, default=9333)
    up.add_argument("--i-know-egress-leaks", action="store_true",
                    help="launch even if the browser egress leaks the host IP (debug only)")
    up.add_argument("--login", action="store_true",
                    help="pre-fill login.json credentials (auto-runs whenever login.json exists)")
    up.add_argument("--capture-on", default=None, metavar="NAME",
                    help="after you log in, press Enter here to capture the session as NAME "
                         "from this live Chrome (same as the capture subcommand)")

    cap = sub.add_parser("capture", help="save the operator's logged-in session")
    cap.add_argument("apex")
    cap.add_argument("--name", required=True)
    cap.add_argument("--port", type=int, required=True)
    cap.add_argument("--note", default="assisted capture")

    args = ap.parse_args(argv)
    apex_dir = Path(TARGETS_DIR) / args.apex

    if args.cmd == "doctor":
        pats = _scope_patterns(apex_dir, args.apex)
        host_ip = _HOST_IP_FN()
        browser_ip = _default_browser_ip_fn(args.apex, apex_dir, pats)
        ok = egress_leak_ok(browser_ip, host_ip)
        print(f"egress: {'OK' if ok else 'LEAK'} (browser={browser_ip or '?'} host={host_ip})")
        if not ok:
            print("browser layer DISABLED for this run (host-IP leak; fix egress/proxy)")
        return 0 if ok else 2

    if args.cmd == "up":
        pats = _scope_patterns(apex_dir, args.apex)
        # Fail-closed egress gate (same probe as `doctor`): the host has no VPN, so
        # never open a login browser that would send the operator's real IP.
        host_ip = _HOST_IP_FN()
        browser_ip = _default_browser_ip_fn(args.apex, apex_dir, pats)
        if not egress_leak_ok(browser_ip, host_ip) and not args.i_know_egress_leaks:
            print(f"REFUSING to launch login Chrome — browser egress LEAK "
                  f"(browser={browser_ip or '?'} host={host_ip}). Fix egress "
                  f"(./arsenal/docker/egress-up.sh) or pass --i-know-egress-leaks.")
            return 2
        argv = chrome_launch_argv(args.apex, apex_dir, pats, headless=False,
                                  remote_debug_port=args.port)
        _SPAWN_FN(argv)
        print(f"login Chrome up (egress-proxied, exit IP {browser_ip or '?'}). "
              f"Log in your account(s) by hand (pass bot-check / CAPTCHA / 2FA), "
              f"click into the authenticated area, then in another shell:\n"
              f"    python3 -m amaterasu.agent.browser capture {args.apex} "
              f"--name userA --port {args.port}")
        # Prefill is a convenience: the CDP port may lag the spawn, and a prefill
        # failure must never turn a successfully launched Chrome into a traceback.
        if _wait_for_cdp_ready(args.port):
            try:
                _prefill_login(args.port, apex_dir, explicit=args.login)
            except Exception as exc:  # noqa: BLE001 - convenience path, stay non-fatal
                print(f"login pre-fill failed (non-fatal): {exc}")
        else:
            print("login Chrome did not open its CDP port within the wait window; "
                  "skipping prefill (you can still capture once it's up)")
        if args.capture_on:
            try:
                input("press Enter once you're logged in and have clicked into the "
                      "authenticated area: ")
            except EOFError:
                print("no input received; capture skipped")
                return 1
            return _do_capture(apex_dir, args.apex, args.port, args.capture_on,
                               "assisted capture")
        return 0

    if args.cmd == "capture":
        return _do_capture(apex_dir, args.apex, args.port, args.name, args.note)

    return 1


if __name__ == "__main__":
    sys.exit(main())
