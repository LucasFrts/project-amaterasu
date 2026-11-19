"""SP3 §4.3 deterministic replay engine: reconstruct a captured object-scoped
request (slice 1), inject a chosen identity's headers, enforce the scope +
destructive gates, and send it through an injected egress transport. Pure logic +
an injected send_fn seam — no network here (egress is the send_fn's job, wired in
slice 4)."""
from __future__ import annotations

import threading
from pathlib import Path

from amaterasu.agent import crawl as crawl_mod, diff as diff_mod, roe as roe_mod, session as session_mod
from amaterasu.agent.config import (MAX_REPLAY_INSTANCES, NON_IDEMPOTENT_METHODS,
                                     PROBE_MANY_MAX_REQUESTS, PROBE_MANY_MIN_INTERVAL_S,
                                     PROBE_MANY_RUN_BUDGET, RACE_BURST_N, RACE_TIMEOUT,
                                     REPLAY_EXPECTED_MAX_SUCCESS, REPLAY_HTTP_TIMEOUT,
                                     REPLAY_MAX_CONCURRENCY, REPLAY_PER_ENDPOINT_CAP,
                                     SEQUENCE_MAX_STEPS)

PROBE_MANY_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})   # read-only by construction
# Verb-tampering headers: a server that honors one of these processes the WIRE
# method (GET/HEAD/OPTIONS) as whatever the header names instead — a documented
# bypass (dependencies/zero_day_fuzzer.py, agent/playbooks/byp4xx.md) that would
# otherwise defeat the method allowlist above. Refused outright (never stripped
# silently) so an agent's attempt is visible in the run record.
PROBE_MANY_OVERRIDE_HEADERS = frozenset({
    "x-http-method-override", "x-method-override", "x-http-method"})


def _inject_identity(headers: dict, identity) -> dict:
    """Neutral captured headers + the chosen identity's headers (Cookie + auth
    headers via session.header_args). identity None = unauth (nothing added)."""
    out = dict(headers or {})
    if identity:
        for line in session_mod.header_args(identity):
            key, _, val = line.partition(":")
            out[key.strip()] = val.strip()
    return out


def replay(instance: dict, *, identity, scope_gate, send_fn,
           confirm: bool = False) -> dict:
    """Replay one captured request as `identity` (an AuthContext dict, or None for
    unauth). Gates: the URL and any reconstructed Host: header must be in scope;
    a non-idempotent method needs confirm=True. Returns the send_fn response record,
    or {"refused": <reason>, ...} when a gate blocks it. send_fn(method, url,
    headers, body) -> {status, headers, body} is the injected egress transport."""
    method = str(instance.get("method", "GET")).upper()
    url = str(instance.get("url", "") or "")
    if not scope_gate.allows(url):
        return {"refused": "out-of-scope", "url": url}
    if method in NON_IDEMPOTENT_METHODS and not confirm:
        return {"refused": "destructive-needs-confirm", "method": method}
    headers = _inject_identity(instance.get("headers"), identity)
    # .strip().lower() rather than .lower() alone: not currently a live bypass
    # (httpx/h11 raises LocalProtocolError on a whitespace-padded header name
    # like b' Host' before any bytes leave, and build_send_fn turns that into
    # a send-error refusal), but the scope check must not depend on the HTTP
    # client's own validation — a future raw-socket send_fn would make a
    # padded key a real scope bypass here.
    host_hdr = next((v for k, v in headers.items() if k.strip().lower() == "host"), None)
    if host_hdr and not scope_gate.allows(host_hdr):
        return {"refused": "out-of-scope-host-header", "host": host_hdr}
    return dict(send_fn(method, url, headers, instance.get("body")) or {})


def replay_matrix(instance: dict, *, owner_identity, other_identity, scope_gate,
                  send_fn, confirm: bool = False) -> dict:
    """3-way replay of one instance (SP3 §4.3): own (owner_identity), cross
    (other_identity), unauth (None). A None identity slot yields None for that key;
    unauth always runs. Feed the result to diff.classify with the owner baseline."""
    def _r(idc):
        return replay(instance, identity=idc, scope_gate=scope_gate,
                      send_fn=send_fn, confirm=confirm)
    return {
        "own": _r(owner_identity) if owner_identity else None,
        "cross": _r(other_identity) if other_identity else None,
        "unauth": _r(None),
    }


class ProcessMinIntervalPacer:
    """D4 stopgap default pacer for `probe_many`: a real, process-wide MINIMUM
    SPACING between sends (not jitter) — thread-safe, so concurrent hunt-wave
    callers in the same orchestrator process all share one clock. This is the
    local seam the real cross-cutting Pacer (sibling `corpus` branch) will
    replace: swap any object exposing the same `.acquire()` shape in via
    `probe_many(..., pacer=...)`."""

    def __init__(self, min_interval: float = PROBE_MANY_MIN_INTERVAL_S):
        self._min_interval = max(0.0, float(min_interval))
        self._lock = threading.Lock()
        self._last = 0.0

    def acquire(self) -> None:
        import time
        with self._lock:
            now = time.monotonic()
            wait = self._min_interval - (now - self._last)
            if wait > 0:
                time.sleep(wait)
            self._last = time.monotonic()


class RunBudget:
    """D4 stopgap per-run call budget for `probe_many`: a thread-safe counter
    shared process-wide (one orchestrator run = one process), decremented by
    every ADMITTED send regardless of how many separate MCP calls or hunt
    turns spend it — the "no per-run call budget, only a turn budget" gap
    the pentester review flagged (~5,200 requests/wave at ~32 rps with no
    cap). Swap for a real budget backed by the cross-cutting Pacer's own
    accounting at `corpus` rebase time; same `.take()` shape."""

    def __init__(self, total: int = PROBE_MANY_RUN_BUDGET):
        self._remaining = max(0, int(total))
        self._lock = threading.Lock()

    def take(self, n: int) -> int:
        """Admit up to `n` of the next sends; returns how many were admitted
        (0 when the run budget is already exhausted)."""
        with self._lock:
            admit = max(0, min(n, self._remaining))
            self._remaining -= admit
            return admit

    @property
    def remaining(self) -> int:
        with self._lock:
            return self._remaining


def endpoint_budget_key(method: str, url: str) -> str:
    """Normalized (method, path) key for the per-endpoint replay cap. Query string
    is dropped and numeric/uuid path segments are templated (crawl.normalize_path),
    so `?q=a`/`?q=b` and `/Users/1`/`/Users/2` collapse to one bucket — otherwise a
    hammer could evade the cap just by varying the query or the object id. Pure."""
    from urllib.parse import urlparse
    path = urlparse(str(url or "")).path or "/"
    return f"{str(method or 'GET').upper()} {crawl_mod.normalize_path(path)}"


class PerEndpointBudget:
    """Process-wide, thread-safe per-ENDPOINT replay ceiling (item 6, 2026-11-19).
    `take(key)` admits up to `per_endpoint` sends for each normalized endpoint key
    and returns False once a given endpoint is exhausted — the K_HAMMER equivalent
    for the replay/probe_many path (perceive_think_act's K_HAMMER does NOT cover
    replay). One replay_mcp_server process serves exactly one orchestrator run, so a
    module-level instance IS the per-run scope, same pattern as RunBudget above."""

    def __init__(self, per_endpoint: int = REPLAY_PER_ENDPOINT_CAP):
        self._cap = max(0, int(per_endpoint))
        self._counts: dict = {}
        self._lock = threading.Lock()

    def take(self, key: str) -> bool:
        with self._lock:
            n = self._counts.get(key, 0)
            if n >= self._cap:
                return False
            self._counts[key] = n + 1
            return True

    def count(self, key: str) -> int:
        with self._lock:
            return self._counts.get(key, 0)


def _default_probe_sleep() -> None:
    """Legacy no-pacer-injected fallback spacing between probe_many entries —
    kept only for a caller that passes neither `pacer=` nor `sleep_fn=`;
    `probe_many`'s real default is now `pacer=` (see `ProcessMinIntervalPacer`
    above), which paces every send, not just the gaps between entries."""
    import time
    time.sleep(PROBE_MANY_MIN_INTERVAL_S)


def probe_many(requests: list, *, scope_gate, send_fn, cap: int | None = None,
               sleep_fn=None, pacer=None, budget=None, endpoint_budget=None) -> list[dict]:
    """Bounded, read-only multi-URL probe: send up to `cap` GET/HEAD/OPTIONS
    requests in one call and return one row per request with status/length/timing
    only (no bodies — a big fanout must never flood the hunt's context). Each
    entry is {"url", "method"?, "headers"?, "body"?}; method defaults to GET.
    Gated per-entry, fail-closed, never aborting the rest of the batch: a
    request entry that isn't a dict (e.g. a bare string) is refused as
    "malformed-entry"; a non-read method is refused without sending;
    malformed headers (not a dict, a non-string key, or a Host value that
    isn't a string — including a Host key present with value None) are
    refused as "malformed-headers" — an entry whose headers can't be parsed
    is an entry whose destination can't be audited, so it is refused outright
    rather than coerced-and-continued; MORE THAN ONE header key that
    case-insensitively names "Host" is refused outright as
    "duplicate-host-header" (a duplicate Host header is itself a
    request-smuggling/host-confusion shape with no legitimate use here, and
    checking only the first match let a second, unchecked Host variant reach
    send_fn — so every variant must be accounted for, not just audited); a
    verb-tampering override header (X-HTTP-Method-Override / X-Method-Override
    / X-HTTP-Method) is refused outright rather than stripped (a silent strip
    would hide an agent's tampering attempt from the run record); and an
    out-of-scope (or unparseable) url OR a single Host: header naming an
    out-of-scope destination is refused via the SAME scope_gate.allows()
    checks replay() performs. Reuses the injected send_fn seam (the
    scope/egress-gated transport burst() also sends through) — no new HTTP
    path. Sequential by design, NOT a race/flood primitive — repeating one
    URL several times in a call is a crude way to approximate a timing probe,
    not a substitute for burst()/cross_burst().

    T9/D4 pacing: with no `pacer=` injected, `sleep_fn` (default
    `_default_probe_sleep`, a fixed interval — injectable so --mock/tests
    stay instant) is called BETWEEN entries (n-1 times for n entries, never
    before the first or after the last) — unchanged legacy behavior for a
    caller that wants only intra-call spacing. `pacer=` (D4, Stage-5
    correction round) is the REAL per-send gate: when given, `pacer.acquire()`
    is called before EVERY send, including the first — this is what makes it
    a process-wide rate ceiling rather than a per-call jitter, since other
    concurrent probe_many calls (or any other tool sharing the same pacer)
    may have already spent the interval. `budget=` (D4) is an injectable
    per-run call budget (`.take(n) -> int`, see `RunBudget`): when given,
    at most `budget.take(len(entries))` of the (post-cap) entries are
    actually sent — the rest are refused as "run-budget-exhausted" rather
    than silently dropped, same discipline as `truncated` below. Every
    returned row also carries `truncated: bool` — true when the input
    exceeded `cap` — so a 50-row result is never silently mistaken for
    "that's everything"."""
    sleep = sleep_fn or _default_probe_sleep
    import time
    cap = PROBE_MANY_MAX_REQUESTS if cap is None else cap
    entries = (requests or [])[:cap]
    truncated = len(requests or []) > cap
    budget_exhausted = False
    deferred_entries: list = []
    if budget is not None:
        admitted = budget.take(len(entries))
        if admitted < len(entries):
            budget_exhausted = True
            deferred_entries = entries[admitted:]
        entries = entries[:admitted]
    out: list[dict] = []
    for i, entry in enumerate(entries):
        if pacer is not None:
            pacer.acquire()
        elif i > 0:
            sleep()
        if not isinstance(entry, dict):
            out.append({"url": str(entry), "status": None, "len": None,
                       "elapsed_ms": None, "refused": "malformed-entry"})
            continue
        url = str(entry.get("url", "") or "")
        method = str(entry.get("method", "GET") or "GET").upper()
        headers = entry.get("headers") or {}
        row = {"url": url, "status": None, "len": None, "elapsed_ms": None, "refused": None}
        if method not in PROBE_MANY_METHODS:
            row["refused"] = f"method-not-allowed:{method}"
            out.append(row)
            continue
        if not isinstance(headers, dict) or not all(isinstance(k, str) for k in headers):
            row["refused"] = "malformed-headers"
            out.append(row)
            continue
        # .strip().lower() rather than .lower() alone: same rationale as
        # replay()'s host-header check above — not currently a live bypass
        # (h11 refuses a whitespace-padded header name before send), but the
        # control must not depend on that, in case a future raw-socket
        # send_fn skips that validation.
        override = next((k for k in headers if k.strip().lower() in PROBE_MANY_OVERRIDE_HEADERS), None)
        if override is not None:
            row["refused"] = f"method-override-header:{override}"
            out.append(row)
            continue
        if not scope_gate.allows(url):
            row["refused"] = "out-of-scope"
            out.append(row)
            continue
        host_matches = [v for k, v in headers.items() if k.strip().lower() == "host"]
        if len(host_matches) > 1:
            row["refused"] = "duplicate-host-header"
            out.append(row)
            continue
        if len(host_matches) == 1:
            host_hdr = host_matches[0]
            if not isinstance(host_hdr, str):
                row["refused"] = "malformed-headers"
                out.append(row)
                continue
            if not scope_gate.allows(host_hdr):
                row["refused"] = "out-of-scope-host-header"
                out.append(row)
                continue
        # Per-endpoint replay cap (item 6): refuse once a single normalized
        # endpoint has been probed REPLAY_PER_ENDPOINT_CAP times this run, so a
        # hammer can't launder itself through the many-URL probe either. Checked
        # AFTER the scope gate so an out-of-scope hammer never consumes budget.
        if endpoint_budget is not None and not endpoint_budget.take(
                endpoint_budget_key(method, url)):
            row["refused"] = "endpoint-budget-exhausted"
            out.append(row)
            continue
        start = time.monotonic()
        # Drop any entry["body"] — probe_many's contract is read-only
        # (GET/HEAD/OPTIONS only, enforced above); forwarding a body on a
        # read-only verb has no legitimate use here and only invites an
        # agent to smuggle payload intent through the "bounded probe"
        # primitive instead of the real send path (replay()).
        resp = send_fn(method, url, headers, None) or {}
        row["elapsed_ms"] = round((time.monotonic() - start) * 1000, 1)
        if resp.get("refused"):
            row["refused"] = str(resp["refused"])
        else:
            row["status"] = resp.get("status")
            row["len"] = len(str(resp.get("body", "") or ""))
        out.append(row)
    # Entries the run budget refused before send — reported as real rows
    # (never silently dropped) so a reader can tell "ran out of budget" from
    # "every entry here was sent and scored".
    for entry in deferred_entries:
        u = entry.get("url") if isinstance(entry, dict) else entry
        out.append({"url": str(u or ""), "status": None, "len": None,
                   "elapsed_ms": None, "refused": "run-budget-exhausted"})
    for row in out:
        row["truncated"] = truncated
        row["run_budget_exhausted"] = budget_exhausted
    return out


# ── SP3 §4.5 race / concurrency primitives ───────────────────────────────────

def _is_success(resp) -> bool:
    """A non-refused 2xx response counts as a race success."""
    if not resp or resp.get("refused"):
        return False
    return 200 <= int(resp.get("status", 0) or 0) < 300


def _default_executor(shots: list, *, timeout) -> list:
    """Run each 0-arg callable in `shots` concurrently, bounded by `timeout` for the
    WHOLE batch; return results in submission order (exception or timeout -> None).
    The injected seam so tests stay deterministic."""
    from concurrent.futures import ThreadPoolExecutor, wait
    def _guarded(s):
        def g():
            with _CONCURRENCY:
                return s()
        return g
    ex = ThreadPoolExecutor(max_workers=_worker_count(len(shots)))
    try:
        futs = [ex.submit(_guarded(s)) for s in shots]
        wait(futs, timeout=timeout)            # whole-batch deadline
        out: list = []
        for f in futs:
            if f.done() and not f.cancelled():
                try:
                    out.append(f.result())
                except Exception:
                    out.append(None)
            else:
                out.append(None)               # timed out / not started
        return out
    finally:
        ex.shutdown(wait=False, cancel_futures=True)


def _statuses(results) -> list:
    out = []
    for r in results:
        r = r or {}
        out.append("refused" if r.get("refused") else r.get("status"))
    return out


def _race_verdict(mode, *, n, successes, expected_max, signal, results) -> dict:
    return {"vuln_class": "race", "mode": mode, "n": n, "successes": successes,
            "expected_max": expected_max, "signal": signal,
            "confidence": "strong" if signal else "none",
            "statuses": _statuses(results),
            "why": (f"{successes}/{n} concurrent {mode} requests succeeded "
                    f"(expected <= {expected_max}) -> "
                    + ("race window" if signal else "no race"))}


def burst(instance, *, identity, scope_gate, send_fn, n=None, executor=None,
          confirm=False, expected_max=None, timeout=None) -> dict:
    """Fire N concurrent copies of one captured request as `identity` and flag a
    race when more than `expected_max` succeed (double-spend / coupon reuse). Each
    copy routes through replay() (scope + destructive gates apply; a mutating burst
    needs confirm=True). Concurrency is the injected executor seam."""
    n = RACE_BURST_N if n is None else n
    expected_max = REPLAY_EXPECTED_MAX_SUCCESS if expected_max is None else expected_max
    timeout = RACE_TIMEOUT if timeout is None else timeout
    executor = _default_executor if executor is None else executor

    def shot():
        return replay(instance, identity=identity, scope_gate=scope_gate,
                      send_fn=send_fn, confirm=confirm)
    results = executor([shot] * n, timeout=timeout)
    successes = sum(1 for r in results if _is_success(r))
    return _race_verdict("burst", n=n, successes=successes,
                         expected_max=expected_max, signal=successes > expected_max,
                         results=results)


def cross_burst(instance, *, owner_identity, other_identity, scope_gate, send_fn,
                n=None, executor=None, confirm=False, expected_max=None,
                timeout=None) -> dict:
    """N concurrent copies alternating owner/other identity — a race that needs two
    accounts (e.g. two users claiming one limited resource). Even shots use the
    owner, odd shots the other; same >expected_max success signal."""
    n = RACE_BURST_N if n is None else n
    expected_max = REPLAY_EXPECTED_MAX_SUCCESS if expected_max is None else expected_max
    timeout = RACE_TIMEOUT if timeout is None else timeout
    executor = _default_executor if executor is None else executor

    def _mk(idc):
        # idc bound per-shot (default arg) so the executor can't late-bind it
        def shot(idc=idc):
            return replay(instance, identity=idc, scope_gate=scope_gate,
                          send_fn=send_fn, confirm=confirm)
        return shot
    shots = [_mk(owner_identity if i % 2 == 0 else other_identity) for i in range(n)]
    results = executor(shots, timeout=timeout)
    successes = sum(1 for r in results if _is_success(r))
    return _race_verdict("cross-burst", n=n, successes=successes,
                         expected_max=expected_max, signal=successes > expected_max,
                         results=results)


def sequence(steps: list, *, scope_gate, send_fn, confirm=False,
             max_steps=None) -> dict:
    """Replay an ordered chain to exploit a state transition (business logic).
    Each step is {instance, identity, expect_deny}. Executed in order, bounded by
    max_steps. A step marked expect_deny that returns 2xx is an anomaly — a gate
    that should have blocked it didn't. The chain is LLM-proposed (flow-walk, slice
    4); the engine executes it deterministically."""
    max_steps = SEQUENCE_MAX_STEPS if max_steps is None else max_steps
    out: list = []
    for step in (steps or [])[:max_steps]:
        resp = replay(step["instance"], identity=step.get("identity"),
                      scope_gate=scope_gate, send_fn=send_fn, confirm=confirm) or {}
        expect_deny = bool(step.get("expect_deny"))
        anomaly = expect_deny and _is_success(resp)
        out.append({"status": resp.get("status"), "refused": resp.get("refused"),
                    "expect_deny": expect_deny, "anomaly": anomaly})
    signal = any(s["anomaly"] for s in out)
    return {"vuln_class": "race", "mode": "sequence", "steps": out, "signal": signal,
            "confidence": "strong" if signal else "none",
            "why": ("a step expected to be denied returned success "
                    "(state-transition flaw)" if signal else "no sequence anomaly")}


# ── SP3 §4.6 real egress transport ────────────────────────────────────────────

def _default_proxy_url() -> str:
    from amaterasu.agent import browser as B
    return B.BROWSER_PROXY_URL


def _httpx_send(proxy_url, timeout):
    def fn(method, url, headers, body):
        import httpx
        content = body.encode() if isinstance(body, str) else body
        with httpx.Client(proxy=proxy_url, timeout=timeout, verify=True,
                          follow_redirects=False) as c:
            r = c.request(method.upper(), url, headers=(headers or None),
                          content=content)
            return {"status": r.status_code, "headers": dict(r.headers), "body": r.text}
    return fn


def _httpx_send_direct(timeout):
    """Direct (no-proxy) sender for a loopback eval target — the egress proxy can't
    reach the host's localhost:PORT (Bug 2). Only used when loopback_host_egress()."""
    def fn(method, url, headers, body):
        import httpx
        content = body.encode() if isinstance(body, str) else body
        with httpx.Client(timeout=timeout, verify=False,
                          follow_redirects=False) as c:
            r = c.request(method.upper(), url, headers=(headers or None),
                          content=content)
            return {"status": r.status_code, "headers": dict(r.headers), "body": r.text}
    return fn


def _default_ip_fn(proxy_url, timeout):
    def fn():
        import httpx
        from amaterasu.agent import browser as B
        from amaterasu.arsenal.egress.config import EGRESS_IP_ECHO_URL
        with httpx.Client(proxy=proxy_url, timeout=timeout) as c:
            proxy_ip = B._first_ip(c.get(EGRESS_IP_ECHO_URL).text)
        return proxy_ip, B._host_ip()
    return fn


# The egress leak check costs a full round-trip to the public-IP echo. The replay
# MCP tool builds a send_fn per request, so without memoization every attack request
# pays for a second one (187 probes in the 2026-09-01 stripchat run). The exit IP of
# a relay does not change between two requests seconds apart — cache the verdict.
EGRESS_CHECK_TTL_S = 300
_EGRESS_CHECK_CACHE: dict = {}


def clear_egress_cache() -> None:
    _EGRESS_CHECK_CACHE.clear()


def _egress_ok_cached(proxy_url, ip_fn, clock):
    """True if `proxy_url`'s exit is verified different from the host IP. Memoized
    for EGRESS_CHECK_TTL_S per proxy_url. Fail-closed is preserved: a leaking or
    unverifiable exit is cached as NOT ok, so it keeps refusing until the TTL is up
    (and a probe that raises is treated as a leak, exactly as before)."""
    from amaterasu.agent.browser import egress_leak_ok
    now = clock()
    hit = _EGRESS_CHECK_CACHE.get(proxy_url)
    if hit is not None and hit[1] > now:
        return hit[0]
    try:
        proxy_ip, host_ip = ip_fn()
    except Exception:
        proxy_ip = host_ip = ""
    ok = bool(egress_leak_ok(proxy_ip, host_ip))
    _EGRESS_CHECK_CACHE[proxy_url] = (ok, now + EGRESS_CHECK_TTL_S)
    return ok


def build_send_fn(*, proxy_url=None, timeout=None, http_fn=None, ip_fn=None,
                  verify_egress=True, clock=None):
    """A send_fn(method,url,headers,body)->{status,headers,body} routed through the
    egress proxy. FAIL-CLOSED: if the proxy's exit IP can't be verified different
    from the host IP, every call is refused ({"status":0,"refused":"egress-leak"}).
    http_fn/ip_fn are injected seams (default httpx)."""
    from amaterasu.agent.targeturl import loopback_host_egress
    loopback = loopback_host_egress()
    proxy_url = proxy_url or _default_proxy_url()
    timeout = REPLAY_HTTP_TIMEOUT if timeout is None else timeout
    http_fn = http_fn or (_httpx_send_direct(timeout) if loopback
                          else _httpx_send(proxy_url, timeout))
    if verify_egress and not loopback:
        import time as _time
        clock = clock or _time.monotonic
        # Only the DEFAULT probe is memoized. An explicitly injected ip_fn is a
        # caller/test seam and must always be honored — caching it would let one
        # caller's verdict silently answer for another's.
        if ip_fn is not None:
            from amaterasu.agent.browser import egress_leak_ok
            try:
                proxy_ip, host_ip = ip_fn()
            except Exception:
                proxy_ip = host_ip = ""
            ok = bool(egress_leak_ok(proxy_ip, host_ip))
        else:
            ok = _egress_ok_cached(proxy_url, _default_ip_fn(proxy_url, timeout), clock)
        if not ok:
            def _refuse(method, url, headers, body):
                return {"status": 0, "headers": {}, "body": "", "refused": "egress-leak"}
            return _refuse

    def send_fn(method, url, headers, body):
        # ROE: stamp the program's mandatory identifying header on every request
        # (roe_headers() is {} for programs that don't mandate one).
        headers = {**(headers or {}), **roe_mod.roe_headers()}
        try:
            return http_fn(method, url, headers, body)
        except Exception as exc:
            return {"status": 0, "headers": {}, "body": "",
                    "refused": f"send-error:{exc!r}"[:120]}
    return send_fn


def _worker_count(n: int) -> int:
    return min(max(1, n), REPLAY_MAX_CONCURRENCY)


_CONCURRENCY = threading.BoundedSemaphore(REPLAY_MAX_CONCURRENCY)


# ── SP3 §4.6 replay sweep ─────────────────────────────────────────────────────

def _read_baseline(inst) -> str:
    if not inst:
        return ""
    if inst.get("baseline_body") is not None:
        return str(inst["baseline_body"])
    ref = inst.get("baseline_body_ref")
    if ref:
        try:
            return Path(ref).read_text(encoding="utf-8")
        except Exception:
            return ""
    return ""


def _first_ref(inst) -> str:
    return next(iter(sorted(diff_mod.owner_tokens(inst))), "")


def _to_case(inst, v) -> dict:
    return {"type": "replay_case", "vuln_class": v["vuln_class"], "method": inst["method"],
            "url": inst["url"], "ref": _first_ref(inst),
            "captured_as": inst.get("captured_as"), "replay_as": v["replay_as"],
            "baseline_status": v.get("baseline_status"), "replay_status": v.get("replay_status"),
            "body_sim": v.get("body_sim"), "owner_token_present": v.get("owner_token_present"),
            "confidence": v["confidence"],
            "evidence_refs": [inst["baseline_body_ref"]] if inst.get("baseline_body_ref") else [],
            "why": v.get("why", "")}


def sweep(apex_dir, *, owner_ctx: str, other_ctx: str, scope_gate, send_fn,
          confirm: bool = False, burst_fn=None, cap: int | None = None) -> list[dict]:
    """Deterministic replay sweep (one direction: owner_ctx -> other_ctx). For each
    of owner_ctx's captured instances, replay as other_ctx (cross) + unauth, use
    other_ctx's own captured baseline at the same endpoint as the own-object control,
    classify, and emit a replay_case per verdict. A non-idempotent method is bursted
    only when burst_fn is given AND confirm=True. Fail-open per instance; capped."""
    cap = MAX_REPLAY_INSTANCES if cap is None else cap
    owner_insts = crawl_mod.load_instances(apex_dir, owner_ctx)
    other_insts = crawl_mod.load_instances(apex_dir, other_ctx)
    other_idx = {i.get("endpoint_key"): i for i in other_insts}
    other_auth = session_mod.load(apex_dir, other_ctx)
    cases: list[dict] = []
    for inst in owner_insts[:cap]:
        try:
            baseline = _read_baseline(inst)
            cross = replay(inst, identity=other_auth, scope_gate=scope_gate,
                           send_fn=send_fn, confirm=confirm)
            unauth = replay(inst, identity=None, scope_gate=scope_gate,
                            send_fn=send_fn, confirm=confirm)
            paired = other_idx.get(inst.get("endpoint_key"))
            own_other = _read_baseline(paired) if paired else None
            for v in diff_mod.classify(instance=inst, baseline_body=baseline,
                                       cross=cross, unauth=unauth,
                                       own_other_body=own_other):
                cases.append(_to_case(inst, v))
            if (burst_fn and confirm
                    and str(inst.get("method", "")).upper() in NON_IDEMPOTENT_METHODS):
                rv = burst_fn(inst)
                if rv and rv.get("signal"):
                    cases.append({"type": "replay_case", "vuln_class": "race",
                                  "method": inst["method"], "url": inst["url"],
                                  "ref": _first_ref(inst), "captured_as": inst.get("captured_as"),
                                  "replay_as": rv.get("mode", "burst"),
                                  "confidence": rv.get("confidence", "strong"),
                                  "evidence_refs": [], "why": rv.get("why", "")})
        except Exception as exc:  # fail-open: one bad instance never sinks the sweep
            print(f"sweep: instance {inst.get('url','?')} failed ({exc!r}); skipped")
    return cases


def cases_to_surface(cases: list, host: str) -> list[dict]:
    """Map replay_case candidates to blackboard surface items (SP3 §4.6). auth_level
    'authed' + source 'replay' tag them so auth_hunt works them; strong -> top boost."""
    out: list[dict] = []
    for c in cases or []:
        strong = c.get("confidence") == "strong"
        out.append({"url": c.get("url", ""), "host": host,
                    "param": c.get("ref", "") or "",
                    "vuln_class": c.get("vuln_class", "idor"),
                    "method": c.get("method", "GET"), "case": "replay_case",
                    "source": "replay", "auth_level": "authed",
                    "confidence": c.get("confidence", "weak"), "impact_tier": 1,
                    "rank_boost": 3 if strong else 1, "why": c.get("why", "")})
    return out
