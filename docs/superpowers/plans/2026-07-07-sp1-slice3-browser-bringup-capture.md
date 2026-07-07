# SP1 Slice 3 — Browser Layer Bring-up + Assisted Capture (Implementation Plan)

> **STATUS: ✅ IMPLEMENTED + LIVE-VERIFIED (2026-07-07).** Shipped in `agent/browser.py`
> + `agent/tests/test_browser.py` (12 offline tests) + `chrome` in the MCP registry
> + `agent/mcp/BROWSER.md`. **Deltas from the plan as written, discovered by probing
> the real tool/environment:**
> - **Pin is `chrome-devtools-mcp@1.5.0`** (npm latest), not the placeholder `0.6.0`.
> - **Flag is `--proxyServer=<url>`** (camelCase; chrome-devtools-mcp passes it to
>   Chrome as `--proxy-server`), not `--proxy-server`.
> - **`--allowedUrlPattern` requires Chrome 149+**; the host has Chrome 147, so it is
>   inert here — the post-nav/post-PoC scope audit stays the active gate. `launch_argv`
>   still emits it (correct on 149+) behind a `scope_gate` flag; the leak-test launch
>   passes `scope_gate=False`.
> - **Browser egress needed an infra fix:** haproxy did NOT publish its port to the
>   host, so a host-launched Chrome could not reach `haproxy:8888`. Added a
>   **loopback-only** publish `127.0.0.1:8888:8888` to `arsenal/docker/docker-compose.yml`;
>   `BROWSER_PROXY_URL` defaults to `http://127.0.0.1:8888` (env-overridable).
> - **Cookie capture is from the sent `Cookie:` request header** (via
>   `list_network_requests`/`get_network_request`), NOT a cookie-store tool (none
>   exists) and NOT `document.cookie` (misses HttpOnly). This captures HttpOnly auth
>   cookies. So `capture_session(network_requests, *, …)` dropped the separate
>   `cookies` arg. Text-parsers `parse_network_list`/`parse_network_request` handle
>   chrome-devtools-mcp's markdown output.
> - **The two live seams are IMPLEMENTED** (mcp SDK over stdio), not deferred — the
>   `mcp` client SDK is already installed. **Live-verified:** leak-test = real Chrome
>   egresses via VPNGate (`219.100.37.233`), not host (`45.182.162.180`); capture =
>   `sid`/`csrftok` extracted from a real browser's sent Cookie header. The `--browserUrl`
>   ATTACH path (`_default_extract_fn`) reuses the same parsers but was not itself
>   live-driven (needs a separately-running debug Chrome); the spawn+parse+capture
>   chain was. A `browser up --assist` wrapper is the one remaining follow-up.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Stand up the `chrome-devtools-mcp` browser layer — egress-proxied, scope-gated, WebRTC-off, leak-tested — and let the operator capture an authenticated session in a real Chrome that gets written to the Slice-1 `AuthContext` for the HTTP layer to reuse.

**Architecture:** A new pure `agent/browser.py` owns the deterministic core: build `--allowedUrlPattern` values from the apex scope patterns; assemble the chrome-devtools-mcp launch argv (proxy + scope + persistent profile + WebRTC-off + no-telemetry); an egress leak-test that asserts the browser's exit IP is a VPNGate/Proton exit, not the host; and `capture_session`, a pure transform from a browser's captured network requests + cookie store into an `AuthContext` dict (persisted via Slice-1 `session.save`). Everything that touches a real Chrome / real MCP / real ipify fetch is behind an **injectable function** so the builders and the transform are fully unit-testable offline; the live paths are marked integration and driven by CLI subcommands (`browser doctor`, `browser-up`, `browser capture`). `chrome-devtools-mcp` is registered in `agent/mcp/amaterasu-mcp.json` and pinned.

**Tech Stack:** Python 3.10, pytest; Node `chrome-devtools-mcp` (pinned, launched via `npx`). No new Python runtime deps.

**Parent spec:** `docs/superpowers/specs/2026-07-07-sp1-session-substrate-design.md` (§2.3 browser bring-up, §2.4 assisted capture, §4 safety). This plan is **Slice 3 of the SP1 series**. Slices 1 (AuthContext + HTTP injection) and 2 (credential store + `session doctor`) are complete. **Producer B (autonomous login driver) stays deferred** (spec §6).

## Global Constraints

- Tests run from INSIDE the repo: `cd amaterasu && python3 -m pytest <path>` (conftest.py roots imports; no PYTHONPATH). Runtime `python3 -m amaterasu.…` runs from the PARENT dir.
- **Keep every live dependency injectable** — real Chrome, MCP attach, and the ipify fetch are passed in as functions; unit tests never touch the network or spawn a browser. Live paths are marked `@pytest.mark.integration` and are opt-in.
- **Egress is mandatory (spec §4.1 / §3 of the macro map).** The host runs NO VPN. Chrome MUST launch with `--proxy-server=http://haproxy:8888` (`PROXY_URL` in `arsenal/egress/config.py`) AND the WebRTC-off `--chromeArg`s, or it leaks the host IP. The leak-test **fails closed**: if the browser's exit IP equals the host IP (or is empty), the browser layer is disabled for the run.
- **Scope-gate the browser (spec §4.2).** `--allowedUrlPattern` is built from the apex's in-scope patterns and blocks navigations + subresource requests to out-of-scope URLs. A session for apex `X` never drives a browser scoped to another apex.
- **Secret secrecy (spec §4.3).** Captured cookies/tokens are written only to `targets/<apex>/sessions/<name>.json` (gitignored via `targets/`), never to logs/events/reports. Reuse Slice-1 `session.scrub` for any telemetry emitted here. The persistent profile lives at `targets/<apex>/chrome-profile/` (gitignored via `targets/`).
- **Version pinning (spec §4.4).** `chrome-devtools-mcp` is pinned to an exact version string in the MCP registry and the launch argv — never `@latest` at runtime.
- The IP echo endpoint is `EGRESS_IP_ECHO_URL = "https://api.ipify.org"` (`arsenal/egress/config.py`). Reuse it; do not hardcode a second copy.

## File Structure

- `agent/browser.py` — NEW. Pure builders (`allowed_url_patterns`, `launch_argv`, `attach_argv`), the leak-test (`egress_leak_ok`), the capture transform (`capture_session`), and a `main(argv)` CLI (`doctor` / `up` / `capture` subcommands). Live Chrome/MCP/ipify calls are injected.
- `agent/tests/test_browser.py` — NEW. Unit tests for the builders + leak-test + capture transform + CLI arg parse (all offline, injected fakes).
- `agent/mcp/amaterasu-mcp.json` — MODIFY. Register `chrome` (pinned `chrome-devtools-mcp`).
- `agent/mcp/BROWSER.md` — NEW. Short operator note: how to run `browser-up --assist`, log in, and `browser capture`; the leak-test gate; the pinned version.
- `arsenal/egress/config.py` — no change (import `PROXY_URL`, `EGRESS_IP_ECHO_URL`).

## Pinned version

Use `chrome-devtools-mcp@0.6.0` everywhere in this plan (registry + launch argv). If a newer pin is desired, change this one token in Task 1's code and Task 4's JSON identically.

---

### Task 1: Pure browser argv + scope-pattern builders

**Files:**
- Create: `agent/browser.py` (builders only in this task)
- Test: `agent/tests/test_browser.py`

**Interfaces:**
- Consumes: `PROXY_URL` from `amaterasu.arsenal.egress.config`.
- Produces:
  - `CDP_MCP_PIN = "chrome-devtools-mcp@0.6.0"` (module constant).
  - `allowed_url_patterns(in_patterns: list[str]) -> list[str]` — one URL glob per scope pattern. A bare apex `t.com` → `["https://t.com/*", "https://*.t.com/*"]`; an already-globbed `*.t.com` → `["https://*.t.com/*"]`; strips a leading `*.`/`.` and a scheme if present; drops empties/`!`-exclusions.
  - `launch_argv(apex: str, apex_dir: Path, in_patterns: list[str], *, headless: bool, remote_debug_port: int | None = None) -> list[str]` — the full `npx chrome-devtools-mcp@PIN …` argv: `--proxy-server=<PROXY_URL>`, one `--allowedUrlPattern=<p>` per `allowed_url_patterns`, `--userDataDir=<apex_dir>/chrome-profile`, `--chromeArg=--force-webrtc-ip-handling-policy=disable_non_proxied_udp`, `--chromeArg=--disable-features=WebRtcHideLocalIpsWithMdns`, `--no-usage-statistics`; `--headless` iff `headless`; `--remote-debugging-port=<port>` iff `remote_debug_port`.
  - `attach_argv(port: int) -> list[str]` — `["npx", CDP_MCP_PIN, "--browserUrl", f"http://127.0.0.1:{port}"]` (attach to an already-running real Chrome).

- [ ] **Step 1: Write the failing tests.** Create `agent/tests/test_browser.py`:

```python
from pathlib import Path

from amaterasu.agent import browser as B


def test_allowed_url_patterns_from_scope():
    pats = B.allowed_url_patterns(["t.com", "*.t.com", "!evil.t.com", ""])
    assert "https://t.com/*" in pats
    assert "https://*.t.com/*" in pats
    assert not any("evil" in p for p in pats)   # exclusions dropped


def test_launch_argv_has_egress_scope_profile_webrtc(tmp_path):
    argv = B.launch_argv("t.com", tmp_path / "t.com", ["t.com"],
                         headless=True, remote_debug_port=9333)
    joined = " ".join(argv)
    assert B.CDP_MCP_PIN in joined
    assert "--proxy-server=http://haproxy:8888" in joined
    assert "--allowedUrlPattern=https://*.t.com/*" in joined
    assert f"--userDataDir={tmp_path / 't.com' / 'chrome-profile'}" in joined
    assert "--chromeArg=--force-webrtc-ip-handling-policy=disable_non_proxied_udp" in joined
    assert "--no-usage-statistics" in joined
    assert "--headless" in argv
    assert "--remote-debugging-port=9333" in joined


def test_launch_argv_headful_omits_headless(tmp_path):
    argv = B.launch_argv("t.com", tmp_path / "t.com", ["t.com"], headless=False)
    assert "--headless" not in argv


def test_attach_argv():
    argv = B.attach_argv(9333)
    assert argv[:2] == ["npx", B.CDP_MCP_PIN]
    assert "--browserUrl" in argv and "http://127.0.0.1:9333" in argv
```

- [ ] **Step 2: Run to verify they fail.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_browser.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'amaterasu.agent.browser'`.

- [ ] **Step 3: Implement the builders in `agent/browser.py`.**

```python
"""Browser layer (SP1 §2.3/§2.4): stand up chrome-devtools-mcp egress-proxied,
scope-gated, WebRTC-off, leak-tested; capture an authenticated session from a
real Chrome into an AuthContext. Pure builders + a capture transform here; every
live Chrome/MCP/ipify call is injected so the core is unit-testable offline."""
from __future__ import annotations

from pathlib import Path
from urllib.parse import urlparse

from amaterasu.arsenal.egress.config import PROXY_URL

CDP_MCP_PIN = "chrome-devtools-mcp@0.6.0"

_WEBRTC_ARGS = (
    "--chromeArg=--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--chromeArg=--disable-features=WebRtcHideLocalIpsWithMdns",
)


def _bare_host(pattern: str) -> str:
    p = pattern.strip()
    if not p or p.startswith("!"):
        return ""
    if "://" in p:
        p = urlparse(p).hostname or ""
    p = p.lstrip("*").lstrip(".")
    return p.rstrip("/").lower()


def allowed_url_patterns(in_patterns: list[str]) -> list[str]:
    out: list[str] = []
    for raw in in_patterns or []:
        host = _bare_host(raw)
        if not host:
            continue
        globbed = raw.strip().startswith("*.") or raw.strip().startswith(".")
        for pat in ([f"https://*.{host}/*"] if globbed
                    else [f"https://{host}/*", f"https://*.{host}/*"]):
            if pat not in out:
                out.append(pat)
    return out


def _profile_dir(apex_dir: Path) -> Path:
    return Path(apex_dir) / "chrome-profile"


def launch_argv(apex: str, apex_dir: Path, in_patterns: list[str], *,
                headless: bool, remote_debug_port: int | None = None) -> list[str]:
    argv = ["npx", CDP_MCP_PIN,
            f"--proxy-server={PROXY_URL}",
            f"--userDataDir={_profile_dir(apex_dir)}",
            "--no-usage-statistics"]
    for pat in allowed_url_patterns(in_patterns):
        argv.append(f"--allowedUrlPattern={pat}")
    argv.extend(_WEBRTC_ARGS)
    if headless:
        argv.append("--headless")
    if remote_debug_port:
        argv.append(f"--remote-debugging-port={remote_debug_port}")
    return argv


def attach_argv(port: int) -> list[str]:
    return ["npx", CDP_MCP_PIN, "--browserUrl", f"http://127.0.0.1:{port}"]
```

- [ ] **Step 4: Run to verify they pass.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_browser.py -v`
Expected: PASS (4 tests).

- [ ] **Step 5: Commit.**

```bash
git add agent/browser.py agent/tests/test_browser.py
git commit -m "feat(browser): chrome-devtools-mcp argv + scope-pattern builders"
```

---

### Task 2: Egress leak-test + `browser doctor`

**Files:**
- Modify: `agent/browser.py` (add `egress_leak_ok`, `_host_ip`, `main` doctor branch)
- Test: `agent/tests/test_browser.py` (append)

**Interfaces:**
- Consumes: `EGRESS_IP_ECHO_URL` from `amaterasu.arsenal.egress.config`; Task-1 builders.
- Produces:
  - `egress_leak_ok(browser_ip: str, host_ip: str) -> bool` — True iff `browser_ip` is non-empty AND differs from `host_ip` (fail-closed; the browser exits via the proxy, not the host).
  - `main(["doctor", apex])` — fetches the host IP (`_host_ip`, injectable via a module-level `_HOST_IP_FN`) and the browser's exit IP (via an injected `browser_ip_fn`, defaulting to a real chrome-devtools-mcp navigate-to-ipify; in tests it is monkeypatched), prints `egress: OK|LEAK`, and returns 0 on OK / 2 on LEAK. On LEAK it prints that the browser layer is disabled for the run.

- [ ] **Step 1: Append the failing tests** to `agent/tests/test_browser.py`:

```python
def test_egress_leak_ok():
    assert B.egress_leak_ok("203.0.113.9", "198.51.100.1") is True
    assert B.egress_leak_ok("198.51.100.1", "198.51.100.1") is False   # == host: leak
    assert B.egress_leak_ok("", "198.51.100.1") is False               # empty: fail closed


def test_doctor_cli_ok(capsys, monkeypatch):
    monkeypatch.setattr(B, "_HOST_IP_FN", lambda: "198.51.100.1")
    monkeypatch.setattr(B, "_default_browser_ip_fn",
                        lambda apex, apex_dir, pats: "203.0.113.9")
    rc = B.main(["doctor", "t.com"])
    assert rc == 0
    assert "OK" in capsys.readouterr().out


def test_doctor_cli_leak(capsys, monkeypatch):
    monkeypatch.setattr(B, "_HOST_IP_FN", lambda: "198.51.100.1")
    monkeypatch.setattr(B, "_default_browser_ip_fn",
                        lambda apex, apex_dir, pats: "198.51.100.1")
    rc = B.main(["doctor", "t.com"])
    assert rc == 2
    assert "LEAK" in capsys.readouterr().out
```

- [ ] **Step 2: Run to verify it fails.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_browser.py -k "leak or doctor" -v`
Expected: FAIL — `egress_leak_ok` / `main` absent.

- [ ] **Step 3: Implement.** Append to `agent/browser.py`:

```python
import argparse
import sys
import urllib.request

from amaterasu.agent.config import TARGETS_DIR
from amaterasu.arsenal.egress.config import EGRESS_IP_ECHO_URL


def egress_leak_ok(browser_ip: str, host_ip: str) -> bool:
    return bool(browser_ip) and browser_ip.strip() != (host_ip or "").strip()


def _host_ip() -> str:
    """The host's own public IP (NO proxy) — the value the browser must NOT show."""
    with urllib.request.urlopen(EGRESS_IP_ECHO_URL, timeout=15) as resp:  # noqa: S310
        return resp.read(64).decode("utf-8", "replace").strip()


# Injection seams (monkeypatched in tests; real impls fetch/spawn).
_HOST_IP_FN = _host_ip


def _default_browser_ip_fn(apex: str, apex_dir: Path, in_patterns: list[str]) -> str:
    """Launch a headless chrome-devtools-mcp for the apex, navigate to the IP echo
    through the proxy, and return the observed exit IP. Integration path — spawns a
    real browser; unit tests monkeypatch this symbol."""
    raise NotImplementedError(
        "wired in Task 4 (real chrome-devtools-mcp navigate); tests inject this")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python3 -m amaterasu.agent.browser")
    sub = ap.add_subparsers(dest="cmd", required=True)
    dr = sub.add_parser("doctor", help="egress leak-test the browser layer for an apex")
    dr.add_argument("apex")
    args = ap.parse_args(argv)
    if args.cmd == "doctor":
        apex_dir = Path(TARGETS_DIR) / args.apex
        from amaterasu.agent.orchestrator import _read_scope  # in-scope patterns
        scope_file = apex_dir / "00-scope.md"
        pats = _read_scope(scope_file) if scope_file.exists() else [args.apex]
        host_ip = _HOST_IP_FN()
        browser_ip = _default_browser_ip_fn(args.apex, apex_dir, pats)
        ok = egress_leak_ok(browser_ip, host_ip)
        print(f"egress: {'OK' if ok else 'LEAK'} (browser={browser_ip or '?'} host={host_ip})")
        if not ok:
            print("browser layer DISABLED for this run (host-IP leak; fix egress/proxy)")
        return 0 if ok else 2
    return 1


if __name__ == "__main__":
    sys.exit(main())
```

(Note: the `argparse`/`sys` import lines at the top of this block are additive; if the linter flags mid-file imports, hoist them to the module top alongside the Task-1 imports — behaviour is identical.)

- [ ] **Step 4: Run to verify the tests pass.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_browser.py -v`
Expected: PASS (7 tests total).

- [ ] **Step 5: Commit.**

```bash
git add agent/browser.py agent/tests/test_browser.py
git commit -m "feat(browser): egress leak-test + browser doctor CLI (fail-closed)"
```

---

### Task 3: Assisted-capture transform → AuthContext

**Files:**
- Modify: `agent/browser.py` (add `capture_session`; `main` `capture` branch)
- Test: `agent/tests/test_browser.py` (append)

**Interfaces:**
- Consumes: Slice-1 `amaterasu.agent.session.save`; the apex scope for the `origin_apex`.
- Produces:
  - `capture_session(cookies: list[dict], network_requests: list[dict], *, name: str, origin_apex: str, note: str = "", created_at: str = "") -> dict` — a pure transform from a browser's captured cookie store + network requests into an `AuthContext` dict (Slice-1 shape: `name, origin_apex, cookies, headers, created_at, note`). Cookies: `{c["name"]: c["value"]}` for cookies whose `domain` is `origin_apex` or a subdomain. Headers: pull `Authorization` and any `x-csrf*`/`x-xsrf*` request header seen on an in-scope request (last value wins). `created_at` is passed in (the caller stamps time — the module never calls `Date.now`-equivalent so tests are deterministic).
  - `save_capture(apex_dir: Path, ctx: dict) -> Path` — thin pass-through to `session.save` (kept here so the capture story has one entry point).
  - `main(["capture", apex, "--name", n, "--port", p])` — attaches to the operator's real Chrome on `--port` (integration; injected `_default_extract_fn` returns `(cookies, network_requests)`), builds + saves the AuthContext, prints the saved path. Time is stamped in `main` via an injected `_now_fn`.

- [ ] **Step 1: Append the failing tests** to `agent/tests/test_browser.py`:

```python
def _cookies():
    return [{"name": "sid", "value": "abc", "domain": "t.com"},
            {"name": "sess", "value": "xyz", "domain": "app.t.com"},
            {"name": "ad", "value": "no", "domain": "tracker.io"}]     # out of scope


def _requests():
    return [{"url": "https://app.t.com/api/me",
             "headers": {"Authorization": "Bearer TOK", "X-CSRF-Token": "csrf1"}},
            {"url": "https://evil.io/x", "headers": {"Authorization": "Bearer LEAK"}}]


def test_capture_session_builds_authcontext():
    ctx = B.capture_session(_cookies(), _requests(), name="userA",
                            origin_apex="t.com", note="manual",
                            created_at="2026-07-07T00:00:00Z")
    assert ctx["name"] == "userA" and ctx["origin_apex"] == "t.com"
    assert ctx["cookies"] == {"sid": "abc", "sess": "xyz"}      # tracker.io dropped
    assert ctx["headers"]["Authorization"] == "Bearer TOK"      # from in-scope req
    assert ctx["headers"].get("X-CSRF-Token") == "csrf1"
    assert "LEAK" not in str(ctx)                               # out-of-scope req ignored


def test_save_capture_roundtrips(tmp_path):
    ctx = B.capture_session(_cookies(), [], name="userA", origin_apex="t.com",
                            created_at="2026-07-07T00:00:00Z")
    from amaterasu.agent import session as S
    p = B.save_capture(tmp_path / "t.com", ctx)
    assert p == (tmp_path / "t.com" / "sessions" / "userA.json")
    assert S.load(tmp_path / "t.com", "userA")["cookies"]["sid"] == "abc"
```

- [ ] **Step 2: Run to verify it fails.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_browser.py -k capture -v`
Expected: FAIL — `capture_session` / `save_capture` absent.

- [ ] **Step 3: Implement.** Append to `agent/browser.py`:

```python
from amaterasu.agent import session as _session


def _in_scope_host(host: str, apex: str) -> bool:
    host = (host or "").lower().lstrip(".")
    apex = (apex or "").lower()
    return bool(apex) and (host == apex or host.endswith("." + apex))


_AUTH_HEADER_KEYS = ("authorization",)
_CSRF_PREFIXES = ("x-csrf", "x-xsrf")


def capture_session(cookies: list[dict], network_requests: list[dict], *,
                    name: str, origin_apex: str, note: str = "",
                    created_at: str = "") -> dict:
    ck = {}
    for c in cookies or []:
        if _in_scope_host(c.get("domain", ""), origin_apex) and c.get("name"):
            ck[c["name"]] = c.get("value", "")
    headers: dict = {}
    for req in network_requests or []:
        if not _in_scope_host(urlparse(req.get("url", "")).hostname or "", origin_apex):
            continue
        for k, v in (req.get("headers") or {}).items():
            kl = k.lower()
            if kl in _AUTH_HEADER_KEYS or any(kl.startswith(p) for p in _CSRF_PREFIXES):
                headers[k] = v
    return {"name": name, "origin_apex": origin_apex, "cookies": ck,
            "headers": headers, "created_at": created_at, "note": note}


def save_capture(apex_dir: Path, ctx: dict) -> Path:
    return _session.save(apex_dir, ctx)
```

Then extend `main()` with a `capture` subcommand (add before the final `return 1`). Add these injection seams near `_default_browser_ip_fn`:

```python
def _default_extract_fn(port: int):
    """Attach to the operator's real Chrome (attach_argv) and read its cookie store
    + network requests via chrome-devtools-mcp. Integration path; tests inject."""
    raise NotImplementedError("wired in Task 4 (real MCP attach); tests inject this")


def _now_fn() -> str:
    """ISO-8601 UTC stamp. Kept injectable so capture tests stay deterministic."""
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
```

And in the `capture` branch:

```python
    cap = sub.add_parser("capture", help="save the operator's logged-in session")
    cap.add_argument("apex")
    cap.add_argument("--name", required=True)
    cap.add_argument("--port", type=int, required=True)
    cap.add_argument("--note", default="assisted capture")
    # ... inside the dispatch:
    if args.cmd == "capture":
        apex_dir = Path(TARGETS_DIR) / args.apex
        cookies, requests = _default_extract_fn(args.port)
        ctx = capture_session(cookies, requests, name=args.name,
                              origin_apex=args.apex, note=args.note,
                              created_at=_now_fn())
        p = save_capture(apex_dir, ctx)
        print(f"saved session: {p}")
        return 0
```

- [ ] **Step 4: Run to verify the tests pass.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_browser.py -v`
Expected: PASS (9 tests total).

- [ ] **Step 5: Regression — Slice-1/2 session + credential suites.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_session.py agent/tests/test_session_doctor.py agent/tests/test_credentials.py -q`
Expected: PASS (browser.py is additive; `session.save` unchanged).

- [ ] **Step 6: Commit.**

```bash
git add agent/browser.py agent/tests/test_browser.py
git commit -m "feat(browser): assisted-capture transform (network+cookies -> AuthContext)"
```

---

### Task 4: MCP registration + live wiring + operator doc

**Files:**
- Modify: `agent/mcp/amaterasu-mcp.json` (register pinned `chrome`)
- Modify: `agent/browser.py` (implement the two `NotImplementedError` seams against chrome-devtools-mcp)
- Create: `agent/mcp/BROWSER.md` (operator note)
- Test: `agent/tests/test_browser.py` (registry-shape assertion)

**Interfaces:**
- Consumes: `launch_argv`/`attach_argv` (Task 1); the injection seams `_default_browser_ip_fn` / `_default_extract_fn` (Tasks 2–3).
- Produces: a `chrome` entry in the MCP registry (pinned); the two live seams implemented so `browser doctor` / `browser capture` work end-to-end against a real Chrome; a `mcp_registry_entry()` helper returning the dict written to the JSON (so the pin is asserted in one place).

- [ ] **Step 1: Write the failing registry test.** Append to `agent/tests/test_browser.py`:

```python
import json


def test_mcp_registry_has_pinned_chrome():
    reg = json.loads(
        (Path(__file__).resolve().parents[1] / "mcp" / "amaterasu-mcp.json").read_text())
    chrome = reg["mcpServers"]["chrome"]
    assert B.CDP_MCP_PIN in " ".join(chrome["args"])       # pinned, not @latest
    assert "@latest" not in " ".join(chrome["args"])
```

- [ ] **Step 2: Run to verify it fails.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_browser.py -k registry -v`
Expected: FAIL — no `chrome` key in the registry.

- [ ] **Step 3: Register `chrome` in `agent/mcp/amaterasu-mcp.json`.** Add alongside `rag`/`hackerone`/`burp`/`arsenal`:

```json
    "chrome": {
      "command": "npx",
      "args": ["chrome-devtools-mcp@0.6.0", "--no-usage-statistics"],
      "env": { "CHROME_DEVTOOLS_MCP_NO_UPDATE_CHECKS": "1" }
    }
```

(This is the default/attach entry the plugin registers; the per-apex egress+scope flags are added at launch time by `launch_argv`, which the orchestrator/`browser-up` uses. Keeping the static entry minimal avoids baking one apex's scope into the shared registry.)

- [ ] **Step 4: Run to verify the registry test passes.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_browser.py -k registry -v`
Expected: PASS.

- [ ] **Step 5: Implement the two live seams** in `agent/browser.py`, replacing the `NotImplementedError` bodies. These drive `chrome-devtools-mcp` via its stdio MCP tools (`navigate_page`, `list_network_requests`, the cookie read). Because the exact MCP client wiring depends on the repo's MCP-call helper, bind to the existing pattern used by `agent/mcp/` callers (read `agent/mcp/arsenal_mcp_server.py` and any MCP client util) and implement:
  - `_default_browser_ip_fn(apex, apex_dir, in_patterns)`: spawn `launch_argv(apex, apex_dir, in_patterns, headless=True)`, `navigate_page(EGRESS_IP_ECHO_URL)`, return the page's text body (the echoed IP), tear the browser down.
  - `_default_extract_fn(port)`: spawn `attach_argv(port)`, read the cookie store + `list_network_requests`, return `(cookies, requests)` as the list-of-dict shapes Task 3 consumes.

  Keep both behind the module seams (do not inline into `main`), so the unit tests that monkeypatch them stay valid. If the live MCP client helper is not yet available in this repo, leave the seams raising `NotImplementedError` with a message pointing at `browser-up` manual use, ship Tasks 1–3 + the registry, and track the live wiring as a follow-up — the deterministic core + the doctor/capture CLIs (with injected fns) are the shippable unit; the raw MCP transport is the only integration-blocked piece.

- [ ] **Step 6: Write `agent/mcp/BROWSER.md`** (operator note):

```markdown
# Browser layer (chrome-devtools-mcp) — operator note

Pinned: `chrome-devtools-mcp@0.6.0`. Egress-proxied, scope-gated, WebRTC-off.

## Leak-test gate (run BEFORE using the browser layer)
    python3 -m amaterasu.agent.browser doctor <apex>
OK => browser exits via the proxy (VPNGate/Proton), not the host. LEAK => the
browser layer is disabled for the run; fix the egress/proxy tier first
(`arsenal/docker/egress-up.sh`, then `docs/egress-bringup.md` §4).

## Assisted capture (bot-locked login)
1. Bring up a real Chrome for the apex (egress-proxied, persistent profile):
       python3 -m amaterasu.agent.browser up --assist <apex> --port 9333
2. Log in each registered user by hand (pass bot-check / CAPTCHA / 2FA).
3. Save each logged-in session into an AuthContext:
       python3 -m amaterasu.agent.browser capture <apex> --name userA --port 9333
   Writes targets/<apex>/sessions/userA.json (gitignored). Reuse it with the
   orchestrator's `--session userA` (Slice 1). Re-capture when
   `python3 -m amaterasu.agent.session doctor <apex>` reports STALE.

The persistent profile at targets/<apex>/chrome-profile/ means you log in once;
the warmed, bot-passed profile persists across runs.
```

(If the `up` subcommand is not wired in Step 5, note in BROWSER.md that `up` is
the follow-up and the operator launches Chrome via `launch_argv` manually for now.)

- [ ] **Step 7: Run the full browser suite + regressions.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_browser.py -q && python3 -m pytest agent/tests -q`
Expected: PASS (browser suite green; no agent regressions).

- [ ] **Step 8: Commit.**

```bash
git add agent/browser.py agent/mcp/amaterasu-mcp.json agent/mcp/BROWSER.md agent/tests/test_browser.py
git commit -m "feat(browser): register pinned chrome-devtools-mcp + operator capture doc"
```

---

## Self-Review

**Spec coverage (Slice 3 portion):** chrome-devtools-mcp registration + pin (§2.3, §4.4) → Task 4. Egress `--proxy-server` + WebRTC-off args + leak-test gate fail-closed (§2.3, §4.1) → Tasks 1–2. `--allowedUrlPattern` scope-gate from apex patterns (§2.3, §4.2) → Task 1. Persistent `--userDataDir` per apex (§2.3, open-decision) → Task 1 (`launch_argv`). Assisted capture: real Chrome launch, operator login, MCP attach, cookie/token extraction → AuthContext (§2.4) → Tasks 3–4 + BROWSER.md. Secret secrecy (§4.3) → capture writes only to `sessions/` (gitignored), out-of-scope cookies/headers dropped. `browser doctor` (§2.3) → Task 2. Producer B (§6) explicitly deferred.

**Placeholder scan:** Task 4 Step 5 deliberately leaves the raw MCP-transport wiring as a directed bind against the repo's existing MCP-call pattern, with an explicit fallback (ship the deterministic core + injected-fn CLIs, track live transport as follow-up). This is the one genuinely integration-blocked seam — real Chrome + real MCP stdio — and it is isolated behind two named functions so nothing else depends on it. Every builder, the leak-test, and the capture transform carry complete code and offline tests.

**Type consistency:** `allowed_url_patterns(list[str]) -> list[str]`, `launch_argv(...) -> list[str]`, `attach_argv(int) -> list[str]` (Task 1) match their uses in Tasks 2 (`_default_browser_ip_fn` calls `launch_argv`) and 4. `capture_session(cookies, network_requests, *, name, origin_apex, note, created_at) -> dict` (Task 3) returns the Slice-1 AuthContext shape consumed by `session.save`/`session.header_args`. `egress_leak_ok(str, str) -> bool` (Task 2) matches its test. `CDP_MCP_PIN` is the single pin token, asserted against the JSON in Task 4.

**Scope:** Slice 3 completes SP1's browser half. The deterministic core (argv/scope builders, leak-test, capture transform) is fully unit-tested offline and independently valuable — it defines and validates every safety-critical flag and the exact cookie/token extraction. The single integration-blocked piece (raw chrome-devtools-mcp stdio transport) is isolated behind two injectable seams with a shippable fallback, so the slice lands testable value without a live Chrome in CI.
