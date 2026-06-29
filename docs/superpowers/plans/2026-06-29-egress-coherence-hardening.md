# Egress Coherence Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the egress layer actually safe and exercised end-to-end — wire the dead leak check into the gate, add a live-wiring smoke harness, make hunt-tool egress deterministic, and clear three coherence/drift items.

**Architecture:** A new `agent/egress_guard.py` owns the real egress verdict (real-IP bootstrap + per-tier reachability+leak check, all I/O injected) and is wired into the orchestrator's existing fail-closed gate. A smoke test drives the real `run()` wiring with only the lowest network primitives faked. The arsenal runner inherits the run's egress tier from an env var so agent-dispatched tools are covered. Three small hygiene tasks (drop the vestigial `rank` phase, a POOL_SIZE invariant test, a RAG drift guard) round it out.

**Tech Stack:** Python 3 stdlib (urllib, hashlib, subprocess) + pytest; `amaterasu.agent.{egress_guard,orchestrator,vpn_check,config}`; `amaterasu.arsenal.{runner}`, `amaterasu.arsenal.egress.config`; `amaterasu.rag.{build,manifest,config}`.

## Global Constraints

- **Tests run INSIDE the repo:** `python3 -m pytest agent/tests …` / `arsenal/tests …` / `rag/tests …` (root `conftest.py` roots imports; no `PYTHONPATH`). Runtime `python3 -m amaterasu.…` runs from the PARENT dir.
- **All network primitives stay injectable**; no test may touch a real network. New default I/O functions are thin wrappers, exercised only via injected fakes.
- **Fail-closed is preserved and strengthened, never loosened.** Any uncertainty → unsafe → gate trips → no dispatch. Specifically: `real_ip is None` → unsafe; exit IP `None` → unsafe; exit IP `== real_ip` → unsafe; unreachable → unsafe.
- **`--egress off` keeps its meaning:** BARE real IP, debug only, hard-refuses a real target without `--i-know-this-leaks`/`allow_bare`. Never change that branch.
- **The gate condition keeps its shape:** `if egress != "off" and not vpn_check_fn(): <skip>` — only `vpn_check_fn` gains teeth.
- **Verbatim values:** `EGRESS_IP_ECHO_URL = "https://api.ipify.org"`; existing `POOL_SIZE = 3`; `HAPROXY_HOST = "haproxy"`, `HAPROXY_PORT = 8888`; `SCAN_CONTAINER = "amaterasu-arsenal-scan"`; env var name `AMATERASU_EGRESS`; RAG manifest at `rag/skill-manifest.json` (gitignored/rebuildable).

---

## File Structure

| File | Responsibility | Tasks |
|------|----------------|-------|
| `arsenal/egress/config.py` | add `EGRESS_IP_ECHO_URL` | 1 |
| `agent/egress_guard.py` (new) | real egress verdict: real-IP bootstrap, per-tier safe check, `build_vpn_check_fn`; default I/O wiring | 1 |
| `agent/tests/test_egress_guard.py` (new) | unit tests for the verdict logic | 1 |
| `agent/orchestrator.py` | build `vpn_check_fn` via egress_guard; set `AMATERASU_EGRESS`; drop `rank` from help | 2, 4, 5 |
| `agent/tests/test_smoke_pipeline.py` (new) | live-wiring smoke over real `run()` | 3 |
| `arsenal/runner.py` | `resolve_egress` + CLI inherits `AMATERASU_EGRESS` | 4 |
| `arsenal/tests/test_runner_egress.py` | tests for `resolve_egress` | 4 |
| `agent/config.py` | `PHASES` without `rank` | 5 |
| `arsenal/tests/test_pool_size_invariant.py` (new) | POOL_SIZE == egress-N service count | 6 |
| `rag/config.py` | add `SKILL_MANIFEST` | 7 |
| `rag/manifest.py` (new) | compute/read/write skill-hash manifest | 7 |
| `rag/build.py` | write manifest after a full ingest | 7 |
| `rag/tests/test_rag_drift.py` (new) | drift guard (skip if manifest absent) | 7 |

---

## Task 1: egress_guard module — the real egress verdict (WS-1 core)

**Files:**
- Modify: `arsenal/egress/config.py` (add one constant)
- Create: `agent/egress_guard.py`
- Create: `agent/tests/test_egress_guard.py`

**Interfaces:**
- Produces:
  - `egress_guard.bootstrap_real_ip(*, bare_fetch_fn) -> str | None`
  - `egress_guard.egress_safe(tier: str, *, real_ip: str | None, connect_fn, proxy_fetch_fn) -> bool`
  - `egress_guard.build_vpn_check_fn(tier: str, *, bare_fetch_fn=None, proxy_fetch_fn=None, connect_fn=None) -> callable` (returns a zero-arg `() -> bool`, caches real_ip + verdict for the run)
  - default I/O: `default_bare_fetch_fn()`, `default_proxy_fetch_fn(tier)`, `default_connect_fn(tier)`, `_http_get(url, *, proxy=None, timeout=5.0)`
- Consumes: `vpn_check.{check_connectivity,egress_public_ip,assert_not_real_ip}`; `egress.config.{EGRESS_IP_ECHO_URL,HAPROXY_HOST,HAPROXY_PORT,PROXY_URL,SCAN_CONTAINER}`

- [ ] **Step 1: Add the IP-echo constant**

In `arsenal/egress/config.py`, after the `SCAN_CONTAINER = "amaterasu-arsenal-scan"` line, add:

```python
# Public-IP echo used by the egress leak check (plain-text body = the caller's
# public IP). Fetched DIRECTLY for the operator's real IP and THROUGH each tier
# for the exit IP; the two must differ or the run fails closed.
EGRESS_IP_ECHO_URL = "https://api.ipify.org"
```

- [ ] **Step 2: Write the failing test**

Create `agent/tests/test_egress_guard.py`:

```python
from amaterasu.agent import egress_guard


def test_bootstrap_real_ip_ok():
    assert egress_guard.bootstrap_real_ip(bare_fetch_fn=lambda: "1.2.3.4") == "1.2.3.4"


def test_bootstrap_real_ip_failure_is_none():
    def boom():
        raise OSError("no network")
    assert egress_guard.bootstrap_real_ip(bare_fetch_fn=boom) is None
    # empty body is also "unknown"
    assert egress_guard.bootstrap_real_ip(bare_fetch_fn=lambda: "") is None


def test_egress_safe_truth_table():
    ok = dict(real_ip="1.1.1.1", connect_fn=lambda: True,
              proxy_fetch_fn=lambda: "9.9.9.9")
    assert egress_guard.egress_safe("proxy", **ok) is True            # reachable + exit != real

    bad_conn = {**ok, "connect_fn": lambda: False}
    assert egress_guard.egress_safe("proxy", **bad_conn) is False     # unreachable

    leak = {**ok, "proxy_fetch_fn": lambda: "1.1.1.1"}
    assert egress_guard.egress_safe("proxy", **leak) is False         # exit == real

    no_real = {**ok, "real_ip": None}
    assert egress_guard.egress_safe("proxy", **no_real) is False      # real ip unknown

    def boom():
        raise OSError("proxy down")
    no_exit = {**ok, "proxy_fetch_fn": boom}
    assert egress_guard.egress_safe("proxy", **no_exit) is False      # exit ip unknown


def test_build_vpn_check_fn_caches_real_ip_and_verdict():
    calls = {"bare": 0, "connect": 0, "proxy": 0}

    def bare():
        calls["bare"] += 1
        return "1.1.1.1"

    def connect():
        calls["connect"] += 1
        return True

    def proxy():
        calls["proxy"] += 1
        return "9.9.9.9"

    check = egress_guard.build_vpn_check_fn(
        "proxy", bare_fetch_fn=bare, connect_fn=connect, proxy_fetch_fn=proxy)
    assert check() is True
    assert check() is True
    assert calls == {"bare": 1, "connect": 1, "proxy": 1}   # all I/O ran once for the run
```

- [ ] **Step 3: Run it to verify it fails**

Run: `python3 -m pytest agent/tests/test_egress_guard.py -v`
Expected: FAIL — `agent.egress_guard` does not exist.

- [ ] **Step 4: Implement the module**

Create `agent/egress_guard.py`:

```python
"""Real egress verdict for the orchestrator gate: confirms the selected tier both
REACHES its exit AND masks the operator's real public IP. Pure logic with all I/O
injected so it is offline-testable; thin default I/O wiring is provided for
production. Fail-closed: any uncertainty resolves to 'unsafe' (False)."""
from __future__ import annotations

import subprocess
import urllib.request

from amaterasu.agent.vpn_check import (assert_not_real_ip, check_connectivity,
                                       egress_public_ip)
from amaterasu.arsenal.egress.config import (EGRESS_IP_ECHO_URL, HAPROXY_HOST,
                                             HAPROXY_PORT, PROXY_URL,
                                             SCAN_CONTAINER)

_UNSET = object()


def _http_get(url: str, *, proxy: str | None = None, timeout: float = 5.0) -> str:
    handler = urllib.request.ProxyHandler(
        {"http": proxy, "https": proxy} if proxy else {})
    opener = urllib.request.build_opener(handler)
    with opener.open(url, timeout=timeout) as resp:
        return resp.read().decode().strip()


def default_bare_fetch_fn():
    """Real public IP — one DIRECT (un-proxied) GET to the IP echo."""
    return lambda: _http_get(EGRESS_IP_ECHO_URL, proxy=None)


def default_proxy_fetch_fn(tier: str):
    """Exit public IP as seen THROUGH `tier`."""
    if tier == "direct":
        # direct tier routes via the proton-egress scan container; the host can't
        # proxy through it, so fetch from INSIDE the container.
        def _fetch() -> str:
            r = subprocess.run(
                ["docker", "exec", SCAN_CONTAINER, "curl", "-s",
                 "--max-time", "5", EGRESS_IP_ECHO_URL],
                capture_output=True, text=True, timeout=8)
            return r.stdout.strip()
        return _fetch
    # proxy tier: haproxy is an HTTP proxy reachable from the host.
    return lambda: _http_get(EGRESS_IP_ECHO_URL, proxy=PROXY_URL)


def default_connect_fn(tier: str):
    """Reachability of `tier`'s exit."""
    if tier == "direct":
        def _up() -> bool:
            r = subprocess.run(["docker", "exec", SCAN_CONTAINER, "true"],
                               capture_output=True, timeout=6)
            return r.returncode == 0
        return _up
    return lambda: check_connectivity(f"{HAPROXY_HOST}:{HAPROXY_PORT}")


def bootstrap_real_ip(*, bare_fetch_fn) -> str | None:
    """The operator's real public IP via one direct fetch; None on any failure
    or empty body (treated as unsafe by egress_safe)."""
    try:
        ip = bare_fetch_fn()
    except Exception:
        return None
    return (ip or "").strip() or None


def egress_safe(tier: str, *, real_ip, connect_fn, proxy_fetch_fn) -> bool:
    """True IFF `tier` is reachable AND its exit public IP differs from real_ip.
    Fail-closed on every uncertainty."""
    if not connect_fn():
        return False
    seen = egress_public_ip(fetch_fn=proxy_fetch_fn)   # catches exceptions -> None
    return assert_not_real_ip(seen, real_ip)


def build_vpn_check_fn(tier: str, *, bare_fetch_fn=None, proxy_fetch_fn=None,
                       connect_fn=None):
    """Return the zero-arg callable the orchestrator passes as vpn_check_fn.
    Bootstraps real_ip once and computes the verdict once, both cached for the run
    (one built fn == one tier)."""
    bare_fetch_fn = bare_fetch_fn or default_bare_fetch_fn()
    proxy_fetch_fn = proxy_fetch_fn or default_proxy_fetch_fn(tier)
    connect_fn = connect_fn or default_connect_fn(tier)
    state = {"real_ip": _UNSET, "verdict": _UNSET}

    def _check() -> bool:
        if state["real_ip"] is _UNSET:
            state["real_ip"] = bootstrap_real_ip(bare_fetch_fn=bare_fetch_fn)
        if state["verdict"] is _UNSET:
            state["verdict"] = egress_safe(
                tier, real_ip=state["real_ip"],
                connect_fn=connect_fn, proxy_fetch_fn=proxy_fetch_fn)
        return state["verdict"]

    return _check
```

Note: `default_bare_fetch_fn()` returns a callable (so `build_vpn_check_fn` treats all three the same way); the test injects a plain callable for `bare_fetch_fn`, which is used directly.

- [ ] **Step 5: Run the test to verify it passes**

Run: `python3 -m pytest agent/tests/test_egress_guard.py -v`
Expected: PASS (4 tests).

- [ ] **Step 6: Commit**

```bash
git add arsenal/egress/config.py agent/egress_guard.py agent/tests/test_egress_guard.py
git commit -m "feat(agent): egress_guard — real reachability+leak verdict (fail-closed, injectable I/O)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 2: Wire egress_guard into the orchestrator gate (WS-1 integration)

**Files:**
- Modify: `agent/orchestrator.py` (the `if vpn_check_fn is None:` block, ~line 144-147)
- Test: `agent/tests/test_orchestrator_egress.py` (extend)

**Interfaces:**
- Consumes: `egress_guard.build_vpn_check_fn` (Task 1).
- Produces: when a caller of `run()` does not pass `vpn_check_fn`, it is built via `build_vpn_check_fn(egress)` (real teeth). Callers that pass `vpn_check_fn` (all tests) are unaffected.

- [ ] **Step 1: Write the failing test**

Append to `agent/tests/test_orchestrator_egress.py`:

```python
def test_default_vpn_check_fn_built_from_egress_guard(monkeypatch):
    # When run() gets no vpn_check_fn, it must build one via egress_guard for the
    # chosen tier (this is the wiring C1 lacked). Spy on the factory.
    from amaterasu.agent import orchestrator, egress_guard
    from amaterasu.agent.provider import FakeProvider
    import tempfile, pathlib

    seen = {}
    def fake_build(tier, **kw):
        seen["tier"] = tier
        return lambda: False          # report down -> recon skipped, fast
    monkeypatch.setattr(egress_guard, "build_vpn_check_fn", fake_build)

    def runner_fn(tool, target):
        class _R: stdout = ""
        return _R()

    with tempfile.TemporaryDirectory() as d:
        orchestrator.run("acme.com", in_scope=["*.acme.com"], base=pathlib.Path(d),
                         provider=FakeProvider([]), runner_fn=runner_fn,
                         query_fn=lambda t: [], phases=["recon"], egress="proxy")
    assert seen["tier"] == "proxy"     # factory called with the run's tier
```

- [ ] **Step 2: Run it to verify it fails**

Run: `python3 -m pytest agent/tests/test_orchestrator_egress.py -k default_vpn_check_fn_built -v`
Expected: FAIL — `run()` still builds the lambda via `check_connectivity(PROXY_URL)`, never calling `egress_guard.build_vpn_check_fn`.

- [ ] **Step 3: Replace the default-builder block**

In `agent/orchestrator.py`, replace:

```python
    if vpn_check_fn is None:
        from amaterasu.agent.vpn_check import check_connectivity
        from amaterasu.arsenal.egress.config import PROXY_URL
        vpn_check_fn = lambda: check_connectivity(PROXY_URL)
```

with:

```python
    if vpn_check_fn is None:
        from amaterasu.agent.egress_guard import build_vpn_check_fn
        vpn_check_fn = build_vpn_check_fn(egress)
```

- [ ] **Step 4: Run the test + the existing egress tests**

Run: `python3 -m pytest agent/tests/test_orchestrator_egress.py agent/tests/test_orchestrator.py -q`
Expected: PASS (the new wiring test + the existing recon/fingerprint gate tests, which inject their own `vpn_check_fn` and are unaffected).

- [ ] **Step 5: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_orchestrator_egress.py
git commit -m "fix(agent): build the gate's vpn_check_fn via egress_guard (reachability + real leak check)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 3: Live-wiring smoke harness (WS-2)

**Files:**
- Create: `agent/tests/test_smoke_pipeline.py`

**Interfaces:**
- Consumes: the REAL `run()` default `vpn_check_fn` (Task 2) + `egress_guard._http_get` + `vpn_check.check_connectivity`'s subprocess. Stubs only those lowest primitives.

- [ ] **Step 1: Write the smoke test**

Create `agent/tests/test_smoke_pipeline.py`:

```python
"""Live-wiring smoke: drive the REAL run() (real default vpn_check_fn built by
egress_guard, real _build_runner_fn-style runner injection, real phase machine +
gates) with ONLY the lowest network primitives faked. This is the harness that
would have caught C1 — it does NOT inject vpn_check_fn."""
import pathlib
import tempfile

from amaterasu.agent import egress_guard, vpn_check, orchestrator
from amaterasu.agent.provider import FakeProvider


class _Res:
    def __init__(self, out=""):
        self.stdout = out


def _runner_fn(tool, target):
    # subfinder yields one in-scope host; everything else is empty.
    return _Res("api.acme.com\n") if tool == "subfinder" else _Res("")


def _fake_http_get(real_ip, vpn_ip):
    # proxy=None -> real IP; proxy set -> exit IP seen through the tier.
    def _get(url, *, proxy=None, timeout=5.0):
        return real_ip if proxy is None else vpn_ip
    return _get


def _fake_nc(returncode):
    def _run(argv, *a, **k):
        class _P:
            pass
        p = _P()
        p.returncode = returncode
        p.stdout = b""
        p.stderr = b""
        return p
    return _run


def _run_once(monkeypatch, *, nc_rc, real_ip, vpn_ip):
    monkeypatch.setattr(egress_guard, "_http_get", _fake_http_get(real_ip, vpn_ip))
    monkeypatch.setattr(vpn_check.subprocess, "run", _fake_nc(nc_rc))
    with tempfile.TemporaryDirectory() as d:
        return orchestrator.run(
            "acme.com", in_scope=["*.acme.com"], base=pathlib.Path(d),
            provider=FakeProvider([]), runner_fn=_runner_fn,
            query_fn=lambda t: [], phases=["recon", "fingerprint"],
            egress="proxy")   # no vpn_check_fn -> real egress_guard path


def test_smoke_healthy_egress_discovers_hosts(monkeypatch):
    apex = _run_once(monkeypatch, nc_rc=0, real_ip="1.1.1.1", vpn_ip="9.9.9.9")
    hosts = [s["host"] for s in apex.state["subdomains"]]
    assert "api.acme.com" in hosts        # recon ran: reachable + exit != real


def test_smoke_unreachable_egress_skips_recon(monkeypatch):
    apex = _run_once(monkeypatch, nc_rc=1, real_ip="1.1.1.1", vpn_ip="9.9.9.9")
    assert apex.state["subdomains"] == []  # gate tripped: unreachable


def test_smoke_leaking_egress_skips_recon(monkeypatch):
    # nc succeeds (reachable) but exit IP == real IP -> leak -> gate must trip.
    apex = _run_once(monkeypatch, nc_rc=0, real_ip="1.1.1.1", vpn_ip="1.1.1.1")
    assert apex.state["subdomains"] == []  # proves the LEAK check is wired, not just reachability
```

- [ ] **Step 2: Run the smoke test**

Run: `python3 -m pytest agent/tests/test_smoke_pipeline.py -v`
Expected: PASS (3 tests). If `test_smoke_leaking_egress_skips_recon` FAILS, the leak check is not actually wired (regression in Task 1/2) — fix there, not here.

- [ ] **Step 3: Commit**

```bash
git add agent/tests/test_smoke_pipeline.py
git commit -m "test(agent): live-wiring smoke harness over the real egress gate (catches C1-class bugs)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 4: Deterministic hunt-tool egress (WS-3)

**Files:**
- Modify: `arsenal/runner.py` (add `resolve_egress`, change CLI default + resolution)
- Modify: `agent/orchestrator.py` (`main()` sets `AMATERASU_EGRESS`)
- Test: `arsenal/tests/test_runner_egress.py` (extend)

**Interfaces:**
- Produces: `arsenal.runner.resolve_egress(cli_value: str | None) -> str` — returns the CLI value when given, else `os.environ["AMATERASU_EGRESS"]`, else `"off"`.
- Consumes: env var `AMATERASU_EGRESS` set by the orchestrator.

- [ ] **Step 1: Write the failing test**

Append to `arsenal/tests/test_runner_egress.py`:

```python
def test_resolve_egress_explicit_wins(monkeypatch):
    from amaterasu.arsenal.runner import resolve_egress
    monkeypatch.setenv("AMATERASU_EGRESS", "proxy")
    assert resolve_egress("direct") == "direct"      # explicit CLI overrides env


def test_resolve_egress_inherits_env(monkeypatch):
    from amaterasu.arsenal.runner import resolve_egress
    monkeypatch.setenv("AMATERASU_EGRESS", "proxy")
    assert resolve_egress(None) == "proxy"           # omitted -> run's tier


def test_resolve_egress_defaults_off_when_unset(monkeypatch):
    from amaterasu.arsenal.runner import resolve_egress
    monkeypatch.delenv("AMATERASU_EGRESS", raising=False)
    assert resolve_egress(None) == "off"             # standalone, env unset -> off (back-compat)
```

- [ ] **Step 2: Run it to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_runner_egress.py -k resolve_egress -v`
Expected: FAIL — `resolve_egress` does not exist.

- [ ] **Step 3: Add `resolve_egress` and use it in the CLI**

In `arsenal/runner.py`: ensure `import os` is present at the top (add it if missing). Add the helper near `tool_binary`:

```python
def resolve_egress(cli_value: str | None) -> str:
    """The effective egress tier for a runner invocation. An explicit --egress wins;
    otherwise inherit the run's tier from AMATERASU_EGRESS (set by the orchestrator);
    otherwise 'off' (standalone, back-compat)."""
    return cli_value if cli_value is not None else os.environ.get("AMATERASU_EGRESS", "off")
```

Change the argparse default from `"off"` to `None`:

```python
    pr.add_argument("--egress", choices=["proxy", "direct", "off"], default=None,
                    help="egress tier: proxy=VPNGate rotation (recon), "
                         "direct=ProtonVPN (PoC/cred), off=BARE real IP (debug). "
                         "Unset = inherit AMATERASU_EGRESS (the run's tier), else off.")
```

In the `if a.command == "run":` block, resolve the tier as the FIRST line (before the `a.egress == "proxy"` check):

```python
    if a.command == "run":
        a.egress = resolve_egress(a.egress)
        sc = scope_check_from_patterns(a.allow.split(",")) if a.allow else None
        if a.egress == "proxy":
```

- [ ] **Step 4: Orchestrator exports the run tier**

In `agent/orchestrator.py` `main()`, immediately after `args = _build_parser().parse_args(argv)`, add:

```python
    os.environ["AMATERASU_EGRESS"] = args.egress   # agent-dispatched tools inherit the run's tier
```

(`os` is already imported in `orchestrator.py`.)

- [ ] **Step 5: Run the tests**

Run: `python3 -m pytest arsenal/tests/test_runner_egress.py agent/tests/test_orchestrator.py -q`
Expected: PASS (3 new resolve tests + orchestrator regression).

- [ ] **Step 6: Commit**

```bash
git add arsenal/runner.py agent/orchestrator.py arsenal/tests/test_runner_egress.py
git commit -m "fix(arsenal): hunt tools inherit the run's egress tier (AMATERASU_EGRESS) instead of falling to off

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 5: Drop the vestigial `rank` phase (WS-4a)

**Files:**
- Modify: `agent/config.py` (`PHASES`)
- Modify: `agent/orchestrator.py` (any `--phases` help text mentioning rank)
- Test: `agent/tests/test_config.py` (create if absent, else extend)

**Interfaces:** none (removal only). Ranking remains unconditional (already so since the always-rank change).

- [ ] **Step 1: Confirm `rank` is truly vestigial**

Run: `grep -rn '"rank"' agent/ | grep -v test`
Expected: the ONLY hit is the `PHASES` list in `agent/config.py`. There must be NO `"rank" in phases` check and NO `_set_phase("rank")`. If any other reference exists, STOP — `rank` is not vestigial; report it instead of deleting.

- [ ] **Step 2: Write the failing test**

Create or append `agent/tests/test_config.py`:

```python
from amaterasu.agent.config import PHASES


def test_rank_is_not_a_selectable_phase():
    # ranking is unconditional (within-host worklist); 'rank' must not be advertised
    assert "rank" not in PHASES


def test_phases_are_the_real_phase_machine_steps():
    assert PHASES == ["recon", "fingerprint", "triage", "cve_analyst",
                      "hunt", "validate", "report"]
```

- [ ] **Step 3: Run it to verify it fails**

Run: `python3 -m pytest agent/tests/test_config.py -v`
Expected: FAIL — `"rank"` is still in `PHASES`.

- [ ] **Step 4: Remove `rank`**

In `agent/config.py`, change:

```python
PHASES = ["recon", "fingerprint", "rank", "triage", "cve_analyst", "hunt", "validate", "report"]
```

to:

```python
PHASES = ["recon", "fingerprint", "triage", "cve_analyst", "hunt", "validate", "report"]
```

In `agent/orchestrator.py`, if the `--phases` argparse help string lists phase names including `rank`, remove `rank` from that help text (find with `grep -n 'phases' agent/orchestrator.py`). If it does not enumerate phases, leave it.

- [ ] **Step 5: Run the test + the phase-machine regression**

Run: `python3 -m pytest agent/tests/test_config.py agent/tests/test_orchestrator.py agent/tests/test_orchestrator_phases.py -q`
Expected: PASS (rank gone; the phase machine still ranks within-host worklists, which is unconditional and unaffected).

- [ ] **Step 6: Commit**

```bash
git add agent/config.py agent/orchestrator.py agent/tests/test_config.py
git commit -m "chore(agent): drop the vestigial 'rank' phase (ranking is unconditional now)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 6: POOL_SIZE invariant guard (WS-4b)

**Files:**
- Create: `arsenal/tests/test_pool_size_invariant.py`

**Interfaces:**
- Consumes: `arsenal/egress/config.py POOL_SIZE`; `arsenal/docker/docker-compose.yml`.

- [ ] **Step 1: Write the test**

Create `arsenal/tests/test_pool_size_invariant.py`:

```python
"""POOL_SIZE must equal the number of egress-N services in docker-compose.yml.
CLAUDE.md states this invariant; this guard makes the drift fail loudly."""
import re
from pathlib import Path

from amaterasu.arsenal.egress.config import POOL_SIZE

_COMPOSE = Path(__file__).resolve().parents[1] / "docker" / "docker-compose.yml"


def test_pool_size_matches_egress_service_count():
    text = _COMPOSE.read_text()
    # service keys are 2-space-indented under `services:`; match `  egress-<n>:`
    services = set(re.findall(r"^\s{2}(egress-\d+):", text, flags=re.MULTILINE))
    assert services, "no egress-N services found in docker-compose.yml"
    assert len(services) == POOL_SIZE, (
        f"POOL_SIZE={POOL_SIZE} but compose has {len(services)} egress services "
        f"({sorted(services)}) — keep them in sync (CLAUDE.md invariant)")
```

- [ ] **Step 2: Run it**

Run: `python3 -m pytest arsenal/tests/test_pool_size_invariant.py -v`
Expected: PASS (POOL_SIZE=3 matches the three `egress-1/2/3` services; `proton-egress` is not counted — it lacks the `egress-<digit>` shape). If it FAILS, the repo already has drift — report the mismatch; do not edit compose or POOL_SIZE to force green without confirming which is correct.

- [ ] **Step 3: Commit**

```bash
git add arsenal/tests/test_pool_size_invariant.py
git commit -m "test(arsenal): guard the POOL_SIZE == egress-N service-count invariant

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 7: RAG drift guard (WS-4c)

**Files:**
- Modify: `rag/config.py` (add `SKILL_MANIFEST`)
- Create: `rag/manifest.py`
- Modify: `rag/build.py` (write manifest after a full ingest)
- Create: `rag/tests/test_rag_drift.py`

**Interfaces:**
- Produces:
  - `rag.config.SKILL_MANIFEST: Path`
  - `rag.manifest.compute_skill_hashes() -> dict[str, str]` (relpath → sha256, sorted)
  - `rag.manifest.write_manifest() -> None`
  - `rag.manifest.read_manifest() -> dict[str, str] | None` (None if absent)
- Consumes: `rag.config.{ARSENAL_SKILLS, SKILL_MANIFEST}`.

- [ ] **Step 1: Add the manifest path**

In `rag/config.py`, after the `ARSENAL_SKILLS = _PKG / "arsenal" / "skills"` line, add:

```python
# Hash manifest of the ingested skill files; lets a test detect skills edited
# without a re-ingest. Rebuilt by `rag.build ingest`; gitignored like the index.
SKILL_MANIFEST = RAG_DIR / "skill-manifest.json"
```

- [ ] **Step 2: Write the failing test**

Create `rag/tests/test_rag_drift.py`:

```python
import json

import pytest

from amaterasu.rag import manifest
from amaterasu.rag.config import SKILL_MANIFEST


def test_compute_skill_hashes_is_stable_and_nonempty():
    h1 = manifest.compute_skill_hashes()
    h2 = manifest.compute_skill_hashes()
    assert h1 and h1 == h2                       # deterministic, covers real skills
    assert all(len(v) == 64 for v in h1.values())  # sha256 hex


def test_skill_index_is_not_drifted():
    stored = manifest.read_manifest()
    if stored is None:
        pytest.skip("no skill manifest yet — run `python3 -m amaterasu.rag.build ingest`")
    current = manifest.compute_skill_hashes()
    assert current == stored, (
        "skills changed since last ingest — run `python3 -m amaterasu.rag.build ingest`")


def test_write_then_read_roundtrip(tmp_path, monkeypatch):
    target = tmp_path / "skill-manifest.json"
    monkeypatch.setattr(manifest, "SKILL_MANIFEST", target)
    manifest.write_manifest()
    assert json.loads(target.read_text()) == manifest.compute_skill_hashes()
    assert manifest.read_manifest() == manifest.compute_skill_hashes()
```

- [ ] **Step 3: Run it to verify it fails**

Run: `python3 -m pytest rag/tests/test_rag_drift.py -v`
Expected: FAIL — `rag.manifest` does not exist.

- [ ] **Step 4: Implement `rag/manifest.py`**

Create `rag/manifest.py`:

```python
"""Skill-file hash manifest: detect SKILL.md edits made without re-ingesting the
RAG index (a stale index serves outdated guidance)."""
from __future__ import annotations

import hashlib
import json

from amaterasu.rag.config import ARSENAL_SKILLS, SKILL_MANIFEST


def compute_skill_hashes() -> dict[str, str]:
    """relpath (under ARSENAL_SKILLS) -> sha256 for every SKILL.md, sorted."""
    out: dict[str, str] = {}
    for skill_md in sorted(ARSENAL_SKILLS.glob("*/SKILL.md")):
        rel = str(skill_md.relative_to(ARSENAL_SKILLS))
        out[rel] = hashlib.sha256(skill_md.read_bytes()).hexdigest()
    return out


def write_manifest() -> None:
    SKILL_MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    SKILL_MANIFEST.write_text(json.dumps(compute_skill_hashes(), indent=2, sort_keys=True))


def read_manifest() -> dict[str, str] | None:
    if not SKILL_MANIFEST.exists():
        return None
    return json.loads(SKILL_MANIFEST.read_text())
```

- [ ] **Step 5: Write the manifest after a full ingest**

In `rag/build.py`, inside `main()`, in the `if args.command in ("ingest", "reindex"):` block, after the `print(f"Ingested {n} chunks. …")` line, add:

```python
        if args.limit is None:        # only a COMPLETE ingest yields a valid manifest
            from amaterasu.rag.manifest import write_manifest
            write_manifest()
```

- [ ] **Step 6: Run the test to verify it passes**

Run: `python3 -m pytest rag/tests/test_rag_drift.py -v`
Expected: PASS — roundtrip + compute tests pass; the drift test SKIPS if no manifest exists yet (offline-green), or passes if a manifest is present and matches.

- [ ] **Step 7: Commit**

```bash
git add rag/config.py rag/manifest.py rag/build.py rag/tests/test_rag_drift.py
git commit -m "feat(rag): skill-hash manifest + drift guard (fail loudly when skills change without re-ingest)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Task 8: Whole-batch verification

**Files:** none (verification only).

- [ ] **Step 1: Full offline suite**

Run: `python3 -m pytest arsenal/tests rag/tests agent/tests plugin/tests -q`
Expected: all green (egress_guard, smoke harness, runner resolve, config/rank, pool-size, rag drift + everything pre-existing).

- [ ] **Step 2: Confirm the gate now passes when egress is genuinely healthy (the C1 fix is real)**

Run:
```bash
python3 -c "
from amaterasu.agent import egress_guard
fn = egress_guard.build_vpn_check_fn('proxy',
        bare_fetch_fn=lambda: '1.1.1.1',
        connect_fn=lambda: True,
        proxy_fetch_fn=lambda: '9.9.9.9')
print('healthy ->', fn())          # must be True (was effectively always False under C1)
fn2 = egress_guard.build_vpn_check_fn('proxy',
        bare_fetch_fn=lambda: '1.1.1.1',
        connect_fn=lambda: True,
        proxy_fetch_fn=lambda: '1.1.1.1')
print('leak ->', fn2())            # must be False
"
```
Expected: `healthy -> True` and `leak -> False`.

- [ ] **Step 3: (No commit — verification task.)**

---

## Self-Review notes (for the executor)

- **Spec coverage:** WS-1→T1+T2, WS-2→T3, WS-3→T4, WS-4a→T5, WS-4b→T6, WS-4c→T7, acceptance→T8.
- **Fail-closed:** every uncertainty in `egress_safe`/`bootstrap_real_ip` returns False/None → gate trips (tested in T1 truth table + T3 smoke leak/unreachable branches).
- **Type consistency:** `build_vpn_check_fn(tier, *, bare_fetch_fn, proxy_fetch_fn, connect_fn) -> callable`, `egress_safe(tier, *, real_ip, connect_fn, proxy_fetch_fn) -> bool`, `bootstrap_real_ip(*, bare_fetch_fn) -> str|None`, `resolve_egress(cli_value)->str`, `compute_skill_hashes()->dict[str,str]` are named identically across Interfaces, tests, and implementations.
- **No loosening:** the gate condition shape and the `--egress off` bare-refuse branch are untouched; T2 only swaps how `vpn_check_fn` is built; T4 only changes the *default* when `--egress` is omitted (off-when-env-unset preserves standalone back-compat).
- **Offline:** T3 stubs only `egress_guard._http_get` + `vpn_check.subprocess.run`; no test hits a real network or docker.
- **direct tier:** its leak check uses `docker exec SCAN_CONTAINER` (the only place the host can observe the direct exit); not unit-exercised live here (no container in CI) but the pure verdict logic is tier-agnostic and fully tested via injected fakes.
