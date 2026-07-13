# amaterasu local-target capability Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let the deterministic pipeline hunt a loopback HTTP host on a nonstandard port (Juice Shop @ `http://localhost:3000`) so the eval Tier B baseline can run — default-preserving for existing internet targets.

**Architecture:** Two env-driven mechanisms (mirroring the existing `AMATERASU_EGRESS` env pattern). M1: a `target_url(host)` resolver reads `AMATERASU_TARGET_BASE`; when set it replaces the hardcoded `https://<host>` in recon/fingerprint and seeds the hunt ROE with the origin. M2: the arsenal runner executes loopback targets on the host (no `docker exec`), since loopback can't leak and the recon tools are on the host PATH.

**Tech Stack:** Python 3 stdlib; existing `amaterasu.agent.{recon,fingerprint,dispatch,orchestrator}` and `amaterasu.arsenal.runner`.

## Global Constraints

- **Default-preserving:** with `AMATERASU_TARGET_BASE` unset and a non-loopback target, EVERY behavior is byte-identical to today (`https://<host>`, `docker exec` in the arsenal container, egress gate). Each task must include a test proving the unset/external path is unchanged.
- **Loopback set** (reuse `arsenal/runner.py:_is_loopback_target`, added earlier): hostname `localhost`, `*.localhost`, IPv4 `127.0.0.0/8`, IPv6 `::1`. M2 host-exec triggers ONLY for a loopback target under `--egress off`.
- Env pattern: the orchestrator sets `AMATERASU_TARGET_BASE` from `--target-base` (same way it already sets `AMATERASU_EGRESS`). Consumers read the env; no new signature threading through `run()`/`discover()`/`collect()`.
- Commit only explicit paths (never `git add -A`). Commit messages end with `Co-Authored-By: Claude Fable 5 <noreply@anthropic.com>`.
- Run the touched package's suite before each commit; nothing may regress.

---

## File Structure

```
agent/targeturl.py            # NEW: target_url(host, base=None) resolver
agent/recon.py                # MODIFY: recon fetch uses target_url
agent/fingerprint.py          # MODIFY: collect() target uses target_url
agent/dispatch.py             # MODIFY: build_roe appends origin line when env set
agent/orchestrator.py         # MODIFY: --target-base CLI → sets AMATERASU_TARGET_BASE
arsenal/runner.py             # MODIFY: loopback target → host-exec (HOST_EXEC sentinel)
eval/run_eval.py              # MODIFY: pass --target-base; base URL http; (revert :80)
eval/targets/docker-compose.yml  # MODIFY: back to 127.0.0.1:3000:3000
eval/README.md                # MODIFY: note --target-base + loopback host-exec
```

---

## Task 1: `target_url` resolver

**Files:**
- Create: `agent/targeturl.py`
- Test: `agent/tests/test_targeturl.py`

**Interfaces:**
- Produces: `target_url(host: str, base: str | None = None) -> str` — returns `base` if given, else `os.environ.get("AMATERASU_TARGET_BASE")` if set, else `"https://" + host`.

- [ ] **Step 1: Write the failing test** (`agent/tests/test_targeturl.py`)

```python
import os
import pytest
from amaterasu.agent.targeturl import target_url


def test_default_is_https_host(monkeypatch):
    monkeypatch.delenv("AMATERASU_TARGET_BASE", raising=False)
    assert target_url("example.com") == "https://example.com"


def test_env_override(monkeypatch):
    monkeypatch.setenv("AMATERASU_TARGET_BASE", "http://localhost:3000")
    assert target_url("localhost") == "http://localhost:3000"


def test_explicit_base_wins_over_env(monkeypatch):
    monkeypatch.setenv("AMATERASU_TARGET_BASE", "http://localhost:3000")
    assert target_url("x", base="http://127.0.0.1:8080") == "http://127.0.0.1:8080"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_targeturl.py -v`
Expected: FAIL — `ModuleNotFoundError: amaterasu.agent.targeturl`

- [ ] **Step 3: Implement** (`agent/targeturl.py`)

```python
"""Resolve the base URL a deterministic tool should target for a host.

Default is `https://<host>` (every existing internet target is unchanged). A
run-level override `AMATERASU_TARGET_BASE` (set by the orchestrator from
--target-base) lets the pipeline point at a loopback / HTTP / nonstandard-port
target, e.g. the eval harness's `http://localhost:3000`."""
from __future__ import annotations

import os


def target_url(host: str, base: str | None = None) -> str:
    base = base or os.environ.get("AMATERASU_TARGET_BASE")
    return base if base else "https://" + host
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_targeturl.py -v`
Expected: PASS (3 passed)

- [ ] **Step 5: Commit**

```bash
git add agent/targeturl.py agent/tests/test_targeturl.py
git commit -m "feat(target): target_url resolver (AMATERASU_TARGET_BASE override)"
```

---

## Task 2: recon + fingerprint use `target_url`

**Files:**
- Modify: `agent/recon.py` (the fetch at the html-discovery step, currently `runner_fn("fetch", "https://" + h)`)
- Modify: `agent/fingerprint.py` (`collect`, currently `target = "https://" + host`)
- Test: `agent/tests/test_target_base_wiring.py`

**Interfaces:**
- Consumes: `target_url` (Task 1).
- Behavior: with the env unset, both call sites still produce `https://<host>`; with the env set, they produce the override.

- [ ] **Step 1: Write the failing test** (`agent/tests/test_target_base_wiring.py`)

```python
import amaterasu.agent.fingerprint as fp


class _Rec:
    def __init__(self): self.targets = []
    def __call__(self, tool, target):
        self.targets.append((tool, target))
        class R: stdout = "{}"; ran = True; stderr = ""
        return R()


def test_fingerprint_uses_env_base(monkeypatch):
    monkeypatch.setenv("AMATERASU_TARGET_BASE", "http://localhost:3000")
    rec = _Rec()
    fp.collect("localhost", runner_fn=rec, in_scope_fn=lambda u: True)
    # httpx-fp is the first call; its target must be the override, not https://
    assert rec.targets[0] == ("httpx-fp", "http://localhost:3000")


def test_fingerprint_default_https(monkeypatch):
    monkeypatch.delenv("AMATERASU_TARGET_BASE", raising=False)
    rec = _Rec()
    fp.collect("example.com", runner_fn=rec, in_scope_fn=lambda u: True)
    assert rec.targets[0] == ("httpx-fp", "https://example.com")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_target_base_wiring.py -v`
Expected: FAIL — `test_fingerprint_uses_env_base` gets `https://localhost`.

- [ ] **Step 3: Implement**

In `agent/fingerprint.py`, add the import near the top (with the other `from amaterasu.agent...` imports if present, else after stdlib imports):
```python
from amaterasu.agent.targeturl import target_url
```
Replace the line `target = "https://" + host` in `collect` with:
```python
    target = target_url(host)
```

In `agent/recon.py`, add near the top:
```python
from amaterasu.agent.targeturl import target_url
```
Replace `res = runner_fn("fetch", "https://" + h)` with:
```python
            res = runner_fn("fetch", target_url(h))
```
(Leave the scheme-agnostic `gate.allows("https://" + h)` check as-is — the gate matches on hostname and strips the scheme/port.)

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_target_base_wiring.py -v`
Expected: PASS (2 passed)

- [ ] **Step 5: Regression check + commit**

Run: `python3 -m pytest agent/tests/test_recon_localhost.py agent/tests/test_analyst_recon.py -q`
Expected: PASS.

```bash
git add agent/fingerprint.py agent/recon.py agent/tests/test_target_base_wiring.py
git commit -m "feat(target): recon + fingerprint honor AMATERASU_TARGET_BASE"
```

---

## Task 3: orchestrator `--target-base` + hunt ROE origin

**Files:**
- Modify: `agent/dispatch.py` (`build_roe` appends an origin line when the env is set)
- Modify: `agent/orchestrator.py` (add `--target-base`; set `AMATERASU_TARGET_BASE` in the env when provided, next to where `AMATERASU_EGRESS` is set / in `main`)
- Test: `agent/tests/test_roe_target_base.py`

**Interfaces:**
- `build_roe(in_scope)` unchanged signature; when `AMATERASU_TARGET_BASE` is set it appends a line: `- TARGET ORIGIN: <base> — hunt this exact origin (scheme+port); do not assume https or default ports.`

- [ ] **Step 1: Write the failing test** (`agent/tests/test_roe_target_base.py`)

```python
from amaterasu.agent.dispatch import build_roe


def test_roe_includes_origin_when_env_set(monkeypatch):
    monkeypatch.setenv("AMATERASU_TARGET_BASE", "http://localhost:3000")
    roe = build_roe(["localhost"])
    assert "http://localhost:3000" in roe
    assert "TARGET ORIGIN" in roe


def test_roe_no_origin_line_when_unset(monkeypatch):
    monkeypatch.delenv("AMATERASU_TARGET_BASE", raising=False)
    roe = build_roe(["example.com"])
    assert "TARGET ORIGIN" not in roe
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_roe_target_base.py -v`
Expected: FAIL — no `TARGET ORIGIN` line.

- [ ] **Step 3: Implement**

In `agent/dispatch.py`, add `import os` at the top if absent, and change `build_roe`:
```python
def build_roe(in_scope: list[str]) -> str:
    roe = _ROE.format(hosts=", ".join(in_scope))
    base = os.environ.get("AMATERASU_TARGET_BASE")
    if base:
        roe += (f"- TARGET ORIGIN: {base} — hunt this exact origin (scheme+port); "
                "do not assume https or default ports.\n")
    return roe
```

In `agent/orchestrator.py`: add the CLI arg in `_build_parser` (near `--egress`):
```python
    p.add_argument("--target-base", default=None,
                   help="Override the target base URL (scheme+port) for a single "
                        "known host, e.g. http://localhost:3000. Replaces the default "
                        "https://<host> in recon/fingerprint/hunt. For loopback/HTTP/"
                        "nonstandard-port targets (eval harness).")
```
In `main` (where `args` is parsed and other env like egress is arranged — search for `AMATERASU_EGRESS` or the start of `main`), set the env when provided:
```python
    if args.target_base:
        os.environ["AMATERASU_TARGET_BASE"] = args.target_base
```
(Ensure `import os` exists in orchestrator.py — it does; if not, add it.)

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_roe_target_base.py -v`
Expected: PASS (2 passed)

- [ ] **Step 5: Regression check + commit**

Run: `python3 -m pytest agent/tests/test_dispatch.py -q`
Expected: PASS.

```bash
git add agent/dispatch.py agent/orchestrator.py agent/tests/test_roe_target_base.py
git commit -m "feat(target): --target-base CLI + hunt ROE origin line"
```

---

## Task 4: arsenal runner — loopback host-exec

**Files:**
- Modify: `arsenal/runner.py` (`HOST_EXEC` sentinel; `_default_exec` + `exec_with_timeout` run on host when container is the sentinel; `run_tool` selects it for a loopback target under `--egress off`)
- Test: `arsenal/tests/test_host_exec_loopback.py`

**Interfaces:**
- Produces: module-level `HOST_EXEC = "__host__"` in `arsenal/runner.py`.
- Behavior: `run_tool(..., egress="off")` with a loopback target invokes `exec_fn(parts, container=HOST_EXEC, ...)`; with an external target it invokes `exec_fn(parts, container=CONTAINER, ...)` (unchanged). When `container == HOST_EXEC`, the exec runs `parts` directly (no `docker exec`).

- [ ] **Step 1: Write the failing test** (`arsenal/tests/test_host_exec_loopback.py`)

```python
from amaterasu.arsenal.runner import run_tool, HOST_EXEC, CONTAINER


def _capture_exec():
    seen = {}
    def _exec(parts, *, container=CONTAINER, env=None, timeout=None):
        seen["container"] = container
        seen["parts"] = parts
        return 0, "{}", ""
    return _exec, seen


def test_loopback_runs_on_host(monkeypatch):
    exec_fn, seen = _capture_exec()
    run_tool("httpx-fp", "http://localhost:3000", egress="off",
             scope_check=lambda t, sf: True, exec_fn=exec_fn)
    assert seen["container"] == HOST_EXEC


def test_external_runs_in_container(monkeypatch):
    exec_fn, seen = _capture_exec()
    # external under egress off is normally refused; allow_bare to reach exec
    run_tool("httpx-fp", "https://example.com", egress="off", allow_bare=True,
             scope_check=lambda t, sf: True, exec_fn=exec_fn)
    assert seen["container"] == CONTAINER


def test_host_exec_default_exec_no_docker(monkeypatch):
    # _default_exec with the HOST_EXEC sentinel must not prefix `docker exec`.
    import amaterasu.arsenal.runner as r
    calls = {}
    def fake_run(full, **kw):
        calls["full"] = full
        class P: returncode = 0; stdout = "ok"; stderr = ""
        return P()
    monkeypatch.setattr(r.subprocess, "run", fake_run)
    r._default_exec(["echo", "hi"], container=r.HOST_EXEC)
    assert calls["full"][:2] != ["docker", "exec"]
    assert calls["full"] == ["echo", "hi"]
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest arsenal/tests/test_host_exec_loopback.py -v`
Expected: FAIL — `HOST_EXEC` undefined; loopback still routes to `CONTAINER`.

- [ ] **Step 3: Implement** in `arsenal/runner.py`

Add the sentinel near the top-level constants (after the `CONTAINER` import/definition is in scope):
```python
HOST_EXEC = "__host__"   # sentinel: run the tool directly on the host, not docker exec
```

In `_default_exec`, before building `full = ["docker", "exec"]`, short-circuit the sentinel:
```python
def _default_exec(parts: list[str], *, container: str = CONTAINER,
                  env: dict | None = None,
                  timeout: float | None = None) -> tuple[int, str, str]:
    import os
    if container == HOST_EXEC:
        full = list(parts)
    else:
        full = ["docker", "exec"]
        for k, v in (env or {}).items():
            full += ["-e", f"{k}={v}"]
        full += [container] + parts
    try:
        p = subprocess.run(full, capture_output=True, text=True,
                           encoding="utf-8", errors="replace",
                           env={**os.environ, **(env or {})}, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout if isinstance(exc.stdout, str) else (
            exc.stdout.decode("utf-8", "replace") if exc.stdout else "")
        return 124, out, f"timeout after {timeout}s"
    return p.returncode, p.stdout, p.stderr
```
Apply the SAME sentinel short-circuit inside `exec_with_timeout`'s inner `_exec` (build `full = list(parts)` when `container == HOST_EXEC`, else the `docker exec` path; pass env into the host subprocess via `env={**os.environ, **(env or {})}`).

In `run_tool`, after `plan = plan_egress(tool, cmd, egress, main_container=CONTAINER)` and before the exec call, override the container for loopback:
```python
        container = plan.container
        if egress == "off" and _is_loopback_target(target):
            container = HOST_EXEC
```
and change the exec invocation to pass `container=container` (instead of `plan.container`). Locate the existing `exec_fn(plan.argv, ...)` call and thread `container=container`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest arsenal/tests/test_host_exec_loopback.py -v`
Expected: PASS (3 passed)

- [ ] **Step 5: Regression check + commit**

Run: `python3 -m pytest arsenal/tests -q`
Expected: PASS (no regression, incl. the B2 loopback tests).

```bash
git add arsenal/runner.py arsenal/tests/test_host_exec_loopback.py
git commit -m "feat(arsenal): run loopback targets on the host (not docker exec)"
```

---

## Task 5: eval wiring + live baseline

**Files:**
- Modify: `eval/targets/docker-compose.yml` (back to `127.0.0.1:3000:3000`, no port-80)
- Modify: `eval/run_eval.py` (`main()`: base URL `http://localhost:3000`; add `--target-base http://localhost:3000` to the orchestrator argv)
- Modify: `eval/README.md` (replace the port-80 note with the `--target-base` + loopback host-exec explanation)
- Test: re-run `eval/tests` (Tier A unaffected) + the live baseline (controller)

- [ ] **Step 1: Revert compose to 3000** (`eval/targets/docker-compose.yml`)

```yaml
services:
  juice-shop:
    image: bkimminich/juice-shop:v17.1.1
    ports:
      - "127.0.0.1:3000:3000"
    restart: "no"
```

- [ ] **Step 2: Update `run_eval.py` `main()`**

Set `base = "http://localhost:3000"`.
In `_default_pipeline_fn`, add `--target-base`, `"http://localhost:3000"` to the argv list (after `--burp`, `"off"`), so the orchestrator sets the env:
```python
[sys.executable, "-m", "amaterasu.agent.orchestrator", "localhost",
 "--scope", str(scope_file), "--egress", "off",
 "--phases", "recon,fingerprint,triage,hunt", "--burp", "off",
 "--target-base", "http://localhost:3000",
 "--out-dir", str(workdir)]
```

- [ ] **Step 3: Update `eval/README.md`** — replace the port-80 note with:
```markdown
The pipeline reaches Juice Shop via `--target-base http://localhost:3000`
(recon/fingerprint/hunt target that exact origin) and runs loopback tools on the
host (not the arsenal container). No privileged ports; Juice Shop stays on 3000.
```

- [ ] **Step 4: Eval suite stays green**

Run: `python3 -m pytest eval/tests -q`
Expected: 17 passed (Tier A injects fakes — unaffected).

- [ ] **Step 5: Commit the wiring**

```bash
git add eval/targets/docker-compose.yml eval/run_eval.py eval/README.md
git commit -m "feat(eval): wire --target-base http://localhost:3000 for the baseline"
```

- [ ] **Step 6: Live baseline (controller-run — spends real DeepSeek tokens)**

Bring up: `docker compose -f eval/targets/docker-compose.yml up -d`, wait until `curl -s localhost:3000/api/Challenges` returns JSON.
Run (repo PARENT dir): `python3 -m amaterasu.eval.run_eval juice-shop --sha $(git -C amaterasu rev-parse --short HEAD)`.
Expected: recon seeds localhost, fingerprint hits `http://localhost:3000` on the host (httpx returns Juice Shop tech), hunt produces candidates, the oracle emits `eval/results/<date>-juice-shop.{json,md}` with a nonzero impact-rate. Tear down: `docker compose -f eval/targets/docker-compose.yml down`.

- [ ] **Step 7: Commit the baseline scorecard**

```bash
git add eval/results/*.json eval/results/*.md
git commit -m "chore(eval): first Juice Shop baseline scorecard"
```

---

## Self-Review

- M1 default-preserving: `target_url` unset → `https://<host>` (Task 1 test); recon/fingerprint unset path tested (Task 2). ✓
- M1 override reaches recon + fingerprint + hunt ROE (Tasks 2, 3). ✓
- M2 loopback-only host-exec, external still container (Task 4 tests assert both). ✓
- Env pattern mirrors `AMATERASU_EGRESS` (orchestrator sets, consumers read). ✓
- eval wiring + live baseline produce the scorecard (Task 5). ✓
- No placeholders; each task has full code + a negative (default/external) test. ✓
- Safety: host-exec gated on loopback (can't leak); scope gate + ROE unchanged for internet targets. ✓
