# Spec 1 — Eval Measures the Hunt Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the Juice Shop eval run + score the phases that promote findings (`validate`, `report`) and hunt authenticated surface (`auth_hunt`), so Spec 2/3's coverage becomes visible on the scorecard.

**Architecture:** Two additive parts. (1) A new `eval/juiceshop_auth.py` provisions Juice Shop users over live HTTP and persists AuthContexts the orchestrator's `auth_hunt` reads. (2) `eval/run_eval.py`'s default pipeline gains the scoring phases + `--auth-transport raw` and seeds those contexts after the per-run workdir reset. The oracle is already correct — no scoring code changes.

**Tech Stack:** Python 3.10, pytest. Package `amaterasu` (tests run from INSIDE the repo: `cd amaterasu && python3 -m pytest eval/tests`).

## Global Constraints

- **No oracle/scorecard change.** `eval/oracle_juiceshop.py` + `eval/scorecard.py` already handle `confirmed` + `report_text` correctly; this plan only makes the pipeline PRODUCE them.
- **Black-box preserved.** Credentials come only from public registration over live HTTP; never the source clone. `assert_blackbox` is untouched and must still pass.
- **All I/O injected.** The provisioning helper takes an injected `http_post` (and `save_fn`); unit tests use fakes — NO test performs real network I/O.
- **AuthContext shape (exact):** `{"name": <str>, "origin_apex": "localhost", "probe_url": f"{base}/rest/user/whoami", "cookies": {"token": <jwt>}, "headers": {"Authorization": f"Bearer {jwt}"}}`. `origin_apex="localhost"` is required so `session.auth_applies` matches the `localhost` target.
- **Phase string (exact):** `recon,fingerprint,triage,hunt,auth_hunt,validate,report`. Plus `--auth-transport raw`.
- **Seed AFTER reset, BEFORE subprocess.** `_reset_agent_workdir` wipes `workdir/localhost` each run; contexts must be written after it and before the orchestrator spawns.
- **Two users** (`eval-user-a`, `eval-user-b`) so `auth_hunt` has an own-vs-cross pair.
- **Tests run FOREGROUND; commit before returning; stage explicit paths only (never `git add -A`)** — the tree has pre-existing untracked strays (eval/results, scratch-*.log, stripchat.com/).

## File Structure

- `eval/juiceshop_auth.py` — NEW: `register_and_login`, `build_context`, `seed_contexts`, `_default_http_post`. (Task 1)
- `eval/tests/test_juiceshop_auth.py` — NEW: fake-HTTP unit tests. (Task 1)
- `eval/run_eval.py` — MODIFY `_default_pipeline_fn` (phase string + transport + seed call); ADD `_EVAL_USERS` + `_seed_auth_contexts`. (Task 2)
- `eval/tests/test_run_eval_wiring.py` — ADD one guard test. (Task 2)

---

### Task 1: Juice Shop auth provisioning helper

**Files:**
- Create: `eval/juiceshop_auth.py`
- Test: `eval/tests/test_juiceshop_auth.py`

**Interfaces:**
- Consumes: `amaterasu.agent.session.save(apex_dir, ctx)` (existing; writes `apex_dir/sessions/<name>.json`).
- Produces:
  - `register_and_login(base: str, email: str, password: str, *, http_post) -> str` (JWT)
  - `build_context(name: str, base: str, token: str) -> dict` (AuthContext)
  - `seed_contexts(apex_dir, base, users, *, http_post=_default_http_post, save_fn=session.save) -> list[str]` where `users` is a list of `(name, email, password)` tuples.

- [ ] **Step 1: Write the failing test**

Create `eval/tests/test_juiceshop_auth.py`:

```python
"""Spec 1 Task 1 — Juice Shop AuthContext provisioning (all HTTP injected/faked)."""
import pytest

from amaterasu.eval import juiceshop_auth as ja
from amaterasu.agent import session as session_mod


def _login_faker(token_by_email=True):
    def fake_post(url, payload):
        if url.endswith("/rest/user/login"):
            tok = "T-" + payload.get("email", "") if token_by_email else "T"
            return {"authentication": {"token": tok, "bearer": "x", "umail": payload.get("email")}}
        return {"status": "success", "data": {"id": 1}}   # register
    return fake_post


def test_register_and_login_returns_token():
    calls = []
    def fake_post(url, payload):
        calls.append(url)
        return _login_faker()(url, payload)
    tok = ja.register_and_login("http://localhost:3000", "a@juice.sh", "pw", http_post=fake_post)
    assert tok == "T-a@juice.sh"
    assert any(u.endswith("/api/Users") for u in calls)      # registered
    assert any(u.endswith("/rest/user/login") for u in calls)  # logged in


def test_register_failure_is_tolerated_login_still_gates():
    # A pre-existing user (persisted DB across soft resets) makes register raise;
    # login must still be attempted and its token returned.
    def fake_post(url, payload):
        if url.endswith("/api/Users"):
            raise RuntimeError("400 user exists")
        return _login_faker()(url, payload)
    tok = ja.register_and_login("http://localhost:3000", "a@juice.sh", "pw", http_post=fake_post)
    assert tok == "T-a@juice.sh"


def test_login_without_token_raises():
    def fake_post(url, payload):
        return {"authentication": {}} if url.endswith("/rest/user/login") else {}
    with pytest.raises(RuntimeError):
        ja.register_and_login("http://localhost:3000", "a@juice.sh", "pw", http_post=fake_post)


def test_build_context_shape():
    ctx = ja.build_context("u1", "http://localhost:3000", "JWT")
    assert ctx == {
        "name": "u1", "origin_apex": "localhost",
        "probe_url": "http://localhost:3000/rest/user/whoami",
        "cookies": {"token": "JWT"},
        "headers": {"Authorization": "Bearer JWT"}}


def test_seed_contexts_writes_two_sessions(tmp_path):
    names = ja.seed_contexts(
        tmp_path, "http://localhost:3000",
        [("eval-user-a", "a@juice.sh", "pw"), ("eval-user-b", "b@juice.sh", "pw")],
        http_post=_login_faker())
    assert names == ["eval-user-a", "eval-user-b"]
    assert set(session_mod.list_sessions(tmp_path)) == {"eval-user-a", "eval-user-b"}
    ctx = session_mod.load(tmp_path, "eval-user-a")
    assert ctx["headers"]["Authorization"] == "Bearer T-a@juice.sh"
    assert ctx["origin_apex"] == "localhost"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest eval/tests/test_juiceshop_auth.py -q`
Expected: FAIL — `ModuleNotFoundError: No module named 'amaterasu.eval.juiceshop_auth'`.

- [ ] **Step 3: Write the implementation**

Create `eval/juiceshop_auth.py`:

```python
"""Provision Juice Shop AuthContexts for the eval's auth_hunt phase.

Register a user over LIVE HTTP (black-box-safe: a real attacker can register too),
log in for a JWT, and persist an AuthContext the orchestrator's auth_hunt reads from
`<apex_dir>/sessions/`. All network + persistence is injected so the unit tests are
offline and deterministic.
"""
from __future__ import annotations

import json
import urllib.request
from pathlib import Path

from amaterasu.agent import session as session_mod


def _default_http_post(url: str, payload: dict) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as r:  # noqa: S310
        return json.loads(r.read().decode("utf-8", "replace"))


def register_and_login(base: str, email: str, password: str, *, http_post) -> str:
    """Register (tolerating an already-exists failure), then log in. Return the JWT.
    Raises if login yields no token — a dead context must fail loudly, never seed."""
    try:
        http_post(f"{base}/api/Users",
                  {"email": email, "password": password, "passwordRepeat": password,
                   "securityQuestion": {"id": 1}, "securityAnswer": "eval"})
    except Exception:
        pass   # user already exists (DB persisted across a soft reset) — login gates
    body = http_post(f"{base}/rest/user/login", {"email": email, "password": password})
    token = ((body or {}).get("authentication") or {}).get("token")
    if not token:
        raise RuntimeError(f"Juice Shop login for {email} returned no token: {body!r}")
    return token


def build_context(name: str, base: str, token: str) -> dict:
    return {"name": name, "origin_apex": "localhost",
            "probe_url": f"{base}/rest/user/whoami",
            "cookies": {"token": token},
            "headers": {"Authorization": f"Bearer {token}"}}


def seed_contexts(apex_dir, base, users, *, http_post=_default_http_post,
                  save_fn=session_mod.save) -> list[str]:
    """Provision each (name, email, password) user and persist its AuthContext under
    `apex_dir/sessions`. Returns the seeded context names, in order."""
    names: list[str] = []
    for name, email, password in users:
        token = register_and_login(base, email, password, http_post=http_post)
        save_fn(Path(apex_dir), build_context(name, base, token))
        names.append(name)
    return names
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest eval/tests/test_juiceshop_auth.py -q`
Expected: PASS (5 passed).

- [ ] **Step 5: Commit**

```bash
cd /home/lucas/projects/bug-bounty/amaterasu
git add eval/juiceshop_auth.py eval/tests/test_juiceshop_auth.py
git commit -m "feat(eval): Juice Shop AuthContext provisioning for auth_hunt

register->login->JWT->AuthContext, persisted under apex_dir/sessions for the
orchestrator's auth_hunt phase. Black-box (public registration only); all HTTP
+ persistence injected. Register-failure tolerant (persisted DB), login gates.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 2: Wire scoring phases + auth seeding into the eval run

**Files:**
- Modify: `eval/run_eval.py` (`_default_pipeline_fn`; add `_EVAL_USERS`, `_seed_auth_contexts`)
- Test: `eval/tests/test_run_eval_wiring.py` (add one guard test)

**Interfaces:**
- Consumes: `eval.juiceshop_auth.seed_contexts` (Task 1); existing `_reset_agent_workdir`.
- Produces: `_seed_auth_contexts(workdir, base="http://localhost:3000") -> list[str]` (module-level, monkeypatchable).

- [ ] **Step 1: Write the failing guard test**

Add to `eval/tests/test_run_eval_wiring.py` (append at end of file):

```python
def test_default_pipeline_runs_scoring_phases_and_seeds_auth(tmp_path, monkeypatch):
    captured = {}
    def fake_subprocess_run(argv, **kw):
        captured["argv"] = argv
        class _R:  # stand-in CompletedProcess; check=True kwarg is ignored here
            returncode = 0
        return _R()
    seeded = {"n": 0}
    def fake_seed(workdir, base="http://localhost:3000"):
        seeded["n"] += 1
        seeded["workdir"] = workdir
        return ["eval-user-a", "eval-user-b"]

    monkeypatch.setattr(run_eval.subprocess, "run", fake_subprocess_run)
    monkeypatch.setattr(run_eval, "_reset_agent_workdir", lambda wd: None)
    monkeypatch.setattr(run_eval, "_seed_auth_contexts", fake_seed)

    run_eval._default_pipeline_fn(tmp_path / "scope", tmp_path / "wd")()

    argv = captured["argv"]
    phases = argv[argv.index("--phases") + 1].split(",")
    for p in ("hunt", "auth_hunt", "validate", "report"):
        assert p in phases, f"phase {p} missing from {phases}"
    assert argv[argv.index("--auth-transport") + 1] == "raw"
    assert seeded["n"] == 1                 # auth contexts seeded exactly once
    assert seeded["workdir"] == tmp_path / "wd"   # for THIS run's workdir
```

- [ ] **Step 2: Run to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest eval/tests/test_run_eval_wiring.py::test_default_pipeline_runs_scoring_phases_and_seeds_auth -q`
Expected: FAIL — `AttributeError: <module 'amaterasu.eval.run_eval'> does not have the attribute '_seed_auth_contexts'` (and, once that exists, the phase/transport assertions fail against the current `recon,fingerprint,triage,hunt` string with no `--auth-transport`).

- [ ] **Step 3: Add `_EVAL_USERS` + `_seed_auth_contexts` to `run_eval.py`**

In `eval/run_eval.py`, add module-level (near the other module constants / above `_default_pipeline_fn`):

```python
_EVAL_USERS = [
    ("eval-user-a", "eval-user-a@juice.sh", "evalPassw0rd!A"),
    ("eval-user-b", "eval-user-b@juice.sh", "evalPassw0rd!B"),
]


def _seed_auth_contexts(workdir: Path, base: str = "http://localhost:3000") -> list[str]:
    """Register the eval users over live HTTP and persist their AuthContexts under
    workdir/localhost/sessions so the orchestrator's auth_hunt has live cross-account
    sessions. Black-box: only publicly-registerable credentials, never the source."""
    from amaterasu.eval.juiceshop_auth import seed_contexts
    return seed_contexts(Path(workdir) / "localhost", base, _EVAL_USERS)
```

- [ ] **Step 4: Update `_default_pipeline_fn` — seed + phases + transport**

In `eval/run_eval.py` `_default_pipeline_fn._run`, change the body so it seeds after the reset and runs the scoring phases:

```python
def _default_pipeline_fn(scope_file: Path, workdir: Path):
    def _run():
        # Start each run from a clean agent workdir. The orchestrator resumes
        # state.json and appends events.jsonl; without this, re-runs stack into one
        # trace and the scorecard (scored over accumulated events) is contaminated.
        # This ALSO wipes both memory tiers (they live under workdir/localhost) so a
        # prior run's already-solved-challenge memory can't produce false positives.
        _reset_agent_workdir(workdir)
        # Provision live AuthContexts AFTER the wipe, BEFORE the run, so auth_hunt has
        # cross-account sessions to test authenticated surface.
        _seed_auth_contexts(workdir)
        subprocess.run(
            [sys.executable, "-m", "amaterasu.agent.orchestrator", "localhost",
             "--scope", str(scope_file), "--egress", "off",
             "--phases", "recon,fingerprint,triage,hunt,auth_hunt,validate,report",
             "--auth-transport", "raw",
             "--burp", "off",
             "--target-base", "http://localhost:3000",
             "--out-dir", str(workdir)],
            cwd=str(Path(__file__).resolve().parents[2]), check=True,
        )
    return _run
```

- [ ] **Step 5: Run the guard test + full eval suite**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest eval/tests -q`
Expected: PASS (all — the new guard test green; existing wiring/oracle/scorecard tests unaffected since they inject their own `run_pipeline_fn` and the oracle is unchanged).

- [ ] **Step 6: Commit**

```bash
cd /home/lucas/projects/bug-bounty/amaterasu
git add eval/run_eval.py eval/tests/test_run_eval_wiring.py
git commit -m "feat(eval): run validate+report+auth_hunt and seed auth contexts

Default eval pipeline now runs recon,fingerprint,triage,hunt,auth_hunt,validate,
report (+ --auth-transport raw) and seeds 2 Juice Shop AuthContexts after the
workdir reset, so pipeline-confirmed findings reach the oracle's report rung and
authenticated surface is hunted. Guard test asserts phases + seeding.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Self-Review

**Spec coverage:**
- §3a phase-set + transport + guard → Task 2 (Steps 1,4). ✅
- §3b provisioning helper → Task 1. ✅
- §3c seed wiring (post-reset, pre-subprocess) → Task 2 (Steps 3,4); guard asserts `seeded["n"]==1`. ✅
- §5 tests: provisioning unit (Task 1) + guard (Task 2) + oracle-unchanged (existing suite in Step 5). ✅
- §6 live-only auth_hunt liveness risk → NOT a code task; it is a Tier-B (paid, user-gated) verification, correctly out of this plan's automated scope. Flagged in the handoff below.

**Placeholder scan:** No TBD/TODO. Every step carries complete code. The AuthContext shape, phase string, and user list are exact and identical across the spec, Task 1, and Task 2. ✅

**Type consistency:** `seed_contexts(apex_dir, base, users, *, http_post, save_fn)` — Task 1 defines it, Task 2's `_seed_auth_contexts` calls it with `(Path(workdir)/"localhost", base, _EVAL_USERS)`. `build_context` shape asserted identically in `test_build_context_shape` and consumed by `session.auth_applies` (needs `origin_apex`). `register_and_login` returns `str`; `seed_contexts` returns `list[str]`; guard test asserts the returned names. ✅

## Execution Handoff

**Plan complete and saved to `docs/superpowers/plans/2026-07-14-spec1-eval-measures-hunt.md`.** Recommended: subagent-driven-development (fresh implementer per task + review), continuing on branch `feat/vuln-class-breadth`.

**Post-merge (not a code task):** a real Tier-B eval run (paid, user-gated) confirms `auth_hunt_done` with `live_contexts >= 1` in `events.jsonl`. If it logs `auth_hunt_skipped` instead, the session-doctor liveness probe isn't reaching `localhost:3000` under `--egress off` — a scoped follow-up (route the probe direct), per spec §6.
