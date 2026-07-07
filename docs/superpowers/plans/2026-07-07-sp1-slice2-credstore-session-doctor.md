# SP1 Slice 2 — Dashboard Credential Store + Session Doctor (Implementation Plan)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give the operator a per-apex credential vault (≥2 users) in the dashboard that seeds assisted capture, plus a `session doctor` liveness check that reports when a captured AuthContext has gone stale.

**Architecture:** A pure `agent/credentials.py` holds the credential-store model + storage + `validate` (≥2 users). The FastAPI dashboard gains scope-safe `GET`/`PUT /api/targets/{apex}/credentials` routes (path containment mirrors the existing `evidence` route). `agent/session.py` gains a pure `session_probe(ctx, runner_fn) -> bool` liveness heuristic plus a `python3 -m amaterasu.agent.session doctor <apex>` CLI. The React frontend gets a Credentials tab (api.js helpers + a component) to add/edit/view the users. No new runtime deps; the store is plaintext, `targets/`-gitignored, operator-local.

**Tech Stack:** Python 3.10, FastAPI + Starlette TestClient, pytest; React + Vitest for the frontend.

**Parent spec:** `docs/superpowers/specs/2026-07-07-sp1-session-substrate-design.md` (§2.5 dashboard credential store; §2.1 `session doctor` liveness). This plan is **Slice 2 of the SP1 series**; browser bring-up (§2.3) and assisted capture (§2.4) — which consume this vault — are a later slice. Slice 1 (AuthContext + HTTP injection) is complete.

## Global Constraints

- Tests run from INSIDE the repo: `cd amaterasu && python3 -m pytest <path>` (conftest.py roots imports; no PYTHONPATH). Runtime `python3 -m amaterasu.…` runs from the PARENT dir.
- Keep external deps injectable — `session_probe` takes a `runner_fn`; no live network in unit tests.
- Credentials live at `targets/<apex>/credentials.json`; sessions at `targets/<apex>/sessions/<name>.json`. `targets/` is already gitignored (`.gitignore:36`) — do not add a redundant rule.
- The credential store is **plaintext, operator-local, ≥2 users** (spec §2.5). It is never committed, never emitted to logs/events/reports.
- Every apex-scoped filesystem route MUST be path-traversal-safe: the resolved path must stay under the apex dir (mirror `get_evidence` in `dashboard/backend/main.py:45`).
- The dashboard CORS middleware currently allows only `GET`/`POST` (`dashboard/backend/main.py:21`) — the credentials route needs `PUT`, so `allow_methods` must include it.

## File Structure

- `agent/credentials.py` — NEW. Credential-store model (`{"users": [{"label","username","password","note"}, ...]}`) + `load`/`save`/`validate` (≥2 users). Pure + file-backed.
- `agent/tests/test_credentials.py` — NEW. Unit tests for the above.
- `dashboard/backend/main.py` — MODIFY. Add `GET`/`PUT /api/targets/{apex}/credentials`; add `PUT` to CORS `allow_methods`.
- `dashboard/backend/tests/test_credentials_api.py` — NEW. TestClient tests: get-empty, put-then-get roundtrip, path-safety, <2-user rejection.
- `agent/session.py` — MODIFY. Add `session_probe(ctx, runner_fn) -> bool` + a `doctor` CLI via `if __name__ == "__main__"` / `main(argv)`.
- `agent/tests/test_session_doctor.py` — NEW. `session_probe` heuristic + CLI arg parse (fake runner).
- `dashboard/frontend/src/api.js` — MODIFY. Add `fetchCredentials(apex)` + `saveCredentials(apex, creds)`.
- `dashboard/frontend/src/screens/Credentials.jsx` — NEW. A small table to add/edit/view the ≥2 users; wired as a tab in `TargetDetail`.
- `dashboard/frontend/src/screens/Credentials.test.jsx` — NEW. Renders the users from a mocked `fetchCredentials`.

---

### Task 1: Credential-store model + storage + validate

**Files:**
- Create: `agent/credentials.py`
- Test: `agent/tests/test_credentials.py`

**Interfaces:**
- Produces:
  - A credential store = a plain `dict` `{"users": [ {"label": str, "username": str, "password": str, "note": str}, ... ]}`.
  - `path(apex_dir: Path) -> Path` → `apex_dir/credentials.json`.
  - `load(apex_dir: Path) -> dict` → the stored dict, or `{"users": []}` when the file is absent.
  - `save(apex_dir: Path, store: dict) -> Path` → writes `credentials.json` (creates `apex_dir`), returns the path.
  - `normalize(store: dict) -> dict` → coerces to `{"users": [...]}` with exactly the four string keys per user (missing keys → `""`, extra keys dropped, non-list/None → `[]`).
  - `validate(store: dict) -> list[str]` → a list of human-readable problems; empty ⇒ valid. Rules: ≥2 users; every user has a non-empty `username` AND `password`.

- [ ] **Step 1: Write the failing tests.** Create `agent/tests/test_credentials.py`:

```python
from amaterasu.agent import credentials as C


def _store():
    return {"users": [
        {"label": "A", "username": "userA", "password": "pw1", "note": "main"},
        {"label": "B", "username": "userB", "password": "pw2", "note": "alt"},
    ]}


def test_load_missing_returns_empty(tmp_path):
    assert C.load(tmp_path / "t.com") == {"users": []}


def test_save_load_roundtrip(tmp_path):
    d = tmp_path / "t.com"
    p = C.save(d, _store())
    assert p == d / "credentials.json"
    assert C.load(d)["users"][0]["username"] == "userA"


def test_normalize_coerces_shape():
    n = C.normalize({"users": [{"username": "u", "password": "p", "extra": "x"}]})
    u = n["users"][0]
    assert set(u.keys()) == {"label", "username", "password", "note"}
    assert u["label"] == "" and u["note"] == ""
    assert C.normalize({}) == {"users": []}
    assert C.normalize({"users": None}) == {"users": []}


def test_validate_rules():
    assert C.validate(_store()) == []
    one = {"users": [_store()["users"][0]]}
    assert any("2" in m for m in C.validate(one))            # <2 users
    nopw = {"users": [{"username": "u", "password": ""},
                      {"username": "v", "password": "p"}]}
    assert C.validate(nopw)                                   # empty password flagged
```

- [ ] **Step 2: Run to verify they fail.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_credentials.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'amaterasu.agent.credentials'`.

- [ ] **Step 3: Implement `agent/credentials.py`.**

```python
"""Per-apex credential vault: the operator's own list of >=2 users (username +
password) for a target, seeding assisted session capture (SP1 §2.5). Plaintext,
operator-local, targets/-gitignored; never committed, logged, or reported."""
from __future__ import annotations

import json
from pathlib import Path

_USER_KEYS = ("label", "username", "password", "note")


def path(apex_dir: Path) -> Path:
    return Path(apex_dir) / "credentials.json"


def load(apex_dir: Path) -> dict:
    p = path(apex_dir)
    if not p.exists():
        return {"users": []}
    return normalize(json.loads(p.read_text(encoding="utf-8")))


def save(apex_dir: Path, store: dict) -> Path:
    d = Path(apex_dir)
    d.mkdir(parents=True, exist_ok=True)
    p = path(d)
    p.write_text(json.dumps(normalize(store), indent=2), encoding="utf-8")
    return p


def normalize(store: dict) -> dict:
    users = (store or {}).get("users")
    if not isinstance(users, list):
        users = []
    out = []
    for u in users:
        u = u or {}
        out.append({k: str(u.get(k, "") or "") for k in _USER_KEYS})
    return {"users": out}


def validate(store: dict) -> list[str]:
    store = normalize(store)
    problems: list[str] = []
    users = store["users"]
    if len(users) < 2:
        problems.append("at least 2 users are required (user A + user B)")
    for i, u in enumerate(users):
        if not u["username"] or not u["password"]:
            problems.append(f"user {i} ({u['label'] or '?'}): username and password are required")
    return problems
```

- [ ] **Step 4: Run to verify they pass.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_credentials.py -v`
Expected: PASS (4 tests).

- [ ] **Step 5: Commit.**

```bash
git add agent/credentials.py agent/tests/test_credentials.py
git commit -m "feat(session): per-apex credential vault model + validation"
```

---

### Task 2: Dashboard credentials API (GET/PUT, path-safe)

**Files:**
- Modify: `dashboard/backend/main.py` (add routes; add `PUT` to CORS)
- Test: `dashboard/backend/tests/test_credentials_api.py`

**Interfaces:**
- Consumes: `agent.credentials.load`, `agent.credentials.normalize`, `agent.credentials.validate` (Task 1).
- Produces:
  - `GET /api/targets/{apex}/credentials` → `{"users": [...]}` (empty list when none). 403 if `apex` escapes `targets_dir`.
  - `PUT /api/targets/{apex}/credentials` with body `{"users": [...]}` → saves normalized store, returns it. 400 with `{"detail": [problems...]}` when `validate` fails. 403 on path escape.

- [ ] **Step 1: Write the failing test.** Create `dashboard/backend/tests/test_credentials_api.py`:

```python
from fastapi.testclient import TestClient
from amaterasu.dashboard.backend.main import create_app


def _client(tmp_path):
    return TestClient(create_app(targets_dir=tmp_path))


def _valid():
    return {"users": [
        {"label": "A", "username": "userA", "password": "pw1", "note": ""},
        {"label": "B", "username": "userB", "password": "pw2", "note": ""},
    ]}


def test_get_empty_when_none(tmp_path):
    (tmp_path / "t.com").mkdir()
    r = _client(tmp_path).get("/api/targets/t.com/credentials")
    assert r.status_code == 200
    assert r.json() == {"users": []}


def test_put_then_get_roundtrip(tmp_path):
    (tmp_path / "t.com").mkdir()
    c = _client(tmp_path)
    r = c.put("/api/targets/t.com/credentials", json=_valid())
    assert r.status_code == 200
    assert r.json()["users"][0]["username"] == "userA"
    assert c.get("/api/targets/t.com/credentials").json()["users"][1]["username"] == "userB"


def test_put_rejects_fewer_than_two_users(tmp_path):
    (tmp_path / "t.com").mkdir()
    body = {"users": [_valid()["users"][0]]}
    r = _client(tmp_path).put("/api/targets/t.com/credentials", json=body)
    assert r.status_code == 400


def test_path_traversal_blocked(tmp_path):
    r = _client(tmp_path).get("/api/targets/..%2f..%2fetc/credentials")
    assert r.status_code in (403, 404)
```

- [ ] **Step 2: Run to verify it fails.**

Run: `cd amaterasu && python3 -m pytest dashboard/backend/tests/test_credentials_api.py -v`
Expected: FAIL — routes return 404 (not registered) / method not allowed.

- [ ] **Step 3: Add `PUT` to CORS.** In `dashboard/backend/main.py`, change the middleware line:

```python
    app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173"],
                       allow_methods=["GET", "POST", "PUT"], allow_headers=["*"])
```

- [ ] **Step 4: Add the import + routes.** Near the top imports of `dashboard/backend/main.py`, add:

```python
from amaterasu.agent import credentials as credentials_mod
```

Add these routes inside `create_app` (e.g. right after the `get_evidence` route). The `_apex_dir_safe` helper reuses the containment check from `get_evidence`:

```python
    def _apex_dir_safe(apex: str) -> Path:
        apex_dir = (targets_dir / apex).resolve()
        if targets_dir.resolve() not in apex_dir.parents:
            raise HTTPException(status_code=403, detail="path escapes targets dir")
        return apex_dir

    @app.get("/api/targets/{apex}/credentials")
    def get_credentials(apex: str):
        return credentials_mod.load(_apex_dir_safe(apex))

    @app.put("/api/targets/{apex}/credentials")
    def put_credentials(apex: str, body: dict):
        apex_dir = _apex_dir_safe(apex)
        store = credentials_mod.normalize(body)
        problems = credentials_mod.validate(store)
        if problems:
            raise HTTPException(status_code=400, detail=problems)
        credentials_mod.save(apex_dir, store)
        return store
```

- [ ] **Step 5: Run to verify the tests pass.**

Run: `cd amaterasu && python3 -m pytest dashboard/backend/tests/test_credentials_api.py -v`
Expected: PASS (4 tests).

- [ ] **Step 6: Regression — existing dashboard API tests.**

Run: `cd amaterasu && python3 -m pytest dashboard/backend/tests -q`
Expected: PASS (no regressions).

- [ ] **Step 7: Commit.**

```bash
git add dashboard/backend/main.py dashboard/backend/tests/test_credentials_api.py
git commit -m "feat(dashboard): per-apex credential store GET/PUT API (path-safe)"
```

---

### Task 3: Session doctor — liveness probe + CLI

**Files:**
- Modify: `agent/session.py` (add `session_probe` + `doctor`/`main` CLI)
- Test: `agent/tests/test_session_doctor.py`

**Interfaces:**
- Consumes: `agent.session.load`, `agent.session.list_sessions`, `agent.session.header_args` (Slice 1).
- Produces:
  - `probe_url(ctx: dict) -> str` → the context's `probe_url`, else `"https://" + origin_apex + "/"`.
  - `session_probe(ctx: dict, runner_fn) -> bool` → calls `runner_fn(probe_url(ctx), header_args(ctx))` which returns `(status: int, body: str)`; returns True iff `status == 200` AND the body shows no login marker (`_looks_logged_out(body)` is False). Any exception ⇒ False.
  - `_looks_logged_out(body: str) -> bool` → True if the body contains a login marker (case-insensitive: `"login"`, `"sign in"`, `"log in"`, `"authenticate"`).
  - `main(argv: list[str] | None = None) -> int` → `doctor <apex>` subcommand: loads each session under `targets/<apex>/sessions/`, prints `<name>: LIVE|STALE`, returns 0. With no sessions, prints a notice and returns 0. (Runtime probe uses a real fetch runner; unit tests pass a fake.)

- [ ] **Step 1: Write the failing test.** Create `agent/tests/test_session_doctor.py`:

```python
from amaterasu.agent import session as S


def _ctx(**kw):
    base = {"name": "userA", "origin_apex": "t.com",
            "cookies": {"sid": "abc"}, "headers": {}}
    base.update(kw)
    return base


def test_probe_url_default_and_override():
    assert S.probe_url(_ctx()) == "https://t.com/"
    assert S.probe_url(_ctx(probe_url="https://t.com/account")) == "https://t.com/account"


def test_looks_logged_out():
    assert S._looks_logged_out("<h1>Please Log In</h1>")
    assert S._looks_logged_out("SIGN IN to continue")
    assert not S._looks_logged_out("<h1>Welcome back, userA</h1>")


def test_session_probe_live_and_stale():
    live = S.session_probe(_ctx(), lambda url, headers: (200, "Welcome back userA"))
    assert live is True
    logged_out = S.session_probe(_ctx(), lambda url, headers: (200, "Please log in"))
    assert logged_out is False
    non200 = S.session_probe(_ctx(), lambda url, headers: (403, "denied"))
    assert non200 is False


def test_session_probe_swallows_exceptions():
    def boom(url, headers):
        raise RuntimeError("network down")
    assert S.session_probe(_ctx(), boom) is False


def test_doctor_cli_reports(tmp_path, capsys, monkeypatch):
    d = tmp_path / "t.com"
    S.save(d, _ctx())
    monkeypatch.setattr(S, "TARGETS_DIR", tmp_path)
    monkeypatch.setattr(S, "_default_runner", lambda: (lambda url, headers: (200, "Welcome back")))
    rc = S.main(["doctor", "t.com"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "userA" in out and "LIVE" in out
```

- [ ] **Step 2: Run to verify it fails.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_session_doctor.py -v`
Expected: FAIL — `AttributeError: module 'amaterasu.agent.session' has no attribute 'probe_url'`.

- [ ] **Step 3: Implement in `agent/session.py`.** Append below the existing helpers:

```python
import argparse
import sys
import urllib.request

from amaterasu.agent.config import TARGETS_DIR

_LOGIN_MARKERS = ("login", "sign in", "log in", "authenticate")


def probe_url(ctx: dict) -> str:
    u = (ctx.get("probe_url") or "").strip()
    if u:
        return u
    return "https://" + (ctx.get("origin_apex") or "").strip().lower() + "/"


def _looks_logged_out(body: str) -> bool:
    low = (body or "").lower()
    return any(m in low for m in _LOGIN_MARKERS)


def session_probe(ctx: dict, runner_fn) -> bool:
    """True iff the session still reads as logged in: the probe URL returns 200
    and the body shows no login marker. runner_fn(url, header_args) -> (status, body).
    Any error ⇒ not live (fail closed)."""
    try:
        status, body = runner_fn(probe_url(ctx), header_args(ctx))
    except Exception:
        return False
    return status == 200 and not _looks_logged_out(body)


def _default_runner():
    """A real HTTP runner for the CLI. NOTE: this fetches from the host network;
    route through the egress proxy in a later slice. Kept injectable for tests."""
    def run(url: str, headers: list[str]):
        req = urllib.request.Request(url)
        for h in headers:
            k, _, v = h.partition(": ")
            req.add_header(k, v)
        with urllib.request.urlopen(req, timeout=15) as resp:  # noqa: S310
            return resp.getcode(), resp.read(4096).decode("utf-8", "replace")
    return run


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python3 -m amaterasu.agent.session")
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("doctor", help="report LIVE/STALE for each saved session")
    d.add_argument("apex")
    args = ap.parse_args(argv)
    if args.cmd == "doctor":
        apex_dir = Path(TARGETS_DIR) / args.apex
        names = list_sessions(apex_dir)
        if not names:
            print(f"no sessions under targets/{args.apex}/sessions/")
            return 0
        runner = _default_runner()
        for name in names:
            ctx = load(apex_dir, name)
            state = "LIVE" if session_probe(ctx, runner) else "STALE"
            print(f"{name}: {state}")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
```

- [ ] **Step 4: Run to verify the tests pass.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_session_doctor.py -v`
Expected: PASS (5 tests).

- [ ] **Step 5: Regression — the Slice-1 session tests still pass.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_session.py agent/tests/test_session_wiring.py -q`
Expected: PASS (imports unchanged; new symbols are additive).

- [ ] **Step 6: Commit.**

```bash
git add agent/session.py agent/tests/test_session_doctor.py
git commit -m "feat(session): session doctor liveness probe + doctor CLI"
```

---

### Task 4: Frontend Credentials tab

**Files:**
- Modify: `dashboard/frontend/src/api.js` (add `fetchCredentials`, `saveCredentials`)
- Create: `dashboard/frontend/src/screens/Credentials.jsx`
- Test: `dashboard/frontend/src/screens/Credentials.test.jsx`

**Interfaces:**
- Consumes: `GET`/`PUT /api/targets/{apex}/credentials` (Task 2).
- Produces: `fetchCredentials(apex) -> Promise<{users}>`; `saveCredentials(apex, creds) -> Promise<{users}>`; a `<Credentials apex=... />` component rendering the user rows, wired as a tab in `TargetDetail`.

- [ ] **Step 1: Add the api helpers.** In `dashboard/frontend/src/api.js`, append:

```javascript
export async function fetchCredentials(apex) {
  const res = await fetch(`${BASE}/api/targets/${encodeURIComponent(apex)}/credentials`)
  if (!res.ok) throw new Error(`fetchCredentials failed: ${res.status}`)
  return res.json()
}

export async function saveCredentials(apex, creds) {
  const res = await fetch(`${BASE}/api/targets/${encodeURIComponent(apex)}/credentials`, {
    method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(creds),
  })
  if (!res.ok) throw new Error(`saveCredentials failed: ${res.status}`)
  return res.json()
}
```

- [ ] **Step 2: Write the failing component test.** Create `dashboard/frontend/src/screens/Credentials.test.jsx`:

```jsx
import { render, screen, waitFor } from '@testing-library/react'
import { describe, it, expect, vi } from 'vitest'
import Credentials from './Credentials'

vi.mock('../api', () => ({
  fetchCredentials: vi.fn(() => Promise.resolve({ users: [
    { label: 'A', username: 'userA', password: 'pw1', note: 'main' },
    { label: 'B', username: 'userB', password: 'pw2', note: 'alt' },
  ] })),
  saveCredentials: vi.fn((apex, c) => Promise.resolve(c)),
}))

describe('Credentials', () => {
  it('renders the users from the store', async () => {
    render(<Credentials apex="t.com" />)
    await waitFor(() => expect(screen.getByDisplayValue('userA')).toBeInTheDocument())
    expect(screen.getByDisplayValue('userB')).toBeInTheDocument()
  })
})
```

- [ ] **Step 3: Run to verify it fails.**

Run: `cd amaterasu && (cd dashboard/frontend && npx vitest run src/screens/Credentials.test.jsx)`
Expected: FAIL — cannot resolve `./Credentials`.

- [ ] **Step 4: Implement `dashboard/frontend/src/screens/Credentials.jsx`.**

```jsx
import { useEffect, useState } from 'react'
import { fetchCredentials, saveCredentials } from '../api'

const EMPTY = { label: '', username: '', password: '', note: '' }

export default function Credentials({ apex }) {
  const [users, setUsers] = useState([])
  const [status, setStatus] = useState('')

  useEffect(() => {
    fetchCredentials(apex).then((c) => setUsers(c.users.length ? c.users : [ { ...EMPTY }, { ...EMPTY } ]))
  }, [apex])

  const update = (i, key, val) =>
    setUsers(users.map((u, j) => (j === i ? { ...u, [key]: val } : u)))
  const addUser = () => setUsers([...users, { ...EMPTY }])
  const removeUser = (i) => setUsers(users.filter((_, j) => j !== i))
  const save = () =>
    saveCredentials(apex, { users })
      .then(() => setStatus('saved'))
      .catch((e) => setStatus(String(e.message || e)))

  return (
    <div className="p-4">
      <h2 className="text-slate-200 mb-2">Credentials ({apex})</h2>
      <p className="text-slate-500 text-sm mb-4">Operator-local vault (≥2 users). Plaintext, gitignored, seeds assisted capture.</p>
      <table className="w-full text-sm">
        <thead className="text-slate-400">
          <tr><th>Label</th><th>Username</th><th>Password</th><th>Note</th><th /></tr>
        </thead>
        <tbody>
          {users.map((u, i) => (
            <tr key={i}>
              {['label', 'username', 'password', 'note'].map((k) => (
                <td key={k}>
                  <input value={u[k]} onChange={(e) => update(i, k, e.target.value)}
                         className="bg-slate-900 border border-slate-700 px-2 py-1 w-full" />
                </td>
              ))}
              <td><button onClick={() => removeUser(i)} className="text-red-400">✕</button></td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="flex gap-4 mt-3">
        <button onClick={addUser} className="text-cyan-400">+ user</button>
        <button onClick={save} className="text-green-400">Save</button>
        <span className="text-slate-400">{status}</span>
      </div>
    </div>
  )
}
```

- [ ] **Step 5: Wire the tab into `TargetDetail`.** Read `dashboard/frontend/src/screens/TargetDetail.jsx` to find its tab bar (the `<nav>`/tab-state pattern mirroring `App.jsx`'s `screen` state). Add a `credentials` tab button and render `<Credentials apex={apex} />` when selected. Import it: `import Credentials from './Credentials'`. (Directed read: bind to whatever the file names its active-tab state variable.)

- [ ] **Step 6: Run to verify the tests pass.**

Run: `cd amaterasu && (cd dashboard/frontend && npx vitest run src/screens/Credentials.test.jsx)`
Expected: PASS.

- [ ] **Step 7: Commit.**

```bash
git add dashboard/frontend/src/api.js dashboard/frontend/src/screens/Credentials.jsx \
        dashboard/frontend/src/screens/Credentials.test.jsx dashboard/frontend/src/screens/TargetDetail.jsx
git commit -m "feat(dashboard): Credentials tab to manage the per-apex user vault"
```

---

## Self-Review

**Spec coverage (Slice 2 portion):** Credential store storage/≥2-users (§2.5 storage) → Task 1. FastAPI `GET`/`PUT` + path-safety (§2.5 API) → Task 2. `session doctor` liveness + CLI (§2.1 liveness/staleness) → Task 3. Credentials tab UI (§2.5 UI) → Task 4. Browser bring-up (§2.3) + assisted capture (§2.4) remain a later slice — they consume this vault + the doctor, and are integration-gated on real Chrome/egress.

**Placeholder scan:** Task 4 Step 5 points the implementer at `TargetDetail.jsx`'s existing tab-state to bind one variable name that cannot be quoted without the file in view — a directed read, not "figure it out"; the import, the component, and the render call are all specified. Every other step carries complete code.

**Type consistency:** credential store is `{"users": [{label,username,password,note}]}` throughout — `normalize`/`validate`/`save`/`load` (Task 1) match the API bodies (Task 2) and the React rows (Task 4). `session_probe(ctx, runner_fn)` with `runner_fn(url, header_args) -> (status, body)` (Task 3) matches its fake in the test. `TARGETS_DIR` is imported from `amaterasu.agent.config` (already used by `dashboard/backend/main.py:14`).

**Scope:** Slice 2 is one coherent, shippable subsystem — the operator's credential vault + a staleness check for captured sessions — fully unit-testable with no browser/npm-Chrome/egress dependency. It is the deterministic half of the assisted-capture story; the real-Chrome capture that consumes it is the next slice.
