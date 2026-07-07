# SP1 Slice 1 — AuthContext Substrate + HTTP-layer Injection (Implementation Plan)

> **STATUS: ✅ COMPLETE (2026-07-07).** All 4 tasks implemented, committed
> (5717926, 4d0bd48, 9f906a9, c3f28e2 + fix e338105), 18 tests green. Next:
> Slice 2 (dashboard credential store + session doctor).

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let a run hunt authenticated by loading a per-apex session file and injecting its cookies/headers into every in-scope arsenal-tool request and the hunt agent's requests — with secrets scrubbed from telemetry.

**Architecture:** A pure `agent/session.py` holds the `AuthContext` model + storage + render/scrub helpers. `arsenal/runner.py` gains an `auth` parameter that appends `header_flag` args (Cookie + custom headers) to a tool's command, scope-gated to the session's apex. The orchestrator loads `--session <name>`, threads it through `_build_runner_fn`, and injects the session headers into the hunt agent's context. No session ⇒ today's unauthenticated behavior, unchanged.

**Tech Stack:** Python 3.10, pytest. No new runtime deps.

**Parent spec:** `docs/superpowers/specs/2026-07-07-sp1-session-substrate-design.md`. This plan is **Slice 1 of 5**; the browser layer bring-up, assisted capture, and dashboard credential store are separate plans.

## Global Constraints

- Tests run from INSIDE the repo: `cd amaterasu && python3 -m pytest <path>` (conftest.py roots imports; no PYTHONPATH). Runtime `python3 -m amaterasu.…` runs from the PARENT dir.
- Keep external deps injectable — `--mock`/FakeProvider and deterministic tests stay honest. **No session ⇒ behavior byte-identical to today.**
- Sessions live at `targets/<apex>/sessions/<name>.json`. `targets/` is already gitignored (`.gitignore:36`) — do not add a redundant rule.
- Secrets (cookie values, header values) MUST be scrubbed from `events.jsonl`, logs, evidence, and any report. A session value never appears in a PoC body.
- Injection is scope-gated: a session for apex `X` is attached ONLY to requests whose target host is `X` or a subdomain of `X`.

---

## File Structure

- `agent/session.py` — NEW. AuthContext model + storage (load/save/list) + render helpers (`cookie_header`, `header_args`) + `auth_applies` scope check + `scrub` helper.
- `agent/tests/test_session.py` — NEW. Unit tests for the above.
- `arsenal/runner.py` — MODIFY. `run_tool` gains `auth=None`; `_apply_auth` appends header args scope-gated.
- `arsenal/tools.yaml` — MODIFY. Add `header_flag` to the tools that take a header (httpx, httpx-fp, katana, fetch, nuclei; sqlmap).
- `arsenal/tests/test_runner_auth.py` — NEW. Injection + scope-gate + no-auth-unchanged tests.
- `agent/orchestrator.py` — MODIFY. `_build_runner_fn` gains `auth`; `run()` gains `session`; CLI `--session`; `main()` loads the session; hunt-agent context injection; scrub session values on event emit.
- `agent/tests/test_session_wiring.py` — NEW. `_build_runner_fn` threads auth; `--session` parse.

---

### Task 1: AuthContext model + storage + helpers

**Files:**
- Create: `agent/session.py`
- Test: `agent/tests/test_session.py`

**Interfaces:**
- Produces:
  - `AuthContext` = a plain `dict` with keys `name, origin_apex, cookies(dict), headers(dict), created_at, note`.
  - `save(apex_dir: Path, ctx: dict) -> Path` writes `apex_dir/sessions/<name>.json`.
  - `load(apex_dir: Path, name: str) -> dict | None`.
  - `list_sessions(apex_dir: Path) -> list[str]`.
  - `cookie_header(ctx: dict) -> str` → `"k1=v1; k2=v2"` (`""` if no cookies).
  - `header_args(ctx: dict) -> list[str]` → e.g. `["Cookie: k1=v1", "Authorization: Bearer x"]` (Cookie first if present, then each custom header; skips empties).
  - `auth_applies(ctx: dict, target: str) -> bool` → True iff the target's host is `origin_apex` or a subdomain of it.
  - `scrub(text: str, ctx: dict | None) -> str` → replaces every non-empty cookie/header value in `text` with `"<redacted>"`.

- [ ] **Step 1: Write the failing tests.** Create `agent/tests/test_session.py`:

```python
from pathlib import Path
from amaterasu.agent import session as S


def _ctx():
    return {"name": "userA", "origin_apex": "stripchat.com",
            "cookies": {"sid": "abc", "csrf": "t0k"},
            "headers": {"Authorization": "Bearer XYZ"},
            "created_at": "2026-07-07T00:00:00Z", "note": "manual"}


def test_save_load_list_roundtrip(tmp_path):
    d = tmp_path / "stripchat.com"
    p = S.save(d, _ctx())
    assert p == d / "sessions" / "userA.json"
    assert S.load(d, "userA")["cookies"]["sid"] == "abc"
    assert S.list_sessions(d) == ["userA"]
    assert S.load(d, "missing") is None


def test_cookie_header_and_header_args():
    c = _ctx()
    assert S.cookie_header(c) == "sid=abc; csrf=t0k"
    args = S.header_args(c)
    assert args[0] == "Cookie: sid=abc; csrf=t0k"
    assert "Authorization: Bearer XYZ" in args
    assert S.header_args({"cookies": {}, "headers": {}}) == []


def test_auth_applies_scope():
    c = _ctx()
    assert S.auth_applies(c, "https://go.stripchat.com/")   # subdomain
    assert S.auth_applies(c, "https://stripchat.com/")      # apex
    assert not S.auth_applies(c, "https://evil.com/")       # other apex
    assert not S.auth_applies(c, "https://notstripchat.com/")  # suffix trap


def test_scrub_redacts_values():
    c = _ctx()
    dirty = "cookie sid=abc leaked, token Bearer XYZ here"
    clean = S.scrub(dirty, c)
    assert "abc" not in clean and "XYZ" not in clean
    assert "<redacted>" in clean
    assert S.scrub("nothing", None) == "nothing"
```

- [ ] **Step 2: Run to verify they fail.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_session.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'amaterasu.agent.session'`.

- [ ] **Step 3: Implement `agent/session.py`.**

```python
"""AuthContext: a per-apex authenticated session (cookies + headers) captured
once and injected into every in-scope outbound request. Pure + file-backed; no
network. Secrets are scrubbed from telemetry via scrub()."""
from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlparse


def _sessions_dir(apex_dir: Path) -> Path:
    return Path(apex_dir) / "sessions"


def save(apex_dir: Path, ctx: dict) -> Path:
    d = _sessions_dir(apex_dir)
    d.mkdir(parents=True, exist_ok=True)
    p = d / f"{ctx['name']}.json"
    p.write_text(json.dumps(ctx, indent=2), encoding="utf-8")
    return p


def load(apex_dir: Path, name: str) -> dict | None:
    p = _sessions_dir(apex_dir) / f"{name}.json"
    if not p.exists():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def list_sessions(apex_dir: Path) -> list[str]:
    d = _sessions_dir(apex_dir)
    if not d.is_dir():
        return []
    return sorted(p.stem for p in d.glob("*.json"))


def cookie_header(ctx: dict) -> str:
    return "; ".join(f"{k}={v}" for k, v in (ctx.get("cookies") or {}).items() if k)


def header_args(ctx: dict) -> list[str]:
    out: list[str] = []
    ck = cookie_header(ctx)
    if ck:
        out.append(f"Cookie: {ck}")
    for k, v in (ctx.get("headers") or {}).items():
        if k and v:
            out.append(f"{k}: {v}")
    return out


def _host(target: str) -> str:
    t = target if "://" in target else "https://" + target
    return (urlparse(t).hostname or "").lower()


def auth_applies(ctx: dict, target: str) -> bool:
    apex = (ctx.get("origin_apex") or "").strip().lower()
    host = _host(target or "")
    if not apex or not host:
        return False
    return host == apex or host.endswith("." + apex)


def scrub(text: str, ctx: dict | None) -> str:
    if not text or not ctx:
        return text
    vals = list((ctx.get("cookies") or {}).values()) + list((ctx.get("headers") or {}).values())
    out = text
    for v in vals:
        if v:
            out = out.replace(str(v), "<redacted>")
    return out
```

- [ ] **Step 4: Run to verify they pass.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_session.py -v`
Expected: PASS (4 tests).

- [ ] **Step 5: Commit.**

```bash
git add agent/session.py agent/tests/test_session.py
git commit -m "feat(session): AuthContext model, storage, render + scrub helpers"
```

---

### Task 2: Scope-gated auth injection in the runner

**Files:**
- Modify: `arsenal/runner.py` (add `auth` param + `_apply_auth`)
- Modify: `arsenal/tools.yaml` (add `header_flag`)
- Test: `arsenal/tests/test_runner_auth.py`

**Interfaces:**
- Consumes: `agent.session.header_args`, `agent.session.auth_applies` (Task 1).
- Produces: `run_tool(..., auth: dict | None = None)` — when `auth` is set, the tool has a `header_flag`, and `auth_applies(auth, target)`, the built command gains `header_flag <hval>` for each `header_args(auth)` entry. Otherwise the command is unchanged.

- [ ] **Step 1: Write the failing test.** Create `arsenal/tests/test_runner_auth.py`:

```python
from amaterasu.arsenal import runner


def _reg():
    return [{"name": "httpx", "engine": "kali", "invoke": "httpx -u {target} -silent",
             "header_flag": "-H", "scope_required": True, "safety": "passive"},
            {"name": "dnsx", "engine": "kali", "invoke": "dnsx -d {target} -silent",
             "scope_required": True, "safety": "passive"}]   # no header_flag


def _ctx():
    return {"name": "u", "origin_apex": "t.com",
            "cookies": {"sid": "abc"}, "headers": {"Authorization": "Bearer X"}}


def _capture():
    seen = {}
    def exec_fn(argv, container=None, env=None, **kw):
        seen["argv"] = argv
        return 0, "", ""
    return exec_fn, seen


def test_auth_injected_for_in_scope_tool_with_header_flag():
    exec_fn, seen = _capture()
    runner.run_tool("httpx", "https://go.t.com/", registry=_reg(),
                    scope_check=lambda *a, **k: True, exec_fn=exec_fn,
                    egress="proxy", auth=_ctx())
    argv = seen["argv"]
    assert "-H" in argv
    joined = " ".join(argv)
    assert "Cookie: sid=abc" in joined
    assert "Authorization: Bearer X" in joined


def test_no_auth_leaves_command_unchanged():
    exec_fn, seen = _capture()
    runner.run_tool("httpx", "https://go.t.com/", registry=_reg(),
                    scope_check=lambda *a, **k: True, exec_fn=exec_fn, egress="proxy")
    assert "Cookie:" not in " ".join(seen["argv"])


def test_auth_not_injected_out_of_scope():
    exec_fn, seen = _capture()
    runner.run_tool("httpx", "https://evil.com/", registry=_reg(),
                    scope_check=lambda *a, **k: True, exec_fn=exec_fn,
                    egress="proxy", auth=_ctx())
    assert "Cookie:" not in " ".join(seen["argv"])


def test_auth_skipped_for_tool_without_header_flag():
    exec_fn, seen = _capture()
    runner.run_tool("dnsx", "t.com", registry=_reg(),
                    scope_check=lambda *a, **k: True, exec_fn=exec_fn,
                    egress="proxy", auth=_ctx())
    assert "Cookie:" not in " ".join(seen["argv"])
```

- [ ] **Step 2: Run to verify it fails.**

Run: `cd amaterasu && python3 -m pytest arsenal/tests/test_runner_auth.py -v`
Expected: FAIL — `run_tool() got an unexpected keyword argument 'auth'`.

- [ ] **Step 3: Implement.** In `arsenal/runner.py`, add the helper above the `run_tool` definition:

```python
def _apply_auth(cmd: list, tool: dict, target: str | None, auth: dict | None) -> list:
    """Append the session's header args (Cookie + custom headers) to a tool's
    command when auth is set, the tool declares a header_flag, and the target is
    in the session's apex scope. Otherwise the command is unchanged."""
    if not auth or not target:
        return cmd
    hf = tool.get("header_flag")
    if not hf:
        return cmd
    from amaterasu.agent.session import auth_applies, header_args
    if not auth_applies(auth, target):
        return cmd
    extra: list = []
    for hval in header_args(auth):
        extra += [hf, hval]
    return cmd + extra
```

Change the `run_tool` signature to accept `auth` (keyword-only, after `allow_bare`):

```python
def run_tool(tool_name: str, target: str | None, extra_args=(), scope_file=None,
             confirm: bool = False, *, registry=None, scope_check=None,
             exec_fn=None, egress: str = "off", allow_bare: bool = False,
             auth: dict | None = None) -> ToolResult:
```

Right after `cmd = build_command(tool, target, extra_args)`, inject:

```python
    cmd = build_command(tool, target, extra_args)
    cmd = _apply_auth(cmd, tool, target, auth)
    cmd_str = " ".join(cmd)
```

- [ ] **Step 4: Add `header_flag` to header-taking tools.** In `arsenal/tools.yaml`, add `header_flag: "-H"` to `httpx`, `httpx-fp`, `katana`, `fetch`, and `nuclei` (each on its own line within the tool's mapping, e.g. next to `proxy_flag`). For `sqlmap`, add `header_flag: "-H"` as well. Example for httpx (add the one line):

```yaml
  - name: httpx
    category: probe
    engine: kali
    header_flag: "-H"
    invoke: "httpx -u {target} ..."
```

- [ ] **Step 5: Run to verify the tests pass.**

Run: `cd amaterasu && python3 -m pytest arsenal/tests/test_runner_auth.py -v`
Expected: PASS (4 tests).

- [ ] **Step 6: Regression — existing runner tests.**

Run: `cd amaterasu && python3 -m pytest arsenal/tests -q`
Expected: PASS (no regressions — `auth` defaults None, commands unchanged when absent).

- [ ] **Step 7: Commit.**

```bash
git add arsenal/runner.py arsenal/tools.yaml arsenal/tests/test_runner_auth.py
git commit -m "feat(arsenal): scope-gated session-header injection in run_tool"
```

---

### Task 3: Thread the session through the orchestrator + `--session`

**Files:**
- Modify: `agent/orchestrator.py` (`_build_runner_fn`, `run()`, parser, `main()`)
- Test: `agent/tests/test_session_wiring.py`

**Interfaces:**
- Consumes: `agent.session.load` (Task 1); `run_tool(..., auth=...)` (Task 2).
- Produces: `_build_runner_fn(run_tool_fn, *, scope_check, exec_fn, egress, allow_bare=False, auth=None)` — the returned `(tool, target)` callable passes `auth=auth` to `run_tool_fn`. `run()` gains `session: dict | None = None` and builds its runner_fn with `auth=session`. CLI `--session <name>` loads `targets/<apex>/sessions/<name>.json`.

- [ ] **Step 1: Write the failing test.** Create `agent/tests/test_session_wiring.py`:

```python
from amaterasu.agent.orchestrator import _build_runner_fn, _build_parser


def test_build_runner_fn_threads_auth():
    seen = {}
    def fake_run_tool(tool, target, *, scope_check, exec_fn, egress, allow_bare, auth):
        seen["auth"] = auth
        return "ok"
    ctx = {"name": "u", "origin_apex": "t.com", "cookies": {"sid": "abc"}, "headers": {}}
    fn = _build_runner_fn(fake_run_tool, scope_check=lambda *a: True,
                          exec_fn=None, egress="proxy", auth=ctx)
    fn("httpx", "https://t.com/")
    assert seen["auth"] is ctx


def test_build_runner_fn_defaults_auth_none():
    seen = {}
    def fake_run_tool(tool, target, *, scope_check, exec_fn, egress, allow_bare, auth):
        seen["auth"] = auth
        return "ok"
    fn = _build_runner_fn(fake_run_tool, scope_check=lambda *a: True,
                          exec_fn=None, egress="proxy")
    fn("httpx", "https://t.com/")
    assert seen["auth"] is None


def test_parser_has_session_flag():
    args = _build_parser().parse_args(["t.com", "--scope", "x", "--session", "userA"])
    assert args.session == "userA"
```

- [ ] **Step 2: Run to verify it fails.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_session_wiring.py -v`
Expected: FAIL — `_build_runner_fn() got an unexpected keyword argument 'auth'` and `AttributeError: 'Namespace' object has no attribute 'session'`.

- [ ] **Step 3: Update `_build_runner_fn`.** In `agent/orchestrator.py`:

```python
def _build_runner_fn(run_tool_fn, *, scope_check, exec_fn, egress: str,
                     allow_bare: bool = False, auth: dict | None = None):
    """The `(tool, target) -> ToolResult` callable the deterministic phases use.
    Threads the egress tier AND (optionally) the authenticated session into every
    tool call."""
    return lambda tool, target: run_tool_fn(
        tool, target, scope_check=scope_check, exec_fn=exec_fn,
        egress=egress, allow_bare=allow_bare, auth=auth)
```

- [ ] **Step 4: Add `session` to `run()`.** Add `session: dict | None = None,` to the `run()` signature (next to `context_text`). Where `run()` builds the runner_fn for phases (the internal construction near the fingerprint/recon wiring), pass `auth=session`. If `run()` receives `runner_fn` pre-built from `main()` (it does — `runner_fn` is a param), then the threading happens in `main()` instead; in that case `run()` only needs `session` to inject into the hunt-agent context (Task 4). Keep `run()`'s `session` param and use it in Task 4; the runner-fn auth is wired in `main()` (next step).

- [ ] **Step 5: Wire `--session` in the parser and `main()`.** In `_build_parser()`, add:

```python
    p.add_argument("--session", default=None,
                   help="name of a saved AuthContext (targets/<apex>/sessions/<name>.json) "
                        "to hunt authenticated; unset = unauthenticated.")
```

In `main()`, after the apex dir / scope are resolved and before building `runner_fn`, load the session and pass it into `_build_runner_fn` and `run(..., session=...)`:

```python
    from amaterasu.agent import session as session_mod
    sess = session_mod.load(Path(apex_dir_resolved), args.session) if args.session else None
    if args.session and sess is None:
        raise SystemExit(f"--session {args.session!r}: no such session file under "
                         f"targets/{args.apex}/sessions/")
    # ... where runner_fn is built:
    runner_fn = _build_runner_fn(run_tool, scope_check=enum_check,
                                 exec_fn=_timeout_exec, egress=args.egress, auth=sess)
    # ... and in the run(...) call:
    #     session=sess,
```

(Use the apex dir variable that `main()` already computes for the target's state directory. Read the surrounding `main()` code to bind the exact variable name.)

- [ ] **Step 6: Run to verify the tests pass + full agent suite.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_session_wiring.py agent/tests/test_main_mock_offline.py -q`
Expected: PASS. Then `python3 -m pytest agent/tests -q` — no regressions.

- [ ] **Step 7: Commit.**

```bash
git add agent/orchestrator.py agent/tests/test_session_wiring.py
git commit -m "feat(orchestrator): --session loads an AuthContext and threads it to the runner"
```

---

### Task 4: Hunt-agent context injection + telemetry scrub

**Files:**
- Modify: `agent/orchestrator.py` (inject session headers into the hunt-agent body; scrub on event emit)
- Modify: `agent/blackboard.py` OR the EventLog emit path (scrub session values) — read to find the single emit chokepoint.
- Test: `agent/tests/test_session_agent_context.py`

**Interfaces:**
- Consumes: `agent.session.header_args`, `agent.session.scrub` (Task 1); `run()`'s `session` param (Task 3).
- Produces: when `session` is set, the hunt agent's prompt body carries an explicit "authenticated session — send these headers on every request" block listing `header_args(session)`; and every string written to `events.jsonl` is passed through `scrub(text, session)`.

- [ ] **Step 1: Write the failing test.** Create `agent/tests/test_session_agent_context.py`:

```python
from amaterasu.agent import session as S


def test_agent_body_carries_session_headers():
    from amaterasu.agent.orchestrator import _session_context_block
    block = _session_context_block({"cookies": {"sid": "abc"}, "headers": {"Authorization": "Bearer X"}})
    assert "Cookie: sid=abc" in block
    assert "Authorization: Bearer X" in block
    assert _session_context_block(None) == ""


def test_event_emit_scrubs_session_values(tmp_path):
    # A finding note containing a session value must be redacted in events.jsonl.
    from amaterasu.agent.blackboard import Apex
    ctx = {"cookies": {"sid": "SECRET123"}, "headers": {}}
    a = Apex(tmp_path / "t.com")
    a.set_session_scrub(ctx)                       # new: register the active session
    a.elog_emit_note("hunt found sid=SECRET123 reflected")   # helper that emits through scrub
    text = (tmp_path / "t.com" / "events.jsonl").read_text()
    assert "SECRET123" not in text
    assert "<redacted>" in text
```

(If the emit chokepoint differs, adapt the test to drive the real emit path; the invariant to prove is: **no session value reaches `events.jsonl`**.)

- [ ] **Step 2: Run to verify it fails.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_session_agent_context.py -v`
Expected: FAIL — `_session_context_block` / scrub wiring absent.

- [ ] **Step 3: Implement the context block.** In `agent/orchestrator.py`:

```python
def _session_context_block(session: dict | None) -> str:
    """A prompt block telling the hunt agent to send the authenticated session's
    headers on every request it makes (Burp/MCP), so it acts as the logged-in user."""
    if not session:
        return ""
    from amaterasu.agent.session import header_args
    hdrs = header_args(session)
    if not hdrs:
        return ""
    lines = "\n".join(f"  {h}" for h in hdrs)
    return ("\n# AUTHENTICATED SESSION — send these headers on EVERY request "
            "(you are logged in as this user):\n" + lines + "\n")
```

Append `_session_context_block(session)` to the hunt agent's body where `_hunt_body(...)` is assembled / passed to `run_agent` (read the hunt-dispatch site ~line 664 and the `_hunt_body` builder to thread `session` in — the block is prepended to the body text so it rides in every hunt lap).

- [ ] **Step 4: Implement the telemetry scrub.** Read the EventLog emit path (`grep -n "def emit" agent/*.py`). At the single point where an event dict is serialized to `events.jsonl`, pass the serialized string through `session.scrub(text, active_session)`. Register the active session once (e.g. an `EventLog.set_scrub(ctx)` setter called from `run()` when `session` is set). Provide the small helpers the test drives (`Apex.set_session_scrub` / an emit-through-scrub path) or adapt the test to the real API — the binding invariant is that no session value is ever written unredacted.

- [ ] **Step 5: Run to verify the tests pass + regressions.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_session_agent_context.py agent/tests/test_graph.py agent/tests/test_cost_report.py -q`
Expected: PASS (events still parse; scrub only rewrites values). Then `python3 -m pytest agent/tests -q`.

- [ ] **Step 6: Commit.**

```bash
git add agent/orchestrator.py agent/blackboard.py agent/tests/test_session_agent_context.py
git commit -m "feat(session): inject session headers into the hunt agent + scrub secrets from telemetry"
```

---

## Self-Review

**Spec coverage (Slice 1 portion):** AuthContext model/storage/render (§2.1) → Task 1. HTTP-layer injection + `header_flag` + scope-gate + `--session` (§2.2) → Tasks 2–3. Hunt-agent Burp-path injection + secret scrub (§2.2 + §4.3) → Task 4. Browser bring-up (§2.3), assisted capture (§2.4), dashboard cred store (§2.5), and `session doctor` liveness are **out of Slice 1** — their own plans.

**Placeholder scan:** Task 3 Step 5 and Task 4 Steps 3–4 intentionally point the implementer at the exact surrounding code to bind one variable/emit-chokepoint name that cannot be quoted without the full function in view; every other step carries complete code. This is a directed read, not a "figure it out" — the invariant and the API shape are specified.

**Type consistency:** `AuthContext` is a `dict` throughout. `header_args`/`cookie_header`/`auth_applies`/`scrub` signatures in Task 1 match their uses in Tasks 2 (`_apply_auth`) and 4 (`_session_context_block`, scrub). `run_tool(..., auth=None)` (Task 2) matches `_build_runner_fn`'s call (Task 3) and the wiring test's fake (Task 3 Step 1).

**Scope:** Slice 1 is one coherent, shippable subsystem — authenticated hunting via a manually-dropped session file — with no browser/dashboard dependency. It is independently valuable and fully unit-testable.
