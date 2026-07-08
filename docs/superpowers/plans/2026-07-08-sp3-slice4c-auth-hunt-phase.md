# SP3 Slice 4c — `auth_hunt` phase + unauth nav pass — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Wire SP1 (AuthContext), SP2 (deep crawl), and SP3 (replay engine + MCP tool) into a real, precondition-gated **`auth_hunt` pipeline phase** that hunts the authenticated surface with a separate budget, plus a light anonymous navigation pass in the standard `hunt` phase.

**Architecture:** `auth_hunt` runs after the unauth `hunt` phase. It gates on ≥1 *live* AuthContext (SP1 session doctor), dual-context-crawls each live identity (SP2 `crawl_live` on a per-context Chrome profile), runs the SP3 replay `sweep` across each ordered context pair, seeds the resulting `authed`-tagged surface into the shared blackboard, then works that worklist with an authenticated hunt agent that has the `replay`/`replay_race` + chrome-devtools tools. Budget is computed independently (`compute_auth_hunt_budget`) so unauth churn can't starve it. The assembly logic lives in a new pure module `agent/auth_hunt.py` with all live I/O injected, so it is offline-testable; the browser/network end-to-end is a documented deferred live smoke (as SP2 live-wiring landed).

**Tech Stack:** Python 3, pytest. Builds on `agent/replay.py` (`sweep`, `cases_to_surface`, `build_send_fn`), `agent/crawl.py` (`crawl_live`, `capture_contexts`, `endpoints_to_surface`), `agent/session.py` (`list`, `session_probe`, `header_args`), `agent/browser.py` (`launch_argv`, `LiveBrowser`, `live_driver`), `agent/personas.py` (`build_context`), `agent/rank.py` (`rank_surface`), `agent/orchestrator.py` (the phase machine).

## Global Constraints

- **Package rooting:** imports are `amaterasu.agent.*`. Tests run **from inside the repo** (`cd amaterasu && python3 -m pytest agent/tests/...`); `conftest.py` roots imports — no `PYTHONPATH`.
- **Precondition-gated, never silently missing:** `auth_hunt` is in the default phase list but is a **logged no-op** when no live AuthContext exists (emit an event; never crash, never silently skip). Mirrors the fail-open crawl-seed pattern in `_crawl_seed_surface`.
- **Separate budget (MANDATORY):** `auth_hunt` computes its OWN budget from the live-context count (`compute_auth_hunt_budget`), independent of `compute_hunt_budget`. Floors ≥1 per live context.
- **Shared worklist, tagged (not forked):** one blackboard `surface`. Each item carries `auth_level: "unauth" | "authed"` and `source: "fingerprint" | "crawl" | "replay"`. `hunt` works `unauth`; `auth_hunt` works `authed`. `blackboard.add_surface` already preserves arbitrary keys and dedups on `(url, param, vuln_class)`.
- **Fail-closed egress reused:** every replayed request routes through `replay.build_send_fn` (leak-guarded, refuses on egress leak). Every navigation/tool still routes through the existing scope gate + ROE. No new safety surface — reuse the three deterministic layers.
- **Soft per-phase tool scoping:** `allowed_tools` is fixed per provider (not per call). This slice ADDS `mcp__replay__*` + `mcp__chrome__*` to the shared allow list and scopes the unauth/authed split via **persona** (the unauth `hunt` persona never mentions replay; the `auth_hunt` persona + `idor-replay` skill do). The replay MCP's own gates (scope, required justification, identity-load-or-refuse) are the real boundary — same philosophy as the arsenal allow-list comment in `provider.py`. Hard per-phase tool isolation (a second restricted provider) is a documented follow-up, NOT in this slice.
- **Determinism in tests:** `auth_hunt.py` takes injected `capture_fn` / `sweep_fn` / `probe_fn` seams; the per-context browser factory and the phase's live crawl are `# pragma: no cover` integration seams. NO real browser or network in the unit suite.
- **Spec:** `docs/superpowers/specs/2026-07-07-sp3-stateful-replay-harness-design.md` §4.8 (auth_hunt phase) and §4.9 (unauth nav pass).

---

### Task 1: budget + config constants

**Files:**
- Modify: `agent/config.py` (add `compute_auth_hunt_budget`, `AUTH_HUNT_PER_CONTEXT`, `CRAWL_UNAUTH_MAX_PAGES` in the SP3 block)
- Test: `agent/tests/test_auth_hunt_budget.py` (create)

**Interfaces:**
- Consumes: `config.HUNT_BUDGET_CAP` (existing, 4000).
- Produces:
  - `config.compute_auth_hunt_budget(explicit, live_contexts:int) -> int` — 0 live contexts ⇒ 0 (phase inert); else `max(live_contexts, min(HUNT_BUDGET_CAP, live_contexts*AUTH_HUNT_PER_CONTEXT))`; explicit override honored verbatim.
  - `config.AUTH_HUNT_PER_CONTEXT` (int), `config.CRAWL_UNAUTH_MAX_PAGES` (int).

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_auth_hunt_budget.py`:

```python
from amaterasu.agent.config import compute_auth_hunt_budget, HUNT_BUDGET_CAP


def test_zero_contexts_is_inert():
    assert compute_auth_hunt_budget(None, 0) == 0


def test_floor_at_least_one_per_context():
    assert compute_auth_hunt_budget(None, 1) >= 1
    assert compute_auth_hunt_budget(None, 3) >= 3


def test_explicit_override_honored():
    assert compute_auth_hunt_budget(7, 2) == 7
    assert compute_auth_hunt_budget(0, 5) == 0


def test_capped_for_safety():
    assert compute_auth_hunt_budget(None, 10_000) == HUNT_BUDGET_CAP
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_auth_hunt_budget.py -v`
Expected: FAIL — `cannot import name 'compute_auth_hunt_budget'`.

- [ ] **Step 3: Implement in `agent/config.py`**

In the SP3 §4.5 block (after `REPLAY_MAX_CONCURRENCY`), add the constants:

```python
AUTH_HUNT_PER_CONTEXT = 4       # authed hunts allotted per live AuthContext
CRAWL_UNAUTH_MAX_PAGES = 8      # anon nav pass in the standard hunt phase (§4.9) — light
```

After `compute_hunt_budget` (near line 283), add:

```python
def compute_auth_hunt_budget(explicit, live_contexts: int) -> int:
    """Authenticated-hunt budget, INDEPENDENT of the unauth hunt budget (§4.8), so
    unauth churn can't starve high-impact authenticated testing. 0 live contexts ->
    0 (the phase is inert). Floors at >=1 per live context; explicit override honored
    verbatim; capped by HUNT_BUDGET_CAP for safety."""
    from math import ceil
    if explicit is not None:
        return explicit
    n = max(0, live_contexts)
    if n == 0:
        return 0
    return max(n, min(HUNT_BUDGET_CAP, ceil(n * AUTH_HUNT_PER_CONTEXT)))
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_auth_hunt_budget.py -v`
Expected: 4 passed.

- [ ] **Step 5: Commit**

```bash
git add agent/config.py agent/tests/test_auth_hunt_budget.py
git commit -m "feat(sp3): compute_auth_hunt_budget + auth/crawl config constants"
```

---

### Task 2: per-context Chrome profile + live capture factory

**Files:**
- Modify: `agent/browser.py` (`_profile_dir` accepts `context`; `launch_argv` threads `context`)
- Modify: `agent/crawl.py` (add `live_capture_factory`)
- Test: `agent/tests/test_browser_profile_context.py` (create)

**Interfaces:**
- Consumes: `browser.launch_argv`, `crawl.LiveBrowser`, `crawl.live_driver`.
- Produces:
  - `browser._profile_dir(apex_dir, context=None) -> Path` — `<apex_dir>/chrome-profile` (context None, back-compat) or `<apex_dir>/chrome-profile/<context>`.
  - `browser.launch_argv(apex, apex_dir, in_patterns, *, headless=..., scope_gate=..., context=None)` — emits `--userDataDir=<per-context profile>`.
  - `crawl.live_capture_factory(apex, apex_dir, in_patterns, in_scope_fn) -> factory` where `factory(context) -> driver_fn` binds a live browser to that context's OWN profile; `factory.close_all()` tears the browsers down. Integration seam (`# pragma: no cover`).

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_browser_profile_context.py`:

```python
from pathlib import Path
from amaterasu.agent import browser as B


def test_profile_dir_default_is_backcompat():
    assert B._profile_dir(Path("/t/apex")) == Path("/t/apex/chrome-profile")


def test_profile_dir_per_context_is_isolated():
    a = B._profile_dir(Path("/t/apex"), context="userA")
    b = B._profile_dir(Path("/t/apex"), context="userB")
    assert a != b
    assert a == Path("/t/apex/chrome-profile/userA")


def test_launch_argv_threads_context_profile():
    argv = B.launch_argv("apex.test", Path("/t/apex"), ["apex.test"],
                         headless=True, context="userA")
    joined = " ".join(argv)
    assert "--userDataDir=/t/apex/chrome-profile/userA" in joined
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_browser_profile_context.py -v`
Expected: FAIL — `launch_argv() got an unexpected keyword argument 'context'`.

- [ ] **Step 3: Implement in `agent/browser.py`**

Change `_profile_dir` (currently returns `Path(apex_dir) / "chrome-profile"`):

```python
def _profile_dir(apex_dir: Path, context: str | None = None) -> Path:
    base = Path(apex_dir) / "chrome-profile"
    return base / context if context else base
```

In `launch_argv`, add a `context: str | None = None` keyword parameter and pass it through to `_profile_dir`. The existing line
`f"--userDataDir={_profile_dir(apex_dir)}",`
becomes:
`f"--userDataDir={_profile_dir(apex_dir, context)}",`

- [ ] **Step 4: Implement `live_capture_factory` in `agent/crawl.py`**

Append near `crawl_live`:

```python
def live_capture_factory(apex, apex_dir, in_patterns, in_scope_fn):  # pragma: no cover - integration
    """driver_factory(context) -> a live crawl driver bound to that context's OWN
    persistent Chrome profile, so each AuthContext crawls as its own logged-in user
    (chrome-devtools-mcp has no per-request cookie tool; auth rides the profile).
    For capture_contexts (SP3 §4.2). Call factory.close_all() when the sweep is done.
    Precondition: the operator warmed each context's profile via assisted capture."""
    from amaterasu.agent import browser as B
    browsers = []

    def factory(context):
        argv = B.launch_argv(apex, apex_dir, in_patterns, headless=True, context=context)
        live = LiveBrowser(argv)
        live.__enter__()
        browsers.append(live)
        return live_driver(live, in_scope_fn)

    def close_all():
        for b in browsers:
            try:
                b.__exit__(None, None, None)
            except Exception:
                pass
    factory.close_all = close_all
    return factory
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_browser_profile_context.py agent/tests/test_browser.py -v`
Expected: all pass (new 3 + existing browser tests still green — `context=None` preserves the old profile path).

- [ ] **Step 6: Commit**

```bash
git add agent/browser.py agent/crawl.py agent/tests/test_browser_profile_context.py
git commit -m "feat(sp3): per-context Chrome profile + live_capture_factory (dual-context crawl seam)"
```

---

### Task 3: `agent/auth_hunt.py` — liveness gate + authed-surface assembly

**Files:**
- Create: `agent/auth_hunt.py`
- Test: `agent/tests/test_auth_hunt_assembly.py` (create)

**Interfaces:**
- Consumes: `session.load`, `crawl.endpoints_to_surface`, `replay.cases_to_surface`, `rank.rank_surface`. Injected seams: `probe_fn(ctx_dict)->bool`, `capture_fn(host,*,contexts)->{ctx:{"endpoints":[...]}}`, `sweep_fn(apex_dir,*,owner_ctx,other_ctx,scope_gate,send_fn)->[case,...]`.
- Produces:
  - `auth_hunt.live_auth_contexts(apex_dir, ctx_names, *, probe_fn) -> list[str]` — the subset that loads AND probes live.
  - `auth_hunt.sweep_pairs(live) -> list[tuple]` — `[(x,x)]` for one context (unauth-diff BAC only), all ordered distinct pairs for ≥2.
  - `auth_hunt.build_authed_surface(host, *, apex_dir, scope_gate, send_fn, live_ctxs, capture_fn, sweep_fn) -> list[dict]` — `authed`-tagged, deduped, ranked surface items.
  - `auth_hunt.retag_needs_session(sd) -> int` — retags `unauth` surface items whose probe_memory shows a login-wall/401 to `authed` (the feedback edge); returns count.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_auth_hunt_assembly.py`:

```python
from amaterasu.agent import auth_hunt


def test_live_auth_contexts_filters_dead(monkeypatch):
    ctxs = {"userA": {"origin_apex": "x.test"}, "userB": {"origin_apex": "x.test"}}
    monkeypatch.setattr(auth_hunt.session_mod, "load",
                        lambda apex_dir, name: ctxs.get(name))
    live = auth_hunt.live_auth_contexts(
        "/t/apex", ["userA", "userB", "gone"],
        probe_fn=lambda ctx: ctx.get("origin_apex") == "x.test" and ctx is ctxs["userA"])
    assert live == ["userA"]          # userB probes dead, gone doesn't load


def test_sweep_pairs_single_is_self_for_unauth_diff():
    assert auth_hunt.sweep_pairs(["userA"]) == [("userA", "userA")]


def test_sweep_pairs_two_is_both_directions():
    assert set(auth_hunt.sweep_pairs(["a", "b"])) == {("a", "b"), ("b", "a")}


def test_build_authed_surface_tags_and_merges(monkeypatch):
    def capture_fn(host, *, contexts):
        return {c: {"endpoints": [{"method": "GET", "path": "/api/orders/:id",
                                   "url": f"https://{host}/api/orders/8"}]}
                for c in contexts}

    def sweep_fn(apex_dir, *, owner_ctx, other_ctx, scope_gate, send_fn):
        return [{"type": "replay_case", "vuln_class": "idor", "method": "GET",
                 "url": "https://h.test/api/orders/8", "ref": "8",
                 "confidence": "strong", "why": "cross 200"}]

    items = auth_hunt.build_authed_surface(
        "h.test", apex_dir="/t/apex", scope_gate=None, send_fn=None,
        live_ctxs=["userA", "userB"], capture_fn=capture_fn, sweep_fn=sweep_fn)
    assert items and all(it["auth_level"] == "authed" for it in items)
    sources = {it["source"] for it in items}
    assert "crawl" in sources and "replay" in sources     # both step-2 and step-4 seeded
    # replay_case is impact-tier 1 and outranks a plain crawl endpoint
    assert items[0]["source"] == "replay"


def test_retag_needs_session_flips_login_walled_items():
    class _SD:
        def __init__(self):
            self.state = {
                "surface": [{"url": "https://h/a", "param": "", "vuln_class": "idor",
                             "auth_level": "unauth"}],
                "probe_memory": [{"url": "https://h/a", "param": "",
                                  "observed": "Please log in to continue", "verdict": "no"}],
            }
            self.saved = False

        def save(self):
            self.saved = True

    sd = _SD()
    n = auth_hunt.retag_needs_session(sd)
    assert n == 1 and sd.state["surface"][0]["auth_level"] == "authed"
    assert sd.state["surface"][0]["source"] == "feedback"
    assert sd.saved
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_auth_hunt_assembly.py -v`
Expected: FAIL — `No module named 'amaterasu.agent.auth_hunt'`.

- [ ] **Step 3: Implement `agent/auth_hunt.py`**

```python
"""SP3 §4.8 authenticated-hunt assembly: the pure, offline-testable glue between
SP1 AuthContexts, SP2 crawl, and the SP3 replay sweep. All live I/O (browser crawl,
network replay, session probe) is passed in as injected seams so the orchestrator
phase stays thin and this logic is unit-testable without a browser or a network."""
from __future__ import annotations

from amaterasu.agent import crawl as crawl_mod
from amaterasu.agent import replay as replay_mod
from amaterasu.agent import rank as rank_mod
from amaterasu.agent import session as session_mod

# Login-wall markers reused for the feedback edge (kept local + small; session.py
# owns the authoritative probe markers, this is the coarse "hunt hit a login wall").
_LOGIN_WALL = ("log in", "login", "sign in", "signin", "unauthorized",
               "authentication required", "please authenticate", "401")


def live_auth_contexts(apex_dir, ctx_names, *, probe_fn) -> list[str]:
    """The subset of ctx_names whose AuthContext still loads AND reads logged-in
    (SP1 session doctor). probe_fn(ctx_dict)->bool is injected (bind session.session_probe
    to a runner in the orchestrator). Dead/missing contexts are dropped."""
    live: list[str] = []
    for name in ctx_names or []:
        ctx = session_mod.load(apex_dir, name)
        if ctx and probe_fn(ctx):
            live.append(name)
    return live


def sweep_pairs(live: list[str]) -> list[tuple]:
    """Ordered replay directions. One live context -> self-pair (the sweep's unauth
    replay leg still yields the unauth-diff BAC case; the cross leg self-compares and
    can never score a false strong IDOR by the own-object control). >=2 -> every
    ordered distinct pair (owner -> other, both directions)."""
    if not live:
        return []
    if len(live) == 1:
        return [(live[0], live[0])]
    return [(a, b) for a in live for b in live if a != b]


def _dedup(items: list[dict]) -> list[dict]:
    seen = set()
    out = []
    for it in items:
        key = (it.get("url", ""), it.get("param", ""), it.get("vuln_class", ""))
        if key not in seen:
            seen.add(key)
            out.append(it)
    return out


def build_authed_surface(host, *, apex_dir, scope_gate, send_fn, live_ctxs,
                         capture_fn, sweep_fn) -> list[dict]:
    """Assemble the authenticated worklist (§4.8 steps 2-4), deduped + impact-ranked.
    (2/3) dual-context crawl -> each context's endpoints as authed surface;
    (4) replay sweep across each sweep_pair -> replay_case authed surface.
    capture_fn(host,*,contexts)->{ctx:{"endpoints":[...]}} and
    sweep_fn(apex_dir,*,owner_ctx,other_ctx,scope_gate,send_fn)->[case,...] are the
    injected live seams (real = crawl.capture_contexts result + replay.sweep)."""
    items: list[dict] = []
    cap = capture_fn(host, contexts=live_ctxs) or {}
    for ctx, res in cap.items():
        for it in crawl_mod.endpoints_to_surface((res or {}).get("endpoints", []), host):
            it["auth_level"] = "authed"
            it["captured_as"] = ctx
            items.append(it)
    for owner, other in sweep_pairs(live_ctxs):
        cases = sweep_fn(apex_dir, owner_ctx=owner, other_ctx=other,
                         scope_gate=scope_gate, send_fn=send_fn) or []
        items.extend(replay_mod.cases_to_surface(cases, host))
    return rank_mod.rank_surface(_dedup(items))


def retag_needs_session(sd) -> int:
    """Feedback edge (§4.8): an unauth surface item whose probe_memory shows a
    login wall / 401 is re-tagged authed so auth_hunt picks it up. Returns the count
    retagged. Deterministic; keyed on (url, param)."""
    mem = sd.state.get("probe_memory", [])
    walled = {(m.get("url", ""), m.get("param", ""))
              for m in mem
              if any(w in str(m.get("observed", "")).lower() for w in _LOGIN_WALL)}
    n = 0
    for it in sd.state.get("surface", []):
        if it.get("auth_level", "unauth") != "authed" and \
                (it.get("url", ""), it.get("param", "")) in walled:
            it["auth_level"] = "authed"
            it["source"] = "feedback"
            n += 1
    if n:
        sd.save()
    return n
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_auth_hunt_assembly.py -v`
Expected: 5 passed.

- [ ] **Step 5: Commit**

```bash
git add agent/auth_hunt.py agent/tests/test_auth_hunt_assembly.py
git commit -m "feat(sp3): auth_hunt assembly — liveness gate, dual-context surface, feedback retag"
```

---

### Task 4: authed persona + skill + tool allow-list

**Files:**
- Create: `agent/roles/auth_hunt.md`
- Modify: `agent/personas.py` (`build_context` handles `auth_hunt`)
- Modify: `agent/provider.py` (`DEFAULT_ALLOWED` += replay + chrome tools)
- Test: `agent/tests/test_personas_auth_hunt.py` (create)

**Interfaces:**
- Consumes: `personas.load_role`, `personas.skill_dir_for`, `personas.load_skill`, the `arsenal/skills/idor-replay/SKILL.md` (from slice 4b).
- Produces: `build_context("auth_hunt", vuln_class)` returns a persona block that inlines BOTH the vuln-class hunting skill (when known) AND the `idor-replay` MCP-tool skill.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_personas_auth_hunt.py`:

```python
from amaterasu.agent.personas import build_context


def test_auth_hunt_inlines_idor_replay_skill():
    ctx = build_context("auth_hunt", "idor")
    assert "AGENT PERSONA (auth_hunt)" in ctx
    # the replay MCP-tool skill is always taught in the authed loop
    assert "replay(" in ctx or "replay_race" in ctx


def test_auth_hunt_also_inlines_vuln_class_skill():
    ctx = build_context("auth_hunt", "idor")
    assert "IDOR" in ctx or "idor" in ctx
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_personas_auth_hunt.py -v`
Expected: FAIL — no `AGENT PERSONA (auth_hunt)` block (role file + branch missing).

- [ ] **Step 3: Create `agent/roles/auth_hunt.md`**

```markdown
---
name: auth_hunt
role: Authenticated multi-account hunter
---

You hunt the AUTHENTICATED surface with two accounts (user A / user B) already
logged in. Your edge is state + identity: you can navigate to establish an object,
capture its exact request, and replay it as another account or unauthenticated.

Operating loop:
- Establish state as the owner (navigate/click to create or open an object you own).
- Capture the concrete object-scoped request (a real id in the path/params).
- Test access: `replay(url, as_identity="userB")` and `replay(url, as_identity="none")`.
  Same object + 2xx as another user or as nobody = IDOR / broken access control.
- State-changing abuse: `replay_race(url, "POST", justification="…", mode="burst"|"cross")`.

Rules:
- A strong IDOR needs the cross response to match YOUR object AND differ from the
  other account's own object at that endpoint. One replay is a LEAD, not a
  confirmation — report what you observed, do not overclaim.
- Justify every mutating replay/race — it sends real (railed) traffic.
- Everything is scope-gated + egress-proxied by construction. A `refused` field is a
  gate blocking you (out-of-scope / mutating-without-justification / egress-leak /
  unknown-identity) — read it, don't retry blindly.
```

- [ ] **Step 4: Implement the `build_context` branch in `agent/personas.py`**

Replace the `if role == "hunt":` block inside `build_context` with:

```python
    if role in ("hunt", "auth_hunt"):
        sd = skill_dir_for(_first_mappable(vuln_class))
        if sd:
            inline.append(sd)
        elif role == "hunt":
            name_only = _HUNT_DEFAULTS
        if role == "auth_hunt":
            inline.append("idor-replay")   # always teach the replay MCP tool
    elif role in _ROLE_SKILL:
        inline.append(_ROLE_SKILL[role])
```

- [ ] **Step 5: Add replay + chrome tools to `DEFAULT_ALLOWED` in `agent/provider.py`**

In the `DEFAULT_ALLOWED` list, after the `mcp__rag__rag_search` / `mcp__burp__*` line, add:

```python
                   # SP3 authenticated hunt: replay/replay_race (justification-railed
                   # in the server) + chrome-devtools navigation. Shared list; the
                   # unauth/authed split is persona-scoped (see slice-4c plan).
                   "mcp__replay__replay", "mcp__replay__replay_race", "mcp__chrome__*",
```

- [ ] **Step 6: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_personas_auth_hunt.py agent/tests/test_personas.py -v`
Expected: all pass (new 2 + existing personas tests unchanged — `hunt` role behavior is preserved).

- [ ] **Step 7: Commit**

```bash
git add agent/roles/auth_hunt.md agent/personas.py agent/provider.py agent/tests/test_personas_auth_hunt.py
git commit -m "feat(sp3): auth_hunt persona + idor-replay skill inlining + replay/chrome tool allow-list"
```

---

### Task 5: wire the `auth_hunt` phase into the orchestrator

**Files:**
- Modify: `agent/config.py` (`PHASES` gains `"auth_hunt"` after `"hunt"`)
- Modify: `agent/orchestrator.py` (`_auth_hunt_body` helper + the `auth_hunt` phase block in `run()`)
- Test: `agent/tests/test_orchestrator_auth_hunt.py` (create)

**Interfaces:**
- Consumes: `auth_hunt.live_auth_contexts`/`build_authed_surface`/`retag_needs_session`, `config.compute_auth_hunt_budget`, `session.list`/`session_probe`/`header_args`, `replay.build_send_fn`, `crawl.capture_contexts`/`live_capture_factory`, `replay.sweep`, `dispatch.run_agent`, `evidence.gate`, existing `rank_surface`/`_proof_check`/`PROOF_REQUIRED`.
- Produces: an `auth_hunt` phase that (a) is a logged no-op with 0 live contexts, (b) seeds `authed` surface and dispatches an authenticated agent per authed item under `compute_auth_hunt_budget`, (c) runs the feedback retag before assembly.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_orchestrator_auth_hunt.py`. Reuse the harness style from `agent/tests/test_orchestrator_phases.py` (a `FakeProvider`, a fake `runner_fn`, a fake `query_fn`; `run(..., phases=[...])`). This test drives ONLY the `auth_hunt` phase by pre-seeding one host + monkeypatching the assembly seams:

```python
from pathlib import Path
from amaterasu.agent import orchestrator as O
from amaterasu.agent import auth_hunt as AH
from amaterasu.agent.provider import FakeProvider


def _bootstrap_apex(tmp_path, host="h.test"):
    """A minimal Apex with one fingerprinted host, ready for the auth_hunt phase."""
    base = tmp_path / "targets"
    apex = O.Apex(base / host)
    apex.add_subdomain(host, live=True, tech=["nginx"], tier="core")
    sd = apex.subdomain(host)
    sd.set_fingerprint({"server": {"cve": []}, "js": {"endpoints": []}, "client": {}})
    apex.save()
    return base, host


def test_auth_hunt_noop_without_live_contexts(tmp_path, monkeypatch, capsys):
    base, host = _bootstrap_apex(tmp_path)
    monkeypatch.setattr(AH.session_mod, "list", lambda apex_dir: [])
    prov = FakeProvider()
    O.run(host, in_scope=[host], base=base, provider=prov,
          runner_fn=lambda *a, **k: {"exit_code": 0, "raw": ""},
          query_fn=lambda *a, **k: [], phases=["auth_hunt"])
    # inert: no authed agent dispatched
    assert not any(c.get("role") == "auth_hunt" for c in prov.calls)
    assert "auth_hunt" in capsys.readouterr().out


def test_auth_hunt_seeds_authed_surface_and_dispatches(tmp_path, monkeypatch):
    base, host = _bootstrap_apex(tmp_path)
    monkeypatch.setattr(AH.session_mod, "list", lambda apex_dir: ["userA", "userB"])
    monkeypatch.setattr(O, "_auth_live_contexts",
                        lambda apex_dir, names: ["userA", "userB"])
    monkeypatch.setattr(O.auth_hunt_mod, "build_authed_surface",
                        lambda host, **k: [{"url": f"https://{host}/api/orders/8",
                                            "host": host, "param": "8",
                                            "vuln_class": "idor", "case": "replay_case",
                                            "source": "replay", "auth_level": "authed",
                                            "impact_tier": 1, "rank_boost": 3}])
    prov = FakeProvider(default='{"vuln_class":"idor","response":"","proof_note":""}')
    O.run(host, in_scope=[host], base=base, provider=prov,
          runner_fn=lambda *a, **k: {"exit_code": 0, "raw": ""},
          query_fn=lambda *a, **k: [], phases=["auth_hunt"])
    assert any(c.get("role") == "auth_hunt" for c in prov.calls)
    sd = O.Apex(base / host).subdomain(host)
    assert any(it.get("auth_level") == "authed"
               for it in sd.state.get("surface", []))
```

> Note for the implementer: match `FakeProvider`'s real constructor/attribute names to `agent/provider.py` (it records `.calls`; adapt `default=`/`role` capture to however the existing phase tests assert dispatch — see `test_orchestrator_phases.py`). The two behaviors under test (no-op vs dispatch) are the contract; keep those assertions, adjust the harness plumbing to the existing fakes.

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_orchestrator_auth_hunt.py -v`
Expected: FAIL — `run()` has no `auth_hunt` phase (`AttributeError: _auth_live_contexts` / no dispatch).

- [ ] **Step 3: Add `"auth_hunt"` to `PHASES` in `agent/config.py`**

```python
PHASES = ["recon", "fingerprint", "triage", "cve_analyst", "hunt", "auth_hunt", "validate", "report"]
```

- [ ] **Step 4: Add the helper + phase block in `agent/orchestrator.py`**

Add the module import near the other `from amaterasu.agent import ...` lines:

```python
from amaterasu.agent import auth_hunt as auth_hunt_mod
```

Add a thin liveness wrapper near `_crawl_seed_surface` (binds the injected probe seam to the real runner + session probe; separated so the phase test can monkeypatch it):

```python
def _auth_live_contexts(apex_dir, ctx_names):  # pragma: no cover - thin live wrapper
    """Live AuthContext names via SP1 session doctor over a curl runner."""
    from amaterasu.agent import session as session_mod
    runner = session_mod._default_runner()
    return auth_hunt_mod.live_auth_contexts(
        apex_dir, ctx_names, probe_fn=lambda ctx: session_mod.session_probe(ctx, runner))


def _auth_hunt_body(item, live_ctxs) -> str:
    """The authed hunt prompt: the object-scoped lead + the identities available."""
    return (f"AUTHENTICATED lead on {item.get('host','')}: {item.get('vuln_class','')} "
            f"at {item.get('url','')} (param {item.get('param','')!r}, "
            f"case {item.get('case','')}). Logged-in identities: {live_ctxs}. Use the "
            f"replay / replay_race MCP tools (and chrome-devtools navigation) to test "
            f"cross-account access and, where state-changing, a race. Report what you "
            f"OBSERVED as JSON candidates; a single replay is a lead, not a confirmation.")
```

Add the phase block in `run()` **immediately after the `if "hunt" in phases:` block closes and before the `if "validate" in phases:` block** (so it runs after unauth hunt, before validate). Use `apex`, `gate`, `provider`, `elog`, `pick`, `session`, `egress`, `max_hunts`, `in_scope` from the enclosing `run()` scope:

```python
    # auth_hunt (SP3 §4.8): authenticated, multi-account testing. Precondition-gated —
    # a logged no-op when no live AuthContext exists (never silently missing). Its own
    # budget (compute_auth_hunt_budget) isolates it from unauth churn.
    if "auth_hunt" in phases:
        _set_phase("auth_hunt")
        ctx_names = session_mod.list(apex.dir)
        live_ctxs = _auth_live_contexts(apex.dir, ctx_names) if ctx_names else []
        if not live_ctxs:
            print("orchestrator: auth_hunt — no live AuthContext (register + assisted-"
                  "capture users via the dashboard); phase is a no-op.")
            elog.emit("auth_hunt_skipped", phase="auth_hunt",
                      detail={"registered": len(ctx_names), "live": 0})
        else:
            send_fn = replay_mod.build_send_fn()
            capture_factory = crawl_mod.live_capture_factory(
                apex_host, apex.dir, in_scope, gate.allows)

            def _capture_fn(host, *, contexts):
                out = crawl_mod.capture_contexts(
                    host, apex_dir=apex.dir, in_scope_fn=gate.allows,
                    contexts=contexts, driver_factory=capture_factory)
                # capture_contexts persists instances; re-read endpoints per context
                # for the surface seed (offloaded, cheap).
                return {c: {"endpoints": crawl_mod.instances_to_endpoints(
                    crawl_mod.load_instances(apex.dir, c))} for c in contexts}

            auth_budget = compute_auth_hunt_budget(max_hunts, len(live_ctxs))
            a_hunts = 0
            for sub in apex.state["subdomains"]:
                if sub.get("variant_of") or a_hunts >= auth_budget:
                    continue
                sd = apex.subdomain(sub["host"])
                elog.note_position(host=sub["host"])
                auth_hunt_mod.retag_needs_session(sd)          # feedback edge
                try:
                    authed = auth_hunt_mod.build_authed_surface(
                        sub["host"], apex_dir=apex.dir, scope_gate=gate,
                        send_fn=send_fn, live_ctxs=live_ctxs,
                        capture_fn=_capture_fn, sweep_fn=replay_mod.sweep)
                except Exception as exc:  # fail-open: assembly never sinks the phase
                    print(f"auth_hunt {sub['host']}: assembly failed ({exc!r}); skipped")
                    authed = []
                sd.add_surface(authed)
                worklist = [it for it in sd.state.get("surface", [])
                            if it.get("auth_level") == "authed"
                            and not sd.is_tested(_authed_key(it))]
                for item in worklist:
                    if a_hunts >= auth_budget:
                        break
                    a_hunts += 1
                    hres = run_agent_mod.run_agent(
                        "auth_hunt", _auth_hunt_body(item, live_ctxs), in_scope,
                        provider=provider, model=pick("hunt", case=item.get("case")),
                        vuln_class=item.get("vuln_class"), tools_on=True)
                    sd.mark_tested(_authed_key(item))
                    _record_auth_candidates(sd, sub["host"], item, hres, gate, elog)
            if hasattr(capture_factory, "close_all"):
                capture_factory.close_all()
            elog.emit("auth_hunt_done", phase="auth_hunt",
                      detail={"live_contexts": live_ctxs, "hunts": a_hunts,
                              "budget": auth_budget})
```

Add the two small helpers next to `_auth_hunt_body` (candidate recording mirrors the unauth loop's evidence-gate → add_candidate path at `orchestrator.py:754-778`, factored so both stay consistent):

```python
def _authed_key(item) -> str:
    return "|".join([item.get("url", ""), item.get("param", ""),
                     item.get("vuln_class", ""), "authed"])


def _record_auth_candidates(sd, host, item, hres, gate, elog):
    """Gate the authed agent's JSON candidates through the evidence gate and persist
    survivors — same discipline as the unauth hunt loop (evidence.gate -> add_candidate)."""
    data = hres.get("data")
    cands = data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])
    for cand in cands:
        if not isinstance(cand, dict):
            continue
        vc = str(cand.get("vuln_class", "")).lower()
        pc = _proof_check if vc in PROOF_REQUIRED else None
        g = evidence_mod.gate(cand, gate.allows, proof_check=pc)
        elog.emit("evidence", host=host, phase="auth_hunt",
                  detail={"verdict": g["verdict"], "source": g["evidence_source"],
                          "reason": g["reason"], "vuln_class": cand.get("vuln_class"),
                          "auth_level": "authed"})
        if g["verdict"] == "hypothesis":
            sd.add_hypothesis(cand, g)
            continue
        cand["evidence_source"] = g["evidence_source"]
        sd.add_candidate(cand)
```

> Implementer notes:
> - `run_agent_mod` = whatever alias `run_agent` is imported under in `orchestrator.py` (it is called as `run_agent(...)` / `run_hunt(...)` today — reuse the existing import; do not add a duplicate).
> - `crawl_mod.instances_to_endpoints` may not exist. If it doesn't, add a trivial pure helper in `crawl.py` that maps persisted instances back to `{method, path, url, params}` endpoint dicts (it is the inverse of `to_instance`'s endpoint fields — one line per instance), with its own micro-test. This keeps the surface seed deterministic and offline.
> - `session_mod` is already imported in `orchestrator.py` (used at line ~1064). Confirm the alias; reuse it.

- [ ] **Step 5: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_orchestrator_auth_hunt.py -v`
Expected: 2 passed.

- [ ] **Step 6: Run the full agent suite (no regressions)**

Run: `python3 -m pytest agent/tests`
Expected: all pass (adding `auth_hunt` to `PHASES` must not perturb existing phase tests — they pass explicit `phases=[...]` or assert on specific phases; verify none assert the full `PHASES` list verbatim, and fix any that do to include `auth_hunt`).

- [ ] **Step 7: Commit**

```bash
git add agent/config.py agent/orchestrator.py agent/tests/test_orchestrator_auth_hunt.py
git commit -m "feat(sp3): auth_hunt orchestrator phase — gated, dual-context sweep, separate budget, feedback edge"
```

---

### Task 6: §4.9 anonymous nav pass in the standard `hunt` phase

**Files:**
- Modify: `agent/orchestrator.py` (an anonymous `crawl_live` pre-step in the `hunt` phase, gated by `--crawl`)
- Test: `agent/tests/test_orchestrator_anon_nav.py` (create)

**Interfaces:**
- Consumes: `crawl.crawl_live` (with `session=None` → anonymous), `crawl.endpoints_to_surface`, `config.CRAWL_UNAUTH_MAX_PAGES`.
- Produces: `_anon_nav_seed(host, *, apex_dir, in_scope, out_scope, provider) -> list[dict]` — public endpoints + forms as `unauth`/`source:"crawl"` surface items, bounded by `CRAWL_UNAUTH_MAX_PAGES`, fail-open. Disabled by `--crawl off`.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_orchestrator_anon_nav.py`:

```python
from amaterasu.agent import orchestrator as O


def test_anon_nav_seed_tags_unauth_and_bounds(monkeypatch):
    seen = {}

    def fake_crawl_live(host, **k):
        seen["session"] = k.get("session")
        seen["max_depth"] = k.get("max_depth")
        return {"endpoints": [{"method": "GET", "path": "/search",
                               "url": f"https://{host}/search", "params": ["q"]}],
                "secrets": []}

    monkeypatch.setattr(O.crawl_mod, "crawl_live", fake_crawl_live)
    out = O._anon_nav_seed("h.test", apex_dir="/t", in_scope=["h.test"],
                           out_scope=[], provider=None)
    assert out and all(it["auth_level"] == "unauth" for it in out)
    assert all(it["source"] == "crawl" for it in out)
    assert seen["session"] is None          # anonymous — no AuthContext


def test_anon_nav_seed_fail_open(monkeypatch):
    def boom(host, **k):
        raise RuntimeError("browser down")
    monkeypatch.setattr(O.crawl_mod, "crawl_live", boom)
    assert O._anon_nav_seed("h.test", apex_dir="/t", in_scope=["h.test"],
                            out_scope=[], provider=None) == []
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_orchestrator_anon_nav.py -v`
Expected: FAIL — `module 'orchestrator' has no attribute '_anon_nav_seed'`.

- [ ] **Step 3: Implement `_anon_nav_seed` in `agent/orchestrator.py`**

Add near `_crawl_seed_surface`:

```python
def _anon_nav_seed(host, *, apex_dir, in_scope, out_scope, provider) -> list[dict]:
    """SP3 §4.9 anonymous nav pass: a light, bounded, no-login crawl of one host so
    the standard hunt phase captures public endpoints + JS-rendered forms the
    deterministic recon misses. Tagged unauth/source:crawl — NO identity tests
    (those are auth_hunt). Fail-open: any browser/egress error returns []."""
    from amaterasu.agent.scope_gate import ScopeGate
    gate = ScopeGate(in_scope, out_scope or [])
    try:
        result = crawl_mod.crawl_live(
            host, apex=host, apex_dir=apex_dir, in_patterns=in_scope,
            in_scope_fn=gate.allows, session=None, provider=provider,
            flow=False, max_depth=CRAWL_UNAUTH_MAX_PAGES, sweep_secrets=True)
    except Exception as exc:
        print(f"hunt: anon nav pass on {host} failed ({exc!r}); fingerprint surface only")
        return []
    items = crawl_mod.endpoints_to_surface(result.get("endpoints", []), host)
    for it in items:
        it["auth_level"] = "unauth"
        it["source"] = "crawl"
    return items
```

Import `CRAWL_UNAUTH_MAX_PAGES` in the existing `from amaterasu.agent.config import (...)` block.

- [ ] **Step 4: Call it as a `hunt` pre-step**

Inside the `hunt` per-host loop in `run()`, right after `sd = apex.subdomain(sub["host"])` and before the worklist is assembled, seed the anon surface (gated by the existing `--crawl` flag, threaded into `run()` as `crawl_anon: bool = False` — add the parameter and pass it from `main()` where `--crawl` is parsed; `--crawl off` ⇒ False):

```python
        if crawl_anon and not sub.get("variant_of"):
            sd.add_surface(_anon_nav_seed(
                sub["host"], apex_dir=apex.dir, in_scope=in_scope,
                out_scope=out_scope, provider=provider))
```

> Implementer note: `run()` already receives `seed_surface` from the SP2 `--crawl` path via `main()`. Reuse that flag's truthiness for `crawl_anon` rather than adding a new CLI flag — `--crawl on` enables both the SP2 authed seed and this anon pass; `--crawl off` disables both. Keep the default off so the browser cost is opt-in, matching SP2.

- [ ] **Step 5: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_orchestrator_anon_nav.py agent/tests/test_orchestrator_phases.py -v`
Expected: all pass.

- [ ] **Step 6: Run the full agent suite**

Run: `python3 -m pytest agent/tests`
Expected: all pass.

- [ ] **Step 7: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_orchestrator_anon_nav.py
git commit -m "feat(sp3): §4.9 anonymous nav pass in the hunt phase — public endpoints + forms, fail-open"
```

---

## Slice-4c Definition of Done

- `python3 -m pytest agent/tests` — full agent suite green.
- `compute_auth_hunt_budget` — independent, floored ≥1 per live context, 0 when no contexts.
- Per-context Chrome profiles (`_profile_dir(apex_dir, context)`) + `live_capture_factory` (the deferred dual-context browser seam from slice 1).
- `agent/auth_hunt.py` — `live_auth_contexts` (session-doctor gate), `sweep_pairs`, `build_authed_surface` (dual-context crawl + replay sweep → ranked authed surface), `retag_needs_session` (feedback edge). All offline-tested.
- `auth_hunt` phase in `run()` + `PHASES` — precondition-gated logged no-op with 0 live contexts; otherwise seeds `authed` surface and dispatches the authenticated agent (replay/replay_race + chrome tools, `idor-replay` skill) under the separate budget.
- §4.9 anon nav pass in `hunt` — bounded, fail-open, `unauth`/`source:"crawl"` surface, `--crawl` gated.
- **Deferred (documented live smokes, not unit-tested — as SP1/SP2 landed their live seams):**
  - A real dual-context capture: two warmed per-context profiles, `capture_contexts` drives each, instances persisted per context.
  - A real authed replay round-trip end-to-end through `build_send_fn` (leak guard passes, a cross-account replay reaches the target and the sweep classifies).
  - The authed hunt agent actually invoking `replay`/`replay_race` via MCP in a live `--provider claude-code` run.
- **Follow-ups (not this slice):** hard per-phase tool isolation via a second restricted provider (today the unauth/authed tool split is persona-scoped); per-context assisted-login warming in SP1 (`browser capture <apex> <context>` writing the per-context profile); enriching the authed loop with the unauth loop's carry-resume / no-progress laps / senior consult (v1 authed loop is deliberately lean); factor `burst`/`cross_burst` shared scaffolding (carried from slice 3/4a).

## Self-Review

- **Spec coverage (§4.8):** precondition + liveness ✓ T3 `live_auth_contexts` + T5 gate; dual-context crawl ✓ T2 factory + T3 `build_authed_surface` step 2; seed authed surface ✓ T3 + T5 `add_surface`; replay sweep ✓ T3 step 4 over `replay.sweep`; authenticated hunt loop w/ tool ensemble ✓ T4 persona/skill/allow-list + T5 dispatch (`tools_on=True`, replay+chrome allowed); shared tagged worklist ✓ (auth_level/source on every item, `add_surface` preserves them); separate budget ✓ T1 + T5; phase selection default-but-gated ✓ T5 (`PHASES` + no-op gate); feedback edge ✓ T3 `retag_needs_session` + T5 call. **Spec coverage (§4.9):** anon nav pass ✓ T6; forms + public endpoints via `crawl_live`/`endpoints_to_surface`; 403-bundle→leaklens applies (`sweep_secrets=True`); unauth-only classes scoped by persona (unauth `hunt` role never gets replay in its prompt); default-on-but-light + fail-open ✓ T6; `--crawl off` disables ✓ T6.
- **Placeholder scan:** none — every code step is complete. Two implementer-notes flag existing-symbol reconciliation (`run_agent`/`session_mod` aliases, `FakeProvider` attributes, possible `instances_to_endpoints` helper) — these are "match the real name," not deferred logic; each still ships full code.
- **Type consistency:** surface items are dicts with `auth_level`/`source`/`url`/`param`/`vuln_class` throughout (`cases_to_surface` and `endpoints_to_surface` already emit them; `_dedup`/`retag`/`add_surface` key on the same fields). `build_authed_surface` seams: `capture_fn(host,*,contexts)->{ctx:{"endpoints":[...]}}` and `sweep_fn(apex_dir,*,owner_ctx,other_ctx,scope_gate,send_fn)->[case]` match `replay.sweep`'s real signature (T5 passes `replay_mod.sweep` directly). `compute_auth_hunt_budget(explicit, live_contexts)` and `live_auth_contexts(apex_dir, ctx_names, *, probe_fn)` names are identical across T1/T3/T5. `_authed_key` is the single authed dedup/tested key in T5.
