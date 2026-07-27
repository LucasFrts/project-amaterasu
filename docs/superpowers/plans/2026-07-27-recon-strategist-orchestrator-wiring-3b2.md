# Recon-Strategist Orchestrator Wiring + Host-Enum Dispatch (Part 3B-ii) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the `ReconStrategist` mechanism (Part 3A/3B-i, already merged) actually run during a real hunt, and make its first, simplest category of suggested stages — subdomain/host enumeration (`amass`, `assetfinder`, `findomain`, `shuffledns`, `dnsx`) — actually dispatch and feed newly discovered in-scope hosts into the blackboard. Content-discovery (`waybackurls`/`gobuster`/`dirsearch`), port-scan (`naabu`), screenshots (`gowitness`), and param-discovery (`arjun`) dispatch are explicitly OUT of scope — a later plan, once this simpler category proves the end-to-end path works.

**Architecture:** Two additive pieces. (1) `agent/orchestrator.py`'s existing `triage` phase block gets a `ReconStrategist` instance (mirroring how the `hunt` phase block already instantiates the hunt `Strategist`), called once per host right after that host's `suspected` classes are set; its `ReconTheory.stages` is stored on the subdomain's state and telemetry-logged — no dispatch yet at this point. (2) A new module `agent/recon_dispatch.py` (deliberately separate from `agent/recon.py`, which is the deterministic apex-enumeration pass — this is the LLM-suggested follow-up pass) parses only the host-enum-category stages out of a theory and returns validated, scope-gated `(host, tier)` tuples, exactly mirroring `agent/recon.py:discover()`'s return shape and validation (`_valid_host`, `gate.allows`) so the orchestrator can call `apex.add_subdomain(...)` on the result the same way it already does for `recon.discover()`'s output.

**Tech Stack:** Python 3.10, pytest.

## Global Constraints

- New hosts discovered this way are added via `apex.add_subdomain(host, live=False, tech=[], tier="core")` — `live=False` because, unlike `recon.discover()`'s hosts (probed live during the `recon` phase), these are discovered mid-`triage`, after the `fingerprint` phase has already run for this cycle. They will NOT get fingerprinted/hunted in this same run — they persist in `state.json` (already resumable/atomic per this repo's design) and get picked up by the `fingerprint`/`triage`/`hunt` phases on a SUBSEQUENT run of the same apex. Implementing same-run loop-back (re-entering `fingerprint` mid-run for newly found hosts) is the "Ebb & Flow bound" mechanic from the design doc and is explicitly a LATER increment, not this plan.
- Only stages whose `tool` is in `{"amass", "assetfinder", "findomain", "shuffledns", "dnsx"}` are dispatched by this plan. Any other tool name in a theory's `stages` list is currently ignored (not an error — just not yet wired). Do not attempt to handle `naabu`/`gowitness`/`waybackurls`/`gobuster`/`dirsearch`/`arjun` in this plan.
- `ReconStrategist`/`StrategistLedger` construction in the orchestrator must use `recon_strategist_budget(len(apex.state["subdomains"]))` (from `agent/config.py`, added in Part 3A) as the ledger's `budget=` kwarg (added in Part 3B-i) — this is the first real caller of both, closing the "orphaned budget" gap the Part 3A final review tracked.
- Never let a `ReconStrategist` failure abort triage — `suggest()` already returns `None` on any internal error (Part 3A's fail-safe contract); the orchestrator must treat `None` as "no theory this call" and continue exactly as triage does today.
- This plan does NOT modify `agent/recon.py` (the deterministic apex-enumeration module) — `agent/recon_dispatch.py` is a new, separate file for the LLM-suggested follow-up pass, even though it reuses `agent.recon._valid_host`.
- `ReconStrategist` construction AND invocation must be gated behind a new, dedicated `run()` parameter `recon_strategist_enabled: bool = False`. Discovered necessary during Task 1's own implementation, in two stages: (1) constructing it unconditionally breaks 8 pre-existing tests in `agent/tests/test_orchestrator.py` that assert on a `FakeProvider`'s exact response-queue consumption/`provider.models` sequence, with no slot budgeted for this new call; (2) the first fix attempt gated on `isinstance(memory_writer, MemoryWriter)` (mirroring the hunt Strategist's own gate) but this does NOT work — `run()` unconditionally auto-builds a real `MemoryWriter` via `build_run_memory()` whenever the caller passes none (see `agent/orchestrator.py` around `if memory_writer is None: _, memory_writer = build_run_memory(...)`), so it is a real `MemoryWriter` in virtually every run/test regardless of caller intent; gating on it still broke 5 of the 8 tests. The dedicated flag, defaulting to `False`, is the only signal that's genuinely off unless a caller explicitly opts in.

---

### Task 1: Instantiate `ReconStrategist` in the triage phase, store its theory per host

**Files:**
- Modify: `agent/orchestrator.py` (the `triage` phase block, lines 776-845 — specifically inside the per-chunk `for sub in chunk:` loop at lines 830-845, right after `sd.set_suspected(suspected)`)
- Test: `agent/tests/test_orchestrator.py` (find the existing triage-phase test(s) first: `grep -n "def test.*triage" agent/tests/test_orchestrator.py`, and add alongside them, matching that file's existing fixture/mock style for `provider`/`apex`/`elog`)

**Interfaces:**
- Consumes: `agent.recon_strategist.ReconStrategist`, `agent.recon_strategist.ReconTheory`, `agent.strategist.StrategistLedger`, `agent.config.recon_strategist_budget` (all already merged).
- Produces: after this task, each triaged subdomain's `sd.state["recon_theory_stages"]` is a `list[dict]` (the `ReconTheory.stages` shape: `{"tool": str, "host": str, "reason": str}`) — empty list if no theory was produced (budget exhausted, floor gate, malformed reply, or any internal error). A `recon_theory` telemetry event is emitted per successful theory (already implemented inside `ReconStrategist.suggest()` itself — this task doesn't add new telemetry, it just triggers the existing call).

**Confirmed real API** (from `agent/tests/test_orchestrator.py:399-441`,
`test_triage_caps_sonnet_to_top_n_by_deterministic_confidence` — use this as
your template, do not invent a different call shape):

```python
from amaterasu.agent.blackboard import Apex
from amaterasu.agent.provider import FakeProvider
from amaterasu.agent.orchestrator import run

apex = Apex(tmp_path / "t.com")
apex.add_subdomain("h0", live=True, tech=[], tier="core")
apex.subdomain("h0").set_fingerprint({"server": {"tech": ["none"], "cve": []},
                                      "client": {}, "js": {}})
provider = FakeProvider([...])   # a plain queue, popped in call order -- see below
run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
    provider=provider, runner_fn=lambda *_: None, query_fn=lambda t: [],
    phases=["triage"], max_hunts=0)
```

`FakeProvider` (`agent/provider.py:128-157`) is a plain response QUEUE — `.complete()` pops
`self._responses[0]` in call order, it does NOT route by prompt content. For
one host with a deterministic signal (so it triages on its own, matching the
cap logic the sibling tests already exercise), the call order per triage
batch is: (1) one `run_triage_batch` call for the whole chunk, THEN (2) one
`ReconStrategist.suggest()` call per host in that chunk (gated by the
ledger — with a single host and a fresh ledger, exactly one call happens).
So a `FakeProvider([<triage_batch_json>, <recon_theory_json>])` supplies
them in that exact order.

- [ ] **Step 1: Write the failing test**

Add to `agent/tests/test_orchestrator.py`:

```python
def test_triage_phase_stores_recon_theory_stages_on_subdomain(tmp_path):
    """After the triage phase runs, a subdomain that got a recon-theory reply
    has its suggested stages stored on its own state -- not lost, not merged
    into `suspected` (which is a distinct, vuln-class-shaped list)."""
    from amaterasu.agent.blackboard import Apex
    from amaterasu.agent.provider import FakeProvider

    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("h0", live=True, tech=[], tier="core")
    apex.subdomain("h0").set_fingerprint(
        {"server": {"tech": ["none"], "cve": []}, "client": {}, "js": {}})

    triage_batch_reply = '```json\n[{"host": "h0", "suspected": []}]\n```'
    recon_theory_reply = ('```json\n{"stages": [{"tool": "amass", "host": "h0", '
                          '"reason": "wildcard zone, few passive hits"}]}\n```')
    provider = FakeProvider([triage_batch_reply, recon_theory_reply])

    # ReconStrategist only activates via the dedicated recon_strategist_enabled
    # flag -- see Step 3's correction. Off by default so the many pre-existing
    # triage/hunt tests are unaffected; this test opts in explicitly.
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=lambda *_: None, query_fn=lambda t: [],
        phases=["triage"], max_hunts=0, recon_strategist_enabled=True)

    stored = apex.subdomain("h0").state.get("recon_theory_stages")
    assert stored == [{"tool": "amass", "host": "h0",
                       "reason": "wildcard zone, few passive hits"}]
```

If, when you run this, the actual call order or reply shape differs from
what's assumed here (e.g. `run_triage_batch`'s expected JSON shape doesn't
match `triage_batch_reply` above), read `agent/triage.py:run_triage_batch`
and its `_batch_body`/reply-parsing to correct the fixture's JSON shape —
don't guess, the actual parser (`agent_by_host` construction in
`agent/triage.py:161-165`) defines the exact expected shape.

- [ ] **Step 2: Run the test to verify it fails**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -k recon_theory_stages -v`
Expected: FAIL — `recon_theory_stages` key doesn't exist in state yet (`assert None == [...]` or similar), since nothing calls `ReconStrategist` yet.

- [ ] **Step 3: Wire `ReconStrategist` into the triage phase block, gated the same way the hunt Strategist is**

**Correction found during Task 1's own implementation, in two stages** (kept
here so the plan matches what was actually built): constructing
`ReconStrategist` unconditionally, on every `triage`-phase run, breaks 8
pre-existing tests in `agent/tests/test_orchestrator.py` — several construct
a `FakeProvider` with an exactly-sized response queue and assert on
`provider.models`'s exact sequence; an unconditional extra per-host
`.complete()` call shifts or exhausts that queue (`IndexError`s and
wrong-model assertions). A first fix attempt mirrored the hunt `Strategist`'s
own gate (`if strategist is None and isinstance(memory_writer,
MemoryWriter):`) — this does NOT work here: `run()` unconditionally
auto-builds a real `MemoryWriter` via `build_run_memory()` whenever the
caller passes none (`if memory_writer is None: _, memory_writer =
build_run_memory(...)`, earlier in `run()`), so `memory_writer` is a real
`MemoryWriter` in virtually every run/test regardless of caller intent — that
gate still broke 5 of the 8 tests. The actual fix: a new, dedicated `run()`
parameter, `recon_strategist_enabled: bool = False`, added to the function
signature (alongside the existing `memory_writer=None, strategist=None,`
parameters) — the only signal that's genuinely off unless a caller
explicitly opts in.

In `agent/orchestrator.py`'s `run()` signature, add the new parameter (near
the existing `memory_writer=None, strategist=None,` line):

```python
        memory_writer=None, strategist=None,
        auth_transport: str = "browser", always_on: bool = True,
        recon_strategist_enabled: bool = False) -> Apex:
```

Then, right after line 777 (`_set_phase("triage")`), add:

```python
    if "triage" in phases:
        _set_phase("triage")
        from amaterasu.agent.provider import FakeProvider
        mock = isinstance(provider, FakeProvider)
        # Dedicated opt-in flag, off by default. memory_writer is NOT a usable
        # gate here (unlike the hunt Strategist's own isinstance(memory_writer,
        # MemoryWriter) check): run() auto-builds a real MemoryWriter via
        # build_run_memory() whenever the caller doesn't pass one (above), so
        # it is a real MemoryWriter in virtually every run/test regardless of
        # caller intent -- gating on it would activate ReconStrategist
        # everywhere, breaking every existing triage test with a tightly-sized
        # FakeProvider response queue (no slot budgeted for this extra call).
        recon_strategist = None
        if recon_strategist_enabled:
            from amaterasu.agent.recon_strategist import ReconStrategist
            from amaterasu.agent.strategist import StrategistLedger
            from amaterasu.agent.config import recon_strategist_budget
            recon_strategist = ReconStrategist(
                provider=provider, in_scope=in_scope,
                ledger=StrategistLedger(len(apex.state["subdomains"]),
                                        budget=recon_strategist_budget(len(apex.state["subdomains"]))),
                elog=elog)
```

(The pre-existing `from amaterasu.agent.provider import FakeProvider` /
`mock = isinstance(...)` lines move up to right after `_set_phase("triage")`
as shown; don't duplicate them.)

Then, inside the per-chunk `for sub in chunk:` loop, immediately after the existing line
`sd.set_suspected(suspected)` (currently line 839), add:

```python
                if recon_strategist is not None:
                    theory = recon_strategist.suggest(
                        sub["host"], sd.state, trigger="post_triage",
                        lead_key=f"{sub['host']}:recon")
                    sd.state["recon_theory_stages"] = theory.stages if theory else []
                    sd.save()
```

Note for Task 3 (dispatching the theory's stages): `theory` is scoped
INSIDE this `if recon_strategist is not None:` block — Task 3's dispatch
call must nest inside the same block (checking `theory` directly, or
re-reading `sd.state.get("recon_theory_stages")`), not reference a `theory`
name that may not exist when `recon_strategist` is `None`.

- [ ] **Step 4: Run the test to verify it passes**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -k recon_theory_stages -v`
Expected: PASS

- [ ] **Step 5: Run the full orchestrator test file to confirm no regression in the existing triage-phase behavior**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -v`
Expected: all PASS.

- [ ] **Step 6: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_orchestrator.py
git commit -m "feat(recon): invoke ReconStrategist during the triage phase, store its theory

First real caller of ReconStrategist + recon_strategist_budget (closing the
Part 3A-tracked 'orphaned budget' gap) -- one bounded MODEL_HEAVY call per
triaged host, gated behind a new recon_strategist_enabled=False run()
parameter (memory_writer is not a usable gate here -- run() auto-builds a
real MemoryWriter whenever the caller doesn't pass one, so it's real in
virtually every test regardless of intent). Stores ReconTheory.stages on the
subdomain's own state; a None theory (budget/floor/malformed-reply/any
error) degrades to an empty list, never aborting triage. No stage dispatch
yet -- that is the next task."
```

---

### Task 2: `agent/recon_dispatch.py` — parse + scope-gate host-enum stages

**Files:**
- Create: `agent/recon_dispatch.py`
- Test: `agent/tests/test_recon_dispatch.py`

**Interfaces:**
- Consumes: `amaterasu.agent.recon._valid_host` (reused, not duplicated).
- Produces: `HOST_ENUM_TOOLS: frozenset[str]` and
  `dispatch_host_enum_stages(stages: list[dict], *, gate, runner_fn) -> list[tuple[str, str]]`
  — returns `(host, tier)` tuples for every NEW, valid, in-scope host found in
  the stdout of every host-enum-category stage, deduplicated, `tier` always
  `"core"` (these are always same-target-zone discoveries, not wildcard-zone
  internal infra — unlike `recon.discover()`, which does distinguish
  `"core"`/`"internal"` for apex-vs-other-zone enumeration).

- [ ] **Step 1: Write the failing tests**

```python
from amaterasu.agent.recon_dispatch import HOST_ENUM_TOOLS, dispatch_host_enum_stages


class _Res:
    def __init__(self, stdout=""):
        self.stdout = stdout


class _AllowAll:
    def allows(self, url):
        return True


def test_host_enum_tools_set_is_exactly_the_five_registered_tools():
    assert HOST_ENUM_TOOLS == frozenset({"amass", "assetfinder", "findomain", "shuffledns", "dnsx"})


def test_dispatch_runs_only_host_enum_stages():
    stages = [{"tool": "amass", "host": "example.com", "reason": "wildcard zone"},
              {"tool": "naabu", "host": "a.example.com", "reason": "no WAF"}]
    calls = []

    def runner_fn(tool, target):
        calls.append(tool)
        return _Res(stdout="new.example.com\n")

    result = dispatch_host_enum_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert calls == ["amass"]   # naabu is NOT a host-enum tool, must not be called
    assert result == [("new.example.com", "core")]


def test_dispatch_dedupes_hosts_across_multiple_stages():
    stages = [{"tool": "amass", "host": "example.com", "reason": "r1"},
              {"tool": "assetfinder", "host": "example.com", "reason": "r2"}]

    def runner_fn(tool, target):
        return _Res(stdout="shared.example.com\nshared.example.com\n")

    result = dispatch_host_enum_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert result == [("shared.example.com", "core")]


def test_dispatch_drops_invalid_and_out_of_scope_hosts():
    stages = [{"tool": "dnsx", "host": "example.com", "reason": "r"}]

    class _DenyAll:
        def allows(self, url):
            return False

    def runner_fn(tool, target):
        return _Res(stdout="good.example.com\nby participating you agree\n")

    result = dispatch_host_enum_stages(stages, gate=_DenyAll(), runner_fn=runner_fn)
    assert result == []   # gate denies everything, even the syntactically valid host


def test_dispatch_handles_empty_stages_list():
    assert dispatch_host_enum_stages([], gate=_AllowAll(), runner_fn=lambda t, x: _Res()) == []


def test_dispatch_ignores_tool_result_when_runner_raises():
    def runner_fn(tool, target):
        raise RuntimeError("tool crashed")
    # Must not raise -- a single stage's tool failure must not abort the others.
    stages = [{"tool": "amass", "host": "example.com", "reason": "r"}]
    assert dispatch_host_enum_stages(stages, gate=_AllowAll(), runner_fn=runner_fn) == []
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_recon_dispatch.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'amaterasu.agent.recon_dispatch'`

- [ ] **Step 3: Create `agent/recon_dispatch.py`**

```python
"""Dispatch the host-enumeration stages a ReconTheory suggested (Part 3B-ii).
Deliberately separate from agent/recon.py -- that module is the deterministic
apex-enumeration pass; this is the LLM-suggested follow-up pass, run from the
triage phase. Reuses recon._valid_host so a bogus/policy-prose "host" can
never slip through here either."""
from __future__ import annotations

from amaterasu.agent.recon import _valid_host

HOST_ENUM_TOOLS = frozenset({"amass", "assetfinder", "findomain", "shuffledns", "dnsx"})


def dispatch_host_enum_stages(stages: list[dict], *, gate, runner_fn) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for stage in stages or []:
        tool = (stage or {}).get("tool")
        if tool not in HOST_ENUM_TOOLS:
            continue
        target = stage.get("host")
        if not target:
            continue
        try:
            res = runner_fn(tool, target)
        except Exception:
            continue
        stdout = getattr(res, "stdout", "") or ""
        for line in stdout.splitlines():
            h = line.strip().lower()
            if not h or h in seen or not _valid_host(h):
                continue
            if not gate.allows("https://" + h):
                continue
            seen.add(h)
            out.append((h, "core"))
    return out
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_recon_dispatch.py -v`
Expected: PASS (6/6)

- [ ] **Step 5: Commit**

```bash
git add agent/recon_dispatch.py agent/tests/test_recon_dispatch.py
git commit -m "feat(recon): dispatch_host_enum_stages parses+scope-gates ReconTheory host-enum stages

Standalone, testable dispatch for the 5 registered host-enum tools
(amass/assetfinder/findomain/shuffledns/dnsx) named in a ReconTheory's
stages. Mirrors recon.discover()'s (host, tier) return shape and reuses its
_valid_host guard, so the orchestrator can consume it the exact same way.
A single stage's tool failure is swallowed (continues to the next stage),
matching this reasoning layer's never-load-bearing philosophy. Not yet
wired into the orchestrator -- that's the next task."
```

---

### Task 3: Wire `dispatch_host_enum_stages` into the orchestrator's triage phase

**Files:**
- Modify: `agent/orchestrator.py` (immediately after Task 1's `sd.save()` line inside the per-chunk `for sub in chunk:` loop)
- Test: `agent/tests/test_orchestrator.py`

**Interfaces:**
- Consumes: `agent.recon_dispatch.dispatch_host_enum_stages(stages, gate=, runner_fn=)` (Task 2).
- Produces: newly-discovered in-scope hosts from a theory's host-enum stages are added via `apex.add_subdomain(host, live=False, tech=[], tier=tier)`, deduplicated against `apex.state["subdomains"]` by `add_subdomain`'s own existing dedup check (no new dedup logic needed here).

- [ ] **Step 1: Write the failing test**

`runner_fn` is a plain required callable passed straight into `run(...)` (see
Task 1's confirmed call shape) — no monkeypatching needed, just pass a
stateful fake function directly, the same way existing tests pass
`runner_fn=lambda *_: None` when they don't care about its output.

Add to `agent/tests/test_orchestrator.py`:

```python
def test_triage_phase_dispatches_host_enum_stages_and_adds_new_subdomain(tmp_path):
    from amaterasu.agent.blackboard import Apex
    from amaterasu.agent.provider import FakeProvider

    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("h0", live=True, tech=[], tier="core")
    apex.subdomain("h0").set_fingerprint(
        {"server": {"tech": ["none"], "cve": []}, "client": {}, "js": {}})

    triage_batch_reply = '```json\n[{"host": "h0", "suspected": []}]\n```'
    recon_theory_reply = ('```json\n{"stages": [{"tool": "amass", "host": "h0", '
                          '"reason": "r"}]}\n```')
    provider = FakeProvider([triage_batch_reply, recon_theory_reply])

    class _Res:
        def __init__(self, stdout):
            self.stdout = stdout

    def runner_fn(tool, target):
        if tool == "amass":
            return _Res("new.t.com\n")
        return _Res("")

    # ReconStrategist only activates via the dedicated recon_strategist_enabled
    # flag -- see Task 1 Step 3's correction.
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
        phases=["triage"], max_hunts=0, recon_strategist_enabled=True)

    hosts = {s["host"] for s in apex.state["subdomains"]}
    assert "new.t.com" in hosts
```

If the actual triage-batch reply shape doesn't match `triage_batch_reply`
above (same caveat as Task 1 Step 1), correct it against
`agent/triage.py:run_triage_batch`'s real parsing before treating a failure
here as evidence of a bug in your Task 3 wiring rather than a fixture
mismatch.

- [ ] **Step 2: Run the test to verify it fails**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -k dispatches_host_enum -v`
Expected: FAIL — `"new.t.com" in hosts` is `False` (nothing dispatches theory stages yet).

- [ ] **Step 3: Wire the dispatch call**

Note: Task 1's correction nested `theory` INSIDE `if recon_strategist is not
None:` — `theory` does not exist outside that block. Nest this new code the
same way, inside that same `if` block, right after Task 1's
`sd.save()` line:

```python
                if recon_strategist is not None:
                    theory = recon_strategist.suggest(
                        sub["host"], sd.state, trigger="post_triage",
                        lead_key=f"{sub['host']}:recon")
                    sd.state["recon_theory_stages"] = theory.stages if theory else []
                    sd.save()
```

add (still inside the same `if recon_strategist is not None:` block, after `sd.save()`):

```python
                    if theory and theory.stages:
                        from amaterasu.agent.recon_dispatch import dispatch_host_enum_stages
                        new_hosts = dispatch_host_enum_stages(
                            theory.stages, gate=gate, runner_fn=runner_fn)
                        for new_host, tier in new_hosts:
                            apex.add_subdomain(new_host, live=False, tech=[], tier=tier)
                        if new_hosts:
                            elog.emit("recon_dispatch", host=sub["host"], phase="triage",
                                      detail={"new_hosts": [h for h, _ in new_hosts]})
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -k dispatches_host_enum -v`
Expected: PASS

- [ ] **Step 5: Run the full orchestrator test file**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -v`
Expected: all PASS.

- [ ] **Step 6: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_orchestrator.py
git commit -m "feat(recon): dispatch ReconTheory host-enum stages, add discovered hosts

Closes the first end-to-end loop: ReconStrategist suggests a host-enum
stage during triage -> dispatch_host_enum_stages runs it through the
scope-gated runner_fn -> any new in-scope host is added to the blackboard
via apex.add_subdomain (live=False -- fingerprinted/hunted on a subsequent
run, same-run loop-back is a later increment). A recon_dispatch telemetry
event records which hosts were added, from which triaged host."
```

---

## Final verification (run once, after Task 3)

- [ ] Run the full agent suite:

Run: `python3 -m pytest agent/tests -q`
Expected: all PASS (same baseline count plus the ~13 new tests from Tasks 1-3).
