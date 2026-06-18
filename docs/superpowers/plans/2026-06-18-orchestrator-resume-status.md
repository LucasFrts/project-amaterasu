# Orchestrator Resume-Safety, End-of-Run Status, Intel-Bloat Fix Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `amaterasu.agent.orchestrator` resume-safe across crashes/VPN drops mid-hunt, emit a structured `STATUS:` line the interactive flow can read to ask the user what to do next, stop the per-hunt prompt from embedding the run's entire accumulated RAG intel, and default to resuming the apex that still has pending work instead of guessing or running multiple apexes at once.

**Architecture:** Four independent, additive changes to `agent/orchestrator.py`, all covered by the existing `agent/tests/test_orchestrator.py` file (extended). No new modules, no new CLI flags, no new state schema fields.

**Tech Stack:** Python 3, pytest, the existing `Apex`/`Subdomain` file-blackboard (`agent/blackboard.py`), `FakeProvider` (`agent/provider.py`) for offline tests.

## Global Constraints

- Run all commands from the PARENT directory of this repo (the package import root) — `python3 -m pytest amaterasu/agent/tests/...`, not from inside `amaterasu/`.
- No new CLI flags. The autonomous CLI path stays decision-free; `STATUS:` is informational only (per spec, decision logic lives in the interactive consumer, not in `orchestrator.py`).
- No new state fields in `Subdomain`/`Apex` schema. `tested[]` remains the sole resume cursor.
- `apex.state["intel"]` keeps accumulating for the full run (used by report/audit) — only the *prompt* changes to use the current query's fresh hits.
- Source spec: `docs/superpowers/specs/2026-06-18-amaterasu-orchestrator-resume-status-design.md`.

---

## File Structure

- Modify: `amaterasu/agent/orchestrator.py` — reorder `mark_tested`, thread `fresh_intel` through `_hunt_body`/`_senior_body`/`_run_consult`, add `compute_status` + `STATUS:` print in `main()`.
- Modify: `amaterasu/agent/tests/test_orchestrator.py` — add tests for resume-safety, intel-scoping, and `compute_status`.

No new files — `compute_status` and `find_last_active_apex` are small and belong next to their sibling `_pending_internal_notice` (same shape, same call site in `main()`), per the codebase's existing pattern of small module-level helpers in `orchestrator.py`.

---

### Task 1: Fix resume-safety — mark tested only after hunt succeeds

**Files:**
- Modify: `amaterasu/agent/orchestrator.py:228-234` (main hunt loop)
- Modify: `amaterasu/agent/orchestrator.py:82-87` (`_run_consult`'s continued-hunt call)
- Test: `amaterasu/agent/tests/test_orchestrator.py`

**Interfaces:**
- Consumes: `Subdomain.mark_tested(key: str) -> None`, `Subdomain.is_tested(key: str) -> bool` (existing, `agent/blackboard.py:56-62`).
- Produces: no new interface — behavior change only (ordering).

- [ ] **Step 1: Write the failing test**

Add to `amaterasu/agent/tests/test_orchestrator.py`:

```python
def test_hunt_not_marked_tested_when_agent_raises(tmp_path):
    # run_agent raising mid-hunt must NOT leave the item in tested[] —
    # otherwise a crash/VPN-drop resume silently skips it forever.
    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")

    class _RaisingProvider:
        def complete(self, prompt, **kw):
            raise RuntimeError("simulated crash mid-hunt")

    seed = [{"url": "https://api.t.com/x", "param": "u", "vuln_class": "ssrf", "impact_tier": 1}]
    try:
        run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
            provider=_RaisingProvider(), runner_fn=runner_fn, query_fn=lambda t: [],
            seed_surface=seed, max_hunts=4, phases=["recon", "hunt"])
    except RuntimeError:
        pass

    from amaterasu.agent.blackboard import Apex
    apex = Apex(tmp_path / "t.com")
    sd = apex.subdomain("api.t.com")
    assert sd.state["tested"] == []
```

- [ ] **Step 2: Run test to verify it fails**

Run (from the parent dir of this repo): `python3 -m pytest amaterasu/agent/tests/test_orchestrator.py::test_hunt_not_marked_tested_when_agent_raises -v`
Expected: FAIL — `assert sd.state["tested"] == []` fails because `tested` already contains the key (current bug: `mark_tested` runs before `run_agent`, so the key is recorded even though `run_agent` raised).

- [ ] **Step 3: Reorder `mark_tested` after the hunt call**

In `amaterasu/agent/orchestrator.py`, change (around line 228-234):

```python
            apex.set_phase("hunt")
            hunts += 1
            sd.mark_tested(key)
            hres = run_agent("hunt", _hunt_body(item, apex.state["intel"]), in_scope,
                             provider=provider,
                             model=pick("hunt", case=item.get("case"), seed=item.get("seed")),
                             vuln_class=item.get("vuln_class"))
```

to:

```python
            apex.set_phase("hunt")
            hunts += 1
            hres = run_agent("hunt", _hunt_body(item, apex.state["intel"]), in_scope,
                             provider=provider,
                             model=pick("hunt", case=item.get("case"), seed=item.get("seed")),
                             vuln_class=item.get("vuln_class"))
            sd.mark_tested(key)
```

(The `apex.state["intel"]` argument here is replaced by `fresh_intel` in Task 3 — leave it as `apex.state["intel"]` for this task so the diff stays focused on ordering only.)

In `_run_consult` (lines 67-87), the function returns the continued hunt's candidates and does not itself call `mark_tested` — the caller (`run()`) already marks tested before invoking `_run_consult` is never the case after Step 3's reorder, since `_run_consult` is only reached *after* the first `run_agent` call already returned (it's called from `data = _run_consult(...)` after `hres = run_agent(...)` succeeded). So `_run_consult`'s own `run_agent("hunt", ...)` call (line 83) is a secondary hunt attempt; if *it* raises, the outer `sd.mark_tested(key)` (now after the first `run_agent`, Step 3 above) has already run for the *first* attempt. This is correct: the first hunt did complete (that's why we're in consult), only the continued hunt is at risk, and a raise there propagates up — the key is already marked from the successful first attempt, which is accurate (a hunt did run on it). No change needed in `_run_consult` for ordering — confirm this by reading the call site at line 238 (`data = _run_consult(...)` happens after `hres = run_agent(...)` already succeeded and `sd.mark_tested(key)` already ran per Step 3).

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest amaterasu/agent/tests/test_orchestrator.py::test_hunt_not_marked_tested_when_agent_raises -v`
Expected: PASS

- [ ] **Step 5: Run the full existing orchestrator test suite to check no regression**

Run: `python3 -m pytest amaterasu/agent/tests/test_orchestrator.py amaterasu/agent/tests/test_orchestrator_phases.py -v`
Expected: all PASS (the reorder doesn't change behavior on the success path — `mark_tested` still runs exactly once per hunted item, just after instead of before).

- [ ] **Step 6: Commit**

```bash
git add amaterasu/agent/orchestrator.py amaterasu/agent/tests/test_orchestrator.py
git commit -m "fix(amaterasu): mark hunt item tested only after the agent call succeeds

A crash or VPN drop mid-run_agent previously left the item recorded in
tested[] even though no hunt completed, so a resumed run silently skipped
it forever. Move mark_tested() after run_agent() returns."
```

---

### Task 2: Add `compute_status` and the `STATUS:` print

**Files:**
- Modify: `amaterasu/agent/orchestrator.py` — add `compute_status` function near `_pending_internal_notice` (line ~413), call it in `main()` after the existing `notice` print (line ~403-405).
- Test: `amaterasu/agent/tests/test_orchestrator.py`

**Interfaces:**
- Consumes: `Apex.state["subdomains"]` (list of `{"host", "tier", ...}`), `Apex.subdomain(host).state` (`{"fingerprint", "suspected", "tested", "candidates", ...}`), `Apex.state["confirmed"]` — all existing fields, no schema change.
- Produces: `compute_status(apex: Apex) -> dict` with keys `core_done: bool`, `core_hosts: int`, `cap_gaps: list[dict]` (each `{"host": str, "missed": list[dict]}`), `internal_pending: int`, `unvalidated_candidates: int`. This dict is also what gets `json.dumps`'d into the `STATUS:` line — later interactive-side work parses that exact shape.

- [ ] **Step 1: Write the failing tests**

Add to `amaterasu/agent/tests/test_orchestrator.py`:

```python
def test_compute_status_core_done_no_gaps(tmp_path):
    from amaterasu.agent.orchestrator import compute_status
    from amaterasu.agent.blackboard import Apex
    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("api.t.com", live=True, tech=["nginx"], tier="core")
    apex.subdomain("api.t.com").set_fingerprint({"server": {"tech": ["nginx"], "cve": []}})

    status = compute_status(apex)
    assert status["core_done"] is True
    assert status["core_hosts"] == 1
    assert status["cap_gaps"] == []
    assert status["internal_pending"] == 0
    assert status["unvalidated_candidates"] == 0


def test_compute_status_reports_cap_gap(tmp_path):
    from amaterasu.agent.orchestrator import compute_status
    from amaterasu.agent.blackboard import Apex
    from amaterasu.agent.config import SPECIALIZED_PER_HOST

    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("biz.t.com", live=True, tech=[], tier="core")
    sd = apex.subdomain("biz.t.com")
    sd.set_fingerprint({"server": {"tech": ["nginx"], "cve": []}})
    # SPECIALIZED_PER_HOST + 1 suspected classes, only the top N tested
    suspected = [{"vuln_class": f"class{i}", "confidence": 1.0 - i * 0.1, "signal": "", "evidence": ""}
                 for i in range(SPECIALIZED_PER_HOST + 1)]
    sd.set_suspected(suspected)
    for s in suspected[:SPECIALIZED_PER_HOST]:
        sd.mark_tested(f"https://biz.t.com/||{s['vuln_class']}")

    status = compute_status(apex)
    assert len(status["cap_gaps"]) == 1
    assert status["cap_gaps"][0]["host"] == "biz.t.com"
    missed_classes = [m["vuln_class"] for m in status["cap_gaps"][0]["missed"]]
    assert missed_classes == [f"class{SPECIALIZED_PER_HOST}"]


def test_compute_status_counts_internal_pending(tmp_path):
    from amaterasu.agent.orchestrator import compute_status
    from amaterasu.agent.blackboard import Apex
    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("api.t.com", live=True, tech=["nginx"], tier="core")
    apex.subdomain("api.t.com").set_fingerprint({"server": {"tech": ["nginx"], "cve": []}})
    apex.add_subdomain("box.zone.net", live=True, tech=[], tier="internal")
    apex.add_subdomain("box2.zone.net", live=True, tech=[], tier="internal")

    status = compute_status(apex)
    assert status["internal_pending"] == 2


def test_compute_status_counts_unvalidated_candidates(tmp_path):
    from amaterasu.agent.orchestrator import compute_status
    from amaterasu.agent.blackboard import Apex
    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("api.t.com", live=True, tech=["nginx"], tier="core")
    sd = apex.subdomain("api.t.com")
    sd.set_fingerprint({"server": {"tech": ["nginx"], "cve": []}})
    sd.add_candidate({"vuln_class": "ssrf", "poc": "curl https://api.t.com/x"})

    status = compute_status(apex)
    assert status["unvalidated_candidates"] == 1
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest amaterasu/agent/tests/test_orchestrator.py -k compute_status -v`
Expected: FAIL with `ImportError: cannot import name 'compute_status'`

- [ ] **Step 3: Implement `compute_status`**

In `amaterasu/agent/orchestrator.py`, add right after `_pending_internal_notice` (which ends at line 422):

```python
def compute_status(apex: Apex) -> dict:
    """Structured end-of-run snapshot for the interactive flow to act on.

    Reports facts only — no decision. core_done + cap_gaps + internal_pending
    are the three signals the interactive consumer uses to ask the user
    "triage the rest, or dig deeper into core hosts?"."""
    subs = apex.state["subdomains"]
    core_hosts = {s["host"] for s in subs if s.get("tier", "core") == "core"}
    fingerprinted_core = [h for h in core_hosts
                           if apex.subdomain(h).state.get("fingerprint")]
    core_done = bool(core_hosts) and len(fingerprinted_core) == len(core_hosts)

    cap_gaps = []
    for h in fingerprinted_core:
        sd = apex.subdomain(h).state
        susp = sorted(sd.get("suspected", []),
                       key=lambda s: s.get("confidence", 0), reverse=True)
        tested = sd.get("tested", [])
        missed = [s for s in susp[SPECIALIZED_PER_HOST:]
                  if not any(s["vuln_class"] in t for t in tested)]
        if missed:
            cap_gaps.append({"host": h, "missed": missed})

    internal_pending = sum(
        1 for s in subs if s.get("tier") == "internal"
        and not apex.subdomain(s["host"]).state.get("fingerprint"))

    unvalidated = sum(len(apex.subdomain(h).state.get("candidates", []))
                       for h in core_hosts) - len(apex.state.get("confirmed", []))

    return {
        "core_done": core_done,
        "core_hosts": len(core_hosts),
        "cap_gaps": cap_gaps,
        "internal_pending": internal_pending,
        "unvalidated_candidates": max(unvalidated, 0),
    }
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest amaterasu/agent/tests/test_orchestrator.py -k compute_status -v`
Expected: PASS (all 4 tests)

- [ ] **Step 5: Wire the `STATUS:` print into `main()`**

Add `import json` to the top-level imports (`amaterasu/agent/orchestrator.py`, alongside `import argparse` at line 4):

```python
import argparse
import json
import os
import sys
```

In `main()`, change (around line 403-405):

```python
    notice = _pending_internal_notice(apex)
    if notice:
        print(notice)
    return 0
```

to:

```python
    notice = _pending_internal_notice(apex)
    if notice:
        print(notice)
    print(f"STATUS: {json.dumps(compute_status(apex))}")
    return 0
```

- [ ] **Step 6: Run the full orchestrator test suite**

Run: `python3 -m pytest amaterasu/agent/tests/test_orchestrator.py amaterasu/agent/tests/test_orchestrator_phases.py -v`
Expected: all PASS

- [ ] **Step 7: Commit**

```bash
git add amaterasu/agent/orchestrator.py amaterasu/agent/tests/test_orchestrator.py
git commit -m "feat(amaterasu): emit structured STATUS line at end of run

compute_status() reports core_done, cap_gaps (suspected classes excluded
by SPECIALIZED_PER_HOST that were never hunted), internal_pending, and
unvalidated_candidates. Printed as 'STATUS: {json}' for the interactive
flow to parse and ask the user what to do next — the autonomous CLI path
stays decision-free."
```

---

### Task 3: Stop embedding full accumulated intel in hunt/senior prompts

**Files:**
- Modify: `amaterasu/agent/orchestrator.py:67-87` (`_run_consult` signature + body)
- Modify: `amaterasu/agent/orchestrator.py:214-239` (main hunt loop call sites)
- Modify: `amaterasu/agent/orchestrator.py:258-270` (the forced-consult-on-rejected-candidate call site)
- Test: `amaterasu/agent/tests/test_orchestrator.py`

**Interfaces:**
- Consumes: `analyst_mod.analyze(query_text: str, *, query_fn, k: int = 5) -> list[dict]` (existing, `agent/analyst.py`) — already returns only the current query's hits; the bug is solely in what gets passed to `_hunt_body`/`_senior_body` downstream, not in `analyze` itself.
- Produces: `_run_consult(item, req, key, apex, sub, sd, ledger, heavy, in_scope, provider, pick, intel)` — new trailing `intel: list[dict]` parameter (the caller's `fresh_intel`), replacing `_run_consult`'s internal reads of `apex.state["intel"]`.

- [ ] **Step 1: Write the failing test**

Add to `amaterasu/agent/tests/test_orchestrator.py`:

```python
def test_hunt_prompt_carries_only_current_query_intel_not_full_run_history(tmp_path):
    # Two hosts, two hunts. The analyst returns one CVE hit per host (different
    # refs). The second hunt's prompt must contain only its own hit, not the
    # first host's accumulated intel — otherwise prompt size grows O(n) with
    # how many hosts have been hunted so far in the run.
    def runner_fn(tool, target):
        if tool == "subfinder":
            return _Res("a.t.com\nb.t.com\n")
        return _Res("")

    hits_by_call = [
        [_Hit("CVE-A", "watchstack", 0, ["lfi"])],
        [_Hit("CVE-B", "watchstack", 0, ["lfi"])],
    ]

    def query_fn(text):
        return hits_by_call.pop(0) if hits_by_call else []

    provider = FakeProvider([])  # default empty-JSON reply for every call

    seed_surface = [
        {"url": "https://a.t.com/x", "param": "f", "vuln_class": "lfi", "impact_tier": 0},
        {"url": "https://b.t.com/x", "param": "f", "vuln_class": "lfi", "impact_tier": 0},
    ]
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=runner_fn, query_fn=query_fn,
        seed_surface=seed_surface, max_hunts=4, phases=["recon", "hunt"])

    hunt_prompts = [c for c in provider.calls if c.startswith("Hunt ")]
    assert len(hunt_prompts) == 2
    # first hunt prompt: only CVE-A
    assert "CVE-A" in hunt_prompts[0] and "CVE-B" not in hunt_prompts[0]
    # second hunt prompt: only CVE-B, NOT CVE-A (the bug: today this also
    # contains CVE-A because apex.state["intel"] accumulates across hosts)
    assert "CVE-B" in hunt_prompts[1] and "CVE-A" not in hunt_prompts[1]
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest amaterasu/agent/tests/test_orchestrator.py::test_hunt_prompt_carries_only_current_query_intel_not_full_run_history -v`
Expected: FAIL on `assert "CVE-B" in hunt_prompts[1] and "CVE-A" not in hunt_prompts[1]` — the second prompt contains both, because `_hunt_body(item, apex.state["intel"])` passes the full accumulated list.

- [ ] **Step 3: Capture `fresh_intel` and pass it through, in the main hunt loop**

In `amaterasu/agent/orchestrator.py`, change (around lines 220-234):

```python
            apex.set_phase("analyst")
            tech = " ".join(sub.get("tech", []))
            for intel in analyst_mod.analyze(
                    f"{item.get('vuln_class','')} {tech}".strip(), query_fn=query_fn):
                apex.add_intel(intel)
            apex.set_phase("hunt")
            hunts += 1
            hres = run_agent("hunt", _hunt_body(item, apex.state["intel"]), in_scope,
                             provider=provider,
                             model=pick("hunt", case=item.get("case"), seed=item.get("seed")),
                             vuln_class=item.get("vuln_class"))
            sd.mark_tested(key)
```

to:

```python
            apex.set_phase("analyst")
            tech = " ".join(sub.get("tech", []))
            fresh_intel = analyst_mod.analyze(
                f"{item.get('vuln_class','')} {tech}".strip(), query_fn=query_fn)
            for intel in fresh_intel:
                apex.add_intel(intel)
            apex.set_phase("hunt")
            hunts += 1
            hres = run_agent("hunt", _hunt_body(item, fresh_intel), in_scope,
                             provider=provider,
                             model=pick("hunt", case=item.get("case"), seed=item.get("seed")),
                             vuln_class=item.get("vuln_class"))
            sd.mark_tested(key)
```

- [ ] **Step 4: Thread `fresh_intel` into `_run_consult` instead of reading `apex.state["intel"]`**

Change the `_run_consult` signature and body (lines 67-87) from:

```python
def _run_consult(item, req, key, apex, sub, sd, ledger, heavy, in_scope, provider, pick):
    """One senior engagement: gate -> (cached or opus dispatch) -> continued hunt.
    Returns the continued hunt's parsed reply (list of candidates) or [] if blocked."""
    if not ledger.admit(key, req):
        return []
    advice = ledger.cache_get(req)
    if advice is None:
        apex.set_phase("senior")
        sres = run_agent("senior", _senior_body(item, req, apex.state["intel"],
                                                sd.state.get("fingerprint", {})),
                         in_scope, provider=provider, model=heavy,
                         vuln_class=item.get("vuln_class"))
        advice = sres["data"] if isinstance(sres["data"], dict) else {}
        ledger.record(key)
        ledger.cache_put(req, advice)
    apex.set_phase("hunt")
    hres = run_agent("hunt", _hunt_body_with_advice(item, apex.state["intel"], advice),
                     in_scope, provider=provider,
                     model=pick("hunt", case=item.get("case"), seed=item.get("seed")),
                     vuln_class=item.get("vuln_class"))
    return hres["data"] if isinstance(hres["data"], list) else []
```

to:

```python
def _run_consult(item, req, key, apex, sub, sd, ledger, heavy, in_scope, provider, pick,
                 intel):
    """One senior engagement: gate -> (cached or opus dispatch) -> continued hunt.
    Returns the continued hunt's parsed reply (list of candidates) or [] if blocked.
    `intel` is the calling hunt's fresh RAG hits, not the run's full history."""
    if not ledger.admit(key, req):
        return []
    advice = ledger.cache_get(req)
    if advice is None:
        apex.set_phase("senior")
        sres = run_agent("senior", _senior_body(item, req, intel,
                                                sd.state.get("fingerprint", {})),
                         in_scope, provider=provider, model=heavy,
                         vuln_class=item.get("vuln_class"))
        advice = sres["data"] if isinstance(sres["data"], dict) else {}
        ledger.record(key)
        ledger.cache_put(req, advice)
    apex.set_phase("hunt")
    hres = run_agent("hunt", _hunt_body_with_advice(item, intel, advice),
                     in_scope, provider=provider,
                     model=pick("hunt", case=item.get("case"), seed=item.get("seed")),
                     vuln_class=item.get("vuln_class"))
    return hres["data"] if isinstance(hres["data"], list) else []
```

- [ ] **Step 5: Update both `_run_consult` call sites to pass `fresh_intel`**

First call site (around line 238, right after the main hunt's `run_agent`):

```python
            if consult_mod.is_consult(data):
                # Hunter hit a key moment and asked the senior for help.
                data = _run_consult(item, data, key, apex, sub, sd, ledger, heavy,
                                    in_scope, provider, pick)
```

becomes:

```python
            if consult_mod.is_consult(data):
                # Hunter hit a key moment and asked the senior for help.
                data = _run_consult(item, data, key, apex, sub, sd, ledger, heavy,
                                    in_scope, provider, pick, fresh_intel)
```

Second call site (the forced-consult-on-rejected-candidate safety net, around line 269):

```python
                    if ledger.admit(key, synth):
                        redata = _run_consult(item, synth, key, apex, sub, sd, ledger,
                                              heavy, in_scope, provider, pick)
```

becomes:

```python
                    if ledger.admit(key, synth):
                        redata = _run_consult(item, synth, key, apex, sub, sd, ledger,
                                              heavy, in_scope, provider, pick, fresh_intel)
```

(`fresh_intel` is in scope at both call sites — both are inside the same `for item in worklist:` loop iteration where it was just computed in Step 3.)

- [ ] **Step 6: Run test to verify it passes**

Run: `python3 -m pytest amaterasu/agent/tests/test_orchestrator.py::test_hunt_prompt_carries_only_current_query_intel_not_full_run_history -v`
Expected: PASS

- [ ] **Step 7: Run the full test suite for the agent package**

Run: `python3 -m pytest amaterasu/agent/tests -v`
Expected: all PASS — confirms Tasks 1-3 together didn't regress triage-cap, scope-audit, or consult-budget behavior.

- [ ] **Step 8: Commit**

```bash
git add amaterasu/agent/orchestrator.py amaterasu/agent/tests/test_orchestrator.py
git commit -m "perf(amaterasu): scope hunt/senior prompts to the current query's intel

_hunt_body and _senior_body were passed apex.state['intel'] — the run's
entire accumulated RAG intel list — instead of the current hunt item's own
analyst.analyze() hits. Per-call prompt size grew with how far into the
run you were, independent of relevance. Thread fresh_intel through
_run_consult instead of reading apex.state['intel'] inside it."
```

---

### Task 4: `find_last_active_apex` — default-target continuity across sessions

**Files:**
- Modify: `amaterasu/agent/orchestrator.py` — add `find_last_active_apex` next to `compute_status`.
- Test: `amaterasu/agent/tests/test_orchestrator.py`

**Interfaces:**
- Consumes: `compute_status(apex: Apex) -> dict` (Task 2), `Apex.__init__(target_dir: Path)` (existing, `agent/blackboard.py:74`), `TARGETS_DIR` (existing import, `agent/config.py:11`).
- Produces: `find_last_active_apex(base: Path = TARGETS_DIR) -> str | None` — the apex directory name (e.g. `"snapchat.com"`) with the most recently modified `state.json` among apexes that still have pending work, or `None` if every apex is done or none exist. This is what the interactive flow (not part of this plan) calls when the user asks to continue without naming a target.

- [ ] **Step 1: Write the failing tests**

Add to `amaterasu/agent/tests/test_orchestrator.py`:

```python
def _make_done_apex(base, name):
    from amaterasu.agent.blackboard import Apex
    apex = Apex(base / name)
    apex.add_subdomain("api." + name, live=True, tech=["nginx"], tier="core")
    apex.subdomain("api." + name).state["fingerprint"] = {"server": {"tech": ["nginx"], "cve": []}}
    apex.subdomain("api." + name).save()
    return apex


def _make_pending_apex(base, name):
    from amaterasu.agent.blackboard import Apex
    apex = Apex(base / name)
    apex.add_subdomain("api." + name, live=True, tech=[], tier="internal")
    # tier=internal, never fingerprinted -> internal_pending > 0 -> not done
    return apex


def test_find_last_active_apex_skips_done_picks_pending(tmp_path):
    from amaterasu.agent.orchestrator import find_last_active_apex
    _make_done_apex(tmp_path, "done.com")
    _make_pending_apex(tmp_path, "pending.com")
    # done.com's state.json was written most recently (created second in
    # _make_done_apex's two .save() calls), but it's done — must be skipped.
    assert find_last_active_apex(tmp_path) == "pending.com"


def test_find_last_active_apex_picks_newer_mtime_among_pending(tmp_path):
    import time
    from amaterasu.agent.orchestrator import find_last_active_apex
    _make_pending_apex(tmp_path, "older.com")
    time.sleep(0.01)
    _make_pending_apex(tmp_path, "newer.com")
    assert find_last_active_apex(tmp_path) == "newer.com"


def test_find_last_active_apex_none_when_no_apexes(tmp_path):
    from amaterasu.agent.orchestrator import find_last_active_apex
    assert find_last_active_apex(tmp_path) is None


def test_find_last_active_apex_none_when_all_done(tmp_path):
    from amaterasu.agent.orchestrator import find_last_active_apex
    _make_done_apex(tmp_path, "done1.com")
    _make_done_apex(tmp_path, "done2.com")
    assert find_last_active_apex(tmp_path) is None
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest amaterasu/agent/tests/test_orchestrator.py -k find_last_active_apex -v`
Expected: FAIL with `ImportError: cannot import name 'find_last_active_apex'`

- [ ] **Step 3: Implement `find_last_active_apex`**

In `amaterasu/agent/orchestrator.py`, add right after `compute_status` (the function added in Task 2):

```python
def find_last_active_apex(base: Path = TARGETS_DIR) -> str | None:
    """Most recently touched apex dir under `base` that still has pending
    work per compute_status. None if every apex is done (or none exist) —
    the interactive caller should then ask which apex to start/resume.

    Apex/program granularity only — picking which host within an apex to
    resume is already handled inside a single run() by tested[]/suspected
    ordering, so no separate host-level cursor is needed here."""
    candidates = []
    for state_file in base.glob("*/state.json"):
        apex = Apex(state_file.parent)
        status = compute_status(apex)
        is_done = (status["core_done"] and not status["cap_gaps"]
                   and status["internal_pending"] == 0
                   and status["unvalidated_candidates"] == 0)
        if not is_done:
            candidates.append((state_file.stat().st_mtime, state_file.parent.name))
    if not candidates:
        return None
    candidates.sort(reverse=True)
    return candidates[0][1]
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest amaterasu/agent/tests/test_orchestrator.py -k find_last_active_apex -v`
Expected: PASS (all 4 tests)

- [ ] **Step 5: Run the full test suite for the agent package**

Run: `python3 -m pytest amaterasu/agent/tests -v`
Expected: all PASS — confirms Tasks 1-4 together haven't regressed anything.

- [ ] **Step 6: Commit**

```bash
git add amaterasu/agent/orchestrator.py amaterasu/agent/tests/test_orchestrator.py
git commit -m "feat(amaterasu): find_last_active_apex for default-target continuity

When the user asks to continue hunting without naming a target, the
interactive flow needs to know which apex to default to. find_last_active_apex
picks the most-recently-touched apex (by state.json mtime) among those
compute_status still reports as having pending work, so resuming never
re-fingerprints a finished apex or implies hunting multiple apexes at once."
```

---

## Self-Review

**Spec coverage:**
1. Resume-safety bug (spec §1) → Task 1. ✓
2. `compute_status` + `STATUS:` line (spec §2) → Task 2. ✓
3. Interactive consumption contract (spec §3) → explicitly out of scope for this plan (it's a behavior of the *interactive skill/command*, not `orchestrator.py` — the spec itself says "this is a contract for the interactive side, not a code change in orchestrator.py beyond the print"). The `STATUS:` line produced by Task 2 is exactly what that future work consumes.
4. Intel-bloat fix (spec §4) → Task 3. ✓
5. Default-target continuity (spec problem §4 / design §5, `find_last_active_apex`) → Task 4. ✓
6. Spec's "Out of scope" items (no new CLI flag, no intel cache, no host-level cursor, no cap-constant changes, no auto-dispatch of the resumed apex) → none added by this plan. ✓

**Placeholder scan:** no TBD/TODO, every step has runnable code and exact commands. None found.

**Type consistency:** `_run_consult`'s new `intel` parameter is `list[dict]` at every call site (`fresh_intel`, defined as the return of `analyst_mod.analyze(...)` which is `list[dict]` per `agent/analyst.py`). `compute_status(apex: Apex) -> dict` keys (`core_done`, `core_hosts`, `cap_gaps`, `internal_pending`, `unvalidated_candidates`) are used identically in the `main()` print, in all four Task 2 tests, and inside `find_last_active_apex`'s done-ness check (Task 4) — same five keys, same meaning, no drift. `find_last_active_apex(base: Path = TARGETS_DIR) -> str | None` matches its only caller-to-be (the interactive flow, out of scope here) and its own tests' usage (`find_last_active_apex(tmp_path)`).
