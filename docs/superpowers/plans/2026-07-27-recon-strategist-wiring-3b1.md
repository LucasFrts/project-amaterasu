# Recon-Strategist Budget Hook + Grounding Wiring (Part 3B-i) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close the two gaps Part 3A's final review tracked as Part 3B prerequisites: (1) `StrategistLedger` has no way to receive `recon_strategist_budget()`'s value instead of the hunt Strategist's own `strategist_budget()`; (2) the `recon_strategist` persona has no skill auto-injected into its context, so its `rag_search`/recon-playbook references are currently just aspirational wording (already corrected in Part 3A to not lie about it — this plan makes the wiring real so the wording can be accurate again).

**Architecture:** Two small, independent, additive changes. `StrategistLedger.__init__` gets an optional `budget: int | None = None` override parameter (backward compatible — omitting it keeps today's `strategist_budget(live_hosts)` behavior for the hunt Strategist). `agent/personas.py` gets `"recon_strategist": "recon-playbook"` added to `_ROLE_SKILL` and `"recon-playbook"` removed from `_REFERENCE_ONLY`, making `build_context("recon_strategist", ...)` genuinely inject the skill. The persona file's wording is then updated back to accurately describe the now-real injection.

**Tech Stack:** Python 3.10, pytest.

## Global Constraints

- `StrategistLedger`'s existing behavior for the hunt Strategist (no `budget` argument passed) MUST NOT change — every existing caller and test that constructs `StrategistLedger(live_hosts)` without a `budget` kwarg keeps getting `strategist_budget(live_hosts)` exactly as today.
- No test currently asserts `"recon-playbook" in personas._REFERENCE_ONLY` (verified: only `test_reference_playbooks_have_frontmatter_and_merged_sections` in `agent/tests/test_reference_skills.py` checks recon-playbook's *content markers*, not its reference-only status) — removing it from `_REFERENCE_ONLY` is safe, but re-verify this in Task 2's own test run, don't just trust this plan's claim.
- This plan does NOT touch `agent/orchestrator.py` — no `ReconStrategist` instantiation, no phase-machine wiring. That is Part 3B-ii, a separate plan, done after this one lands.
- This plan does NOT touch the recon-checklist content merge into `arsenal/skills/recon-playbook/SKILL.md` — the skill's existing content (including the markers `test_reference_playbooks_have_frontmatter_and_merged_sections` checks for) is unchanged here; only its *auto-injection eligibility* changes.

---

### Task 1: `StrategistLedger` budget override

**Files:**
- Modify: `agent/strategist.py:100-108` (the `StrategistLedger.__init__` method)
- Test: `agent/tests/test_strategist_ledger.py` if it exists (check first: `ls agent/tests/test_strategist_ledger.py`); otherwise find whichever existing test file covers `StrategistLedger` (search `grep -rl "StrategistLedger" agent/tests/`) and add to it, matching its style.

**Interfaces:**
- Produces: `StrategistLedger(live_hosts: int, *, budget: int | None = None, floor_seconds: int = STRATEGIST_FLOOR_SECONDS, clock=time.monotonic)`. When `budget` is given, `self.remaining` is set to it directly instead of computing `strategist_budget(live_hosts)`.

- [ ] **Step 1: Find the existing test coverage for `StrategistLedger`**

Run: `grep -rl "StrategistLedger" agent/tests/`

Read whichever file(s) it returns to match their exact style (fixture setup, assertion style) before writing the new test.

- [ ] **Step 2: Write the failing test**

Add this test to the file you found in Step 1 (adjust the surrounding imports to match that file's existing style — it almost certainly already imports `StrategistLedger` from `amaterasu.agent.strategist`):

```python
def test_ledger_budget_override_replaces_computed_value():
    # live_hosts=20 would normally compute strategist_budget(20) = ceil(20/3) = 7,
    # but an explicit budget override must win instead.
    ledger = StrategistLedger(live_hosts=20, budget=2)
    assert ledger.remaining == 2


def test_ledger_without_budget_override_keeps_existing_behavior():
    from amaterasu.agent.strategist import strategist_budget
    ledger = StrategistLedger(live_hosts=20)
    assert ledger.remaining == strategist_budget(20)
```

- [ ] **Step 3: Run the tests to verify they fail**

Run: `python3 -m pytest <the test file path> -k "ledger_budget_override or without_budget_override" -v`
Expected: FAIL on `test_ledger_budget_override_replaces_computed_value` — `TypeError: __init__() got an unexpected keyword argument 'budget'`. The second test may pass already (it exercises unchanged behavior) — that's fine, it's here to guard against a regression in Step 4.

- [ ] **Step 4: Add the `budget` parameter**

In `agent/strategist.py`, change the `StrategistLedger.__init__` signature and body from:

```python
    def __init__(self, live_hosts: int, *,
                 floor_seconds: int = STRATEGIST_FLOOR_SECONDS,
                 clock=time.monotonic):
        self.remaining = strategist_budget(live_hosts)
        self._floor = floor_seconds
```

to:

```python
    def __init__(self, live_hosts: int, *, budget: int | None = None,
                 floor_seconds: int = STRATEGIST_FLOOR_SECONDS,
                 clock=time.monotonic):
        self.remaining = budget if budget is not None else strategist_budget(live_hosts)
        self._floor = floor_seconds
```

(Leave every other line of `__init__` — `self._clock`, `self._last_ts`, etc. — exactly as-is; only the signature's first line and the `self.remaining` assignment change.)

- [ ] **Step 5: Run the tests to verify they pass**

Run: `python3 -m pytest <the test file path> -k "ledger_budget_override or without_budget_override" -v`
Expected: PASS (2/2)

- [ ] **Step 6: Run the full strategist-related test suite to confirm the hunt Strategist's existing behavior is untouched**

Run: `python3 -m pytest agent/tests -k strategist -v`
Expected: all PASS — same count as before this change plus the 2 new tests.

- [ ] **Step 7: Commit**

```bash
git add agent/strategist.py <the test file path>
git commit -m "feat(recon): add StrategistLedger budget override for non-hunt callers

recon_strategist_budget() (added in Part 3A) had no way to reach the ledger
it's meant to bound -- StrategistLedger hardcoded strategist_budget(live_hosts).
An optional budget kwarg lets a caller hand it any precomputed value while
every existing hunt-Strategist call site (no budget kwarg) keeps today's
behavior exactly."
```

---

### Task 2: Wire real `recon-playbook` skill injection for the `recon_strategist` role

**Files:**
- Modify: `agent/personas.py` (the `_ROLE_SKILL` dict at line 44 and the `_REFERENCE_ONLY` frozenset at lines 54-76)
- Modify: `agent/roles/recon_strategist.md` (the Mindset bullet that currently describes reasoning from in-prompt methodology only)
- Test: `agent/tests/test_recon_strategist.py` (add a new integration-style test verifying `build_context` actually injects the skill for this role)

**Interfaces:**
- Consumes: `agent.personas.build_context(role, vuln_class=None, ...)` — unchanged signature, this task only changes what data drives its behavior for `role="recon_strategist"`.
- Produces: `build_context("recon_strategist", None)` now includes a `# SKILL: recon-playbook` section (verified by the new test) instead of only the persona block.

- [ ] **Step 1: Write the failing test**

Append to `agent/tests/test_recon_strategist.py`:

```python
def test_recon_strategist_role_gets_recon_playbook_skill_injected():
    from amaterasu.agent import personas
    context = personas.build_context("recon_strategist", None)
    assert "# SKILL: recon-playbook" in context
    assert "recon-playbook" not in personas._REFERENCE_ONLY
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `python3 -m pytest agent/tests/test_recon_strategist.py -k recon_playbook_skill_injected -v`
Expected: FAIL — `assert "# SKILL: recon-playbook" in context` fails because `recon_strategist` isn't in `_ROLE_SKILL` yet.

- [ ] **Step 3: Update `_ROLE_SKILL` and `_REFERENCE_ONLY` in `agent/personas.py`**

Change line 44-45 from:

```python
_ROLE_SKILL = {"validate": "finding-validation", "report": "report-writing",
               "recon": "web-recon-pipeline", "senior": "methodology-mindset"}
```

to:

```python
_ROLE_SKILL = {"validate": "finding-validation", "report": "report-writing",
               "recon": "web-recon-pipeline", "senior": "methodology-mindset",
               "recon_strategist": "recon-playbook"}
```

In the `_REFERENCE_ONLY` frozenset (lines 54-76), remove `"recon-playbook",` from the line that currently reads:

```python
    "attack-patterns-reference", "target-intel", "osint", "recon-playbook",
    "pentest-playbook", "web-recon-pipeline", "vuln-test-checklists",
```

so it becomes:

```python
    "attack-patterns-reference", "target-intel", "osint",
    "pentest-playbook", "web-recon-pipeline", "vuln-test-checklists",
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `python3 -m pytest agent/tests/test_recon_strategist.py -k recon_playbook_skill_injected -v`
Expected: PASS

- [ ] **Step 5: Run `agent/tests/test_reference_skills.py` to confirm the content-marker test still passes**

Run: `python3 -m pytest agent/tests/test_reference_skills.py -v`
Expected: all PASS — `test_reference_playbooks_have_frontmatter_and_merged_sections` doesn't check `_REFERENCE_ONLY` membership for `recon-playbook`, only its SKILL.md content markers, which this task doesn't touch.

- [ ] **Step 6: Update the persona wording now that injection is real**

In `agent/roles/recon_strategist.md`, find the Mindset bullet (corrected in Part 3A to read something like):

```
- Ground WHICH checklist stage applies to the signal you see in the recon
  methodology reasoning already given to you above (WAF/CDN absence → port
  scan, thin crawl/JS-mining surface → brute-force content discovery, sparse
  wildcard zone → subdomain brute-force) — don't invent a new methodology.
```

Replace it with:

```
- Ground WHICH checklist stage applies to the signal you see in the
  recon-playbook skill content injected into your context below, plus the
  recon methodology reasoning already given to you above (WAF/CDN absence →
  port scan, thin crawl/JS-mining surface → brute-force content discovery,
  sparse wildcard zone → subdomain brute-force) — don't invent a new
  methodology beyond what's grounded in the skill or this briefing.
```

(This keeps the in-prompt methodology as a fallback description — useful since the model reads this persona file itself before the skill block is appended — while now also correctly pointing at the real injected skill content.)

- [ ] **Step 7: Verify the role file still loads correctly and the whole context assembles**

Run: `python3 -c "
from amaterasu.agent.personas import build_context
ctx = build_context('recon_strategist', None)
assert '# AGENT PERSONA (recon_strategist)' in ctx
assert '# SKILL: recon-playbook' in ctx
print('OK, context length:', len(ctx))
"`
Expected output: `OK, context length: <some number>` with no assertion error.

- [ ] **Step 8: Run the full recon_strategist test file plus the personas-adjacent suite**

Run: `python3 -m pytest agent/tests/test_recon_strategist.py agent/tests/test_reference_skills.py agent/tests/test_framework_promotion.py -v`
Expected: all PASS

- [ ] **Step 9: Commit**

```bash
git add agent/personas.py agent/roles/recon_strategist.md agent/tests/test_recon_strategist.py
git commit -m "feat(recon): wire real recon-playbook skill injection for recon_strategist role

Part 3A shipped a persona that correctly stopped claiming a live rag_search
call / auto-loaded skill it didn't have. This makes that grounding real:
recon_strategist joins personas._ROLE_SKILL (auto-injected, like recon/
validate/report/senior already are) and recon-playbook leaves _REFERENCE_ONLY
(no test asserted that membership -- verified before removing it). Persona
wording updated to point at the now-real injected skill content."
```

---

## Final verification (run once, after Task 2)

- [ ] Run the full agent suite to confirm no regression:

Run: `python3 -m pytest agent/tests -q`
Expected: all PASS (same count as the pre-existing baseline plus the ~4 new tests from Tasks 1-2).
