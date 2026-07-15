# Spec 5 (pillar 5-inject) — Full Per-Class Skill Injection Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make each dedicated per-class hunt agent (Spec 4) carry its ONE matching skill in FULL — section-aware, not a 6000-char head-cut — and guarantee (by test) that every auto-inject skill is actually emittable by a rule, wiring the decorative orphan classes.

**Architecture:** Fill the `dedicated`/`skill_budget` seam Spec 4 shipped no-op. A new section-aware loader emits a skill's actionable sections (Attack Surface Signals, Payloads, Methodology, Gates, Chains…) up to a larger dedicated budget, falling back to the head-cut for skills without canonical headings. Thread `dedicated=True` + the dedicated budget from the wave worker through `run_hunt` → `run_agent`. Add a reachability test that fails if any auto-inject skill has no emitting rule, and wire the detectable orphan classes (account-takeover, race-condition, websocket, ldap) into `endpoint_matrix`/`TRIAGE_TECH_RULES`, marking recon-only ones (`subdomain-takeover`, `parameter-pollution`) as `reference`.

**Tech Stack:** Python 3.10, pytest. Package `amaterasu` (tests run from INSIDE the repo: `cd amaterasu && python3 -m pytest agent/tests`).

## Global Constraints

- **Fill the seam, don't recreate it.** Spec 4 shipped (no-op): `load_skill(name, *, budget=None)`, `build_context(role, vuln_class=None, *, dedicated=False, skill_budget=None)`, `run_agent(..., dedicated=False, skill_budget=None)`. The `dedicated=False, skill_budget=None` path MUST stay byte-identical to today's `SKILL_BUDGET_CHARS = 6000` head-cut (Spec-4 regression anchor).
- **Deterministic, pure, `--mock`-safe.** The loader + reachability are pure functions — no LLM, no network. The section loader degrades to head-cut on non-canonical skills.
- **Real headings (verified in `arsenal/skills`):** deep skills use `## Attack Surface Signals`, `## Payload & Detection Patterns`, `## Step-by-Step Hunting Methodology`, `## Gate 0 Validation`, `## OOB-Or-It-Didn't-Happen Gate`, `## Bypass Techniques`, `## Chains & Compositions (Senior Hunting)`, `## Common Root Causes`, `## Crown Jewel Targets`, `## Real Impact Examples`. Thin skills (request-smuggling `## 17.`, account-takeover `### Path N`) do NOT → head-cut fallback.
- **Exact config value:** `SKILL_BUDGET_CHARS_DEDICATED = 18000` in `config.py`.
- **A wave hunt is always single-class → dedicated.** Thread `dedicated=True` only when `skill_dir_for(vuln_class)` resolves; a no-class root hunt stays on the head-cut/name-only path. `auth_hunt`'s second skill (`idor-replay`) stays head-cut.
- **Catalog source of truth = `agent/vuln_catalog.CATALOG`.** Reachability keys off it + `TRIAGE_TECH_RULES` + `endpoint_matrix` emitted classes + `_SKILL_ALIASES` + `_ROLE_SKILL`.
- **No auto-inject skill may be unreachable.** The reachability test is fail-closed: an `auto` skill with no emitting rule fails CI (wire a rule or mark it `reference`).
- **Scope = 5-inject only.** No skill-text enrichment (5-content) or structural harvest (5-harvest). Do NOT flip `HUNT_WAVE_WIDTH` (stays 1; Spec-4 fast-follow).
- **Tests run FOREGROUND; commit before returning; stage explicit paths only (never `git add -A`)** — the tree has pre-existing untracked strays (eval/results, scratch-*.log, stripchat.com/).

## File Structure

- `agent/config.py` — ADD `SKILL_BUDGET_CHARS_DEDICATED = 18000`. (Task 1)
- `agent/personas.py` — ADD `load_skill_sections`; MODIFY `build_context` (dedicated path); ADD `_SKILL_PRIORITY`, `_REFERENCE_ONLY`, `auto_inject_skills`, `emittable_classes`. (Tasks 1, 3)
- `agent/hunt_runner.py` — MODIFY `run_hunt` (thread `dedicated`/`skill_budget`). (Task 2)
- `agent/orchestrator.py` — MODIFY `_hunt_one_lead` (pass `dedicated`/`skill_budget`). (Task 2)
- `agent/endpoint_matrix.py` — ADD `EMITTED_CLASSES`; wire `account-takeover`, `race-condition`, `parameter-pollution`. (Tasks 3, 4)
- `agent/personas.py` `TRIAGE_TECH_RULES` — wire `websocket`, `ldap`. (Task 4)
- Tests: `agent/tests/test_skill_sections.py` (T1), `agent/tests/test_dedicated_injection_wiring.py` (T2), `agent/tests/test_skill_reachability.py` (T3), `agent/tests/test_orphan_class_wiring.py` (T4).

---

### Task 1: Section-aware loader + dedicated budget

**Files:**
- Modify: `agent/config.py`, `agent/personas.py`
- Test: `agent/tests/test_skill_sections.py`

**Interfaces:**
- Produces: `personas.load_skill_sections(name: str, *, budget: int) -> str` (priority sections up to budget, head-cut fallback); `config.SKILL_BUDGET_CHARS_DEDICATED = 18000`.
- `build_context(..., dedicated=True)` uses `load_skill_sections` for the resolved hunt/auth_hunt skill; `dedicated=False` unchanged.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_skill_sections.py`:

```python
"""Spec 5 Task 1 — section-aware skill loader (dedicated budget, head-cut fallback)."""
from amaterasu.agent import personas as p
from amaterasu.agent.config import SKILL_BUDGET_CHARS, SKILL_BUDGET_CHARS_DEDICATED


def test_dedicated_sqli_carries_actionable_sections_over_headcut():
    name = p.skill_dir_for("sqli")                 # -> sqli-hunting (canonical headings)
    headcut = p.load_skill(name)                    # 6000-char head-cut
    sections = p.load_skill_sections(name, budget=SKILL_BUDGET_CHARS_DEDICATED)
    assert "Attack Surface Signals" in sections
    assert "Payload & Detection Patterns" in sections
    assert len(sections) > len(headcut)             # depth beyond the intro reaches the agent


def test_non_canonical_skill_falls_back_to_headcut():
    name = p.skill_dir_for("request-smuggling")     # thin, numbered headings (no canonical)
    assert name is not None
    sections = p.load_skill_sections(name, budget=SKILL_BUDGET_CHARS_DEDICATED)
    # falls back to the head-cut of the same budget (no priority section matched)
    assert sections == p.load_skill(name, budget=SKILL_BUDGET_CHARS_DEDICATED)


def test_sections_respect_budget():
    name = p.skill_dir_for("xss")
    small = p.load_skill_sections(name, budget=1200)
    assert len(small) <= 1200


def test_build_context_dedicated_uses_sections_nondedicated_unchanged():
    base = p.build_context("hunt", "sqli")                          # head-cut path
    assert p.build_context("hunt", "sqli", dedicated=False) == base  # unchanged
    ded = p.build_context("hunt", "sqli", dedicated=True,
                          skill_budget=SKILL_BUDGET_CHARS_DEDICATED)
    assert len(ded) > len(base)                                     # fuller skill
    assert "Attack Surface Signals" in ded
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_skill_sections.py -q`
Expected: FAIL — `ImportError: cannot import name 'SKILL_BUDGET_CHARS_DEDICATED'` (then `AttributeError: ... 'load_skill_sections'`).

- [ ] **Step 3: Add config**

In `agent/config.py`, right after `SKILL_BUDGET_CHARS = 6000` (line 50):

```python
SKILL_BUDGET_CHARS_DEDICATED = 18000   # a single-class (dedicated) agent gets its one
                                       # skill nearly whole, section-prioritized (Spec 5)
```

- [ ] **Step 4: Add `load_skill_sections` + priority list to `personas.py`**

Add the import of the new config constant (extend the existing config import on line 13):

```python
from amaterasu.agent.config import (ROLES_DIR, SKILL_BUDGET_CHARS,
                                     SKILL_BUDGET_CHARS_DEDICATED, SKILLS_DIR)
```

Add the priority list + loader (near `load_skill`):

```python
# Actionable section headings, best-first, matched case-insensitively as a substring
# of a "## "/"### " heading (verified against arsenal/skills). Intro/prose sections
# not on this list are dropped first when budget is tight.
_SKILL_PRIORITY = [
    "attack surface signals", "payload & detection patterns",
    "step-by-step hunting methodology", "gate 0 validation",
    "oob-or-it-didn't-happen gate", "bypass techniques",
    "chains & compositions", "common root causes",
    "crown jewel targets", "real impact examples",
]


def _split_sections(body: str) -> list[tuple[str, str]]:
    """Split a SKILL.md body into (heading_line, section_text) at `## `/`### ` marks.
    Text before the first heading is returned under an empty heading."""
    import re as _re
    out: list[tuple[str, str]] = []
    lines = body.splitlines(keepends=True)
    cur_head, buf = "", []
    for ln in lines:
        if _re.match(r"^#{2,3} ", ln):
            out.append((cur_head, "".join(buf)))
            cur_head, buf = ln.rstrip("\n"), [ln]
        else:
            buf.append(ln)
    out.append((cur_head, "".join(buf)))
    return out


@lru_cache(maxsize=None)
def load_skill_sections(name: str, *, budget: int) -> str:
    """Section-aware skill text: emit the actionable sections (by `_SKILL_PRIORITY`)
    up to `budget` chars, dropping intro/prose. Deterministic. Falls back to the
    head-cut (`load_skill(name, budget=budget)`) for skills lacking canonical
    headings, so a thin/non-canonical skill degrades gracefully."""
    pth = Path(SKILLS_DIR) / name / "SKILL.md"
    if not pth.exists():
        return ""
    body = _strip_frontmatter(pth.read_text(encoding="utf-8"))
    sections = _split_sections(body)

    def _rank(head: str) -> int:
        h = head.lower()
        for i, key in enumerate(_SKILL_PRIORITY):
            if key in h:
                return i
        return len(_SKILL_PRIORITY) + 1     # non-priority sections last

    ranked = [(h, t) for (h, t) in sections if h and _rank(h) <= len(_SKILL_PRIORITY)]
    if not ranked:
        return load_skill(name, budget=budget)   # no canonical section -> head-cut
    ranked.sort(key=lambda ht: _rank(ht[0]))
    out, used = [], 0
    for _h, text in ranked:
        if used + len(text) > budget:
            break
        out.append(text)
        used += len(text)
    if not out:                                  # first section alone exceeds budget
        return load_skill(name, budget=budget)
    return "".join(out)
```

- [ ] **Step 5: Wire into `build_context` (dedicated path only)**

In `build_context`, replace the inline-render loop (`for name in inline:`) so the
resolved hunt/auth_hunt skill uses the section loader when `dedicated=True`:

```python
    ded_budget = skill_budget or SKILL_BUDGET_CHARS_DEDICATED
    for name in inline:
        if dedicated and role in ("hunt", "auth_hunt"):
            txt = load_skill_sections(name, budget=ded_budget)
        else:
            txt = load_skill(name, budget=skill_budget)
        if txt:
            parts.append(f"# SKILL: {name}\n{txt}")
```

(`dedicated=False` → the exact old `load_skill(name, budget=skill_budget)` path, byte-identical.)

- [ ] **Step 6: Run tests**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_skill_sections.py agent/tests/test_personas.py agent/tests/test_personas_seam.py -q`
Expected: PASS (new section tests + existing personas/seam suites green — `dedicated=False` unchanged).

- [ ] **Step 7: Commit**

```bash
cd /home/lucas/projects/bug-bounty/amaterasu
git add agent/config.py agent/personas.py agent/tests/test_skill_sections.py
git commit -m "feat(skill): section-aware loader fills the dedicated-injection seam

load_skill_sections emits a skill's actionable sections (Attack Surface Signals,
Payloads, Methodology, Gates, Chains) up to SKILL_BUDGET_CHARS_DEDICATED=18000,
dropping intro/prose; falls back to the head-cut for non-canonical (thin) skills.
build_context uses it only when dedicated=True; the dedicated=False path is
byte-identical to the 6000-char head-cut (Spec-4 anchor).

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 2: Thread `dedicated`/`skill_budget` through the hunt path

**Files:**
- Modify: `agent/hunt_runner.py` (`run_hunt`), `agent/orchestrator.py` (`_hunt_one_lead`)
- Test: `agent/tests/test_dedicated_injection_wiring.py`

**Interfaces:**
- Consumes: `run_agent(..., dedicated, skill_budget)` (Spec 4), `personas.skill_dir_for`, `config.SKILL_BUDGET_CHARS_DEDICATED`.
- Produces: `run_hunt(..., dedicated=False, skill_budget=None)` forwards both to every `run_agent("hunt", …)` lap; `_hunt_one_lead` passes `dedicated=True` + the dedicated budget when the lead's class resolves to a skill.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_dedicated_injection_wiring.py`:

```python
"""Spec 5 Task 2 — run_hunt forwards dedicated/skill_budget to run_agent."""
from amaterasu.agent import hunt_runner


def test_run_hunt_forwards_dedicated_and_budget():
    seen = {}
    def fake_run_agent(role, body, in_scope, *, provider, model, max_turns,
                       vuln_class=None, thinking=None, dedicated=False, skill_budget=None):
        seen.update(dedicated=dedicated, skill_budget=skill_budget, vuln_class=vuln_class)
        return {"role": role, "raw": "{}", "data": {}, "turns_used": 1}
    hunt_runner.run_hunt(
        lambda carry: "body", ["h"], provider=object(), model="m",
        max_turns=5, lap_turns=10, compaction=False, vuln_class="sqli",
        dedicated=True, skill_budget=18000, run_agent=fake_run_agent)
    assert seen["dedicated"] is True
    assert seen["skill_budget"] == 18000
    assert seen["vuln_class"] == "sqli"
```

- [ ] **Step 2: Run to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_dedicated_injection_wiring.py -q`
Expected: FAIL — `TypeError: run_hunt() got an unexpected keyword argument 'dedicated'`.

- [ ] **Step 3: Thread through `run_hunt`**

In `agent/hunt_runner.py`, add the two kwargs to `run_hunt`'s signature and forward
them to BOTH `run_agent("hunt", …)` calls (the single-session path AND the lap path):

```python
def run_hunt(body_fn, in_scope, *, provider, model, max_turns,
             lap_turns, compaction, vuln_class=None, thinking=None,
             on_lap=None, lead_lap_cap=None, run_agent=_run_agent,
             dedicated=False, skill_budget=None) -> dict:
```

Single-session call (was `run_agent("hunt", body_fn(None), …, thinking=thinking)`):

```python
        last = run_agent("hunt", body_fn(None), in_scope, provider=provider,
                         model=model, max_turns=max_turns, vuln_class=vuln_class,
                         thinking=thinking, dedicated=dedicated, skill_budget=skill_budget)
```

Lap call (was `run_agent("hunt", body_fn(carry), …, thinking=thinking)`):

```python
        last = run_agent("hunt", body_fn(carry), in_scope, provider=provider,
                         model=model, max_turns=lap_turns, vuln_class=vuln_class,
                         thinking=thinking, dedicated=dedicated, skill_budget=skill_budget)
```

- [ ] **Step 4: Pass from `_hunt_one_lead`**

In `agent/orchestrator.py`, add `skill_dir_for` to the personas import if not already
imported, and `SKILL_BUDGET_CHARS_DEDICATED` to the config import. In `_hunt_one_lead`,
compute `dedicated` from the lead's class and pass both to `run_hunt`:

```python
def _hunt_one_lead(item, *, on_lap, resumed, host_mem, session, briefing,
                   in_scope, provider, model, max_turns, thinking, compaction) -> dict:
    _vc = item.get("vuln_class")
    _dedicated = bool(skill_dir_for(_vc))       # single-class agent w/ a real skill
    return run_hunt(
        lambda carry, _r=resumed: _hunt_body(
            item, carry=(carry if carry is not None else _r),
            allow_continue=compaction, probe_memory=host_mem,
            session=session, briefing=briefing),
        in_scope, provider=provider, model=model, max_turns=max_turns,
        lap_turns=HUNT_LAP_MAX_TURNS, compaction=compaction,
        vuln_class=_vc, on_lap=on_lap, thinking=thinking,
        dedicated=_dedicated,
        skill_budget=(SKILL_BUDGET_CHARS_DEDICATED if _dedicated else None))
```

- [ ] **Step 5: Run tests + regression**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_dedicated_injection_wiring.py agent/tests -q`
Expected: PASS (new wiring test + FULL agent suite green — behavior at width=1 unchanged
except a hunt with a resolvable class now injects its fuller skill; no test asserts the
6000-char head-cut for a hunt prompt, so the suite stays green. If a test DOES assert an
exact hunt-prompt length/content, that is a real signal — reconcile it, do not weaken it).

- [ ] **Step 6: Commit**

```bash
cd /home/lucas/projects/bug-bounty/amaterasu
git add agent/hunt_runner.py agent/orchestrator.py agent/tests/test_dedicated_injection_wiring.py
git commit -m "feat(hunt): dedicated per-class hunts inject their full skill

Thread dedicated/skill_budget through run_hunt -> run_agent. A wave hunt is always
single-class, so _hunt_one_lead sets dedicated=True (+ SKILL_BUDGET_CHARS_DEDICATED)
whenever the lead's class resolves to a skill — the agent now gets its one skill
section-prioritized and nearly whole instead of a 6000-char head-cut. Root/no-class
hunts stay on the head-cut path.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 3: Skill categorization + reachability test

**Files:**
- Modify: `agent/personas.py` (add `_REFERENCE_ONLY`, `auto_inject_skills`, `emittable_classes`), `agent/endpoint_matrix.py` (add `EMITTED_CLASSES`)
- Test: `agent/tests/test_skill_reachability.py`

**Interfaces:**
- Produces: `personas.auto_inject_skills() -> set[str]` (skill dirs not `reference`); `personas.emittable_classes() -> set[str]` (every vuln_class any rule can produce); `endpoint_matrix.EMITTED_CLASSES: frozenset[str]`.

- [ ] **Step 1: Add `EMITTED_CLASSES` to `endpoint_matrix.py`**

At module level (after the param-set constants), add the authoritative set of classes
`_raw_classes` can emit (keep it in sync when adding a rule — this is the single source
the reachability test reads):

```python
# Every vuln_class _raw_classes can emit (excluding the "generic" floor). The
# reachability test reads this; keep it in sync when adding an endpoint rule.
EMITTED_CLASSES = frozenset({
    "lfi", "ssti", "ssrf", "open-redirect", "idor", "xss", "sqli", "rce",
    "command-injection", "file-upload", "nosqli", "csrf", "business-logic",
    "auth-bypass", "xxe", "deserialization", "prompt-injection",
    "info-disclosure", "supply-chain",
})
```

- [ ] **Step 2: Write the failing test**

Create `agent/tests/test_skill_reachability.py`:

```python
"""Spec 5 Task 3 — no auto-inject skill is decorative: every one is rule-emittable."""
from amaterasu.agent import personas as p
from amaterasu.agent import vuln_catalog as vc


def test_catalog_skills_all_resolve_and_exist():
    for cls, meta in vc.CATALOG.items():
        assert p.skill_dir_for(cls), f"catalog class {cls} does not resolve to a skill"


def test_role_skills_exist():
    from amaterasu.agent.config import SKILLS_DIR
    from pathlib import Path
    for skill in p._ROLE_SKILL.values():
        assert (Path(SKILLS_DIR) / skill / "SKILL.md").exists(), f"missing role skill {skill}"


def test_every_auto_inject_skill_is_emittable():
    # A skill is reachable iff some emittable class maps to it via skill_dir_for.
    reachable = {p.skill_dir_for(c) for c in p.emittable_classes()}
    reachable.discard(None)
    reachable |= set(p._ROLE_SKILL.values())       # role skills reach via their role
    reachable |= set(p._HUNT_DEFAULTS)             # name-only rag pulls
    orphans = p.auto_inject_skills() - reachable
    assert not orphans, (
        f"auto-inject skills with NO emitting rule (wire a rule or mark reference): "
        f"{sorted(orphans)}")
```

- [ ] **Step 3: Run to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_skill_reachability.py -q`
Expected: FAIL — `AttributeError: ... 'emittable_classes'` first; once the helpers exist,
`test_every_auto_inject_skill_is_emittable` fails listing the orphan skills
(`account-takeover, race-condition, websocket-hunting, ldap-injection,
parameter-pollution, subdomain-takeover`, plus any pure-reference skill not yet excluded).

- [ ] **Step 4: Add the categorization helpers to `personas.py`**

```python
# Skills that are rag-only references, NOT auto-injected by a class/role. These are
# methodology/catalog docs (pulled via rag_search on demand) and vuln skills with no
# cheap deterministic emit rule yet (wired in a later slice). A skill here is exempt
# from the reachability guarantee; everything else must be emittable by a rule.
_REFERENCE_ONLY = frozenset({
    "methodology-mindset", "google-dorks-catalog", "sector-intel-reference",
    "platform-knowledge", "evidence-hygiene", "scope-management",
    "attack-patterns-reference", "target-intel", "osint", "recon-playbook",
    "pentest-playbook", "web-recon-pipeline", "recon-leak-hunting",
    "web-vuln-reference", "vuln-test-checklists", "report-writing",
    "finding-validation", "hunt-memory", "hunt-orchestration",
    "attack-surface-ranking", "external-tool-arsenal", "payloads-waf-bypass",
    "web-cache-poisoning", "sector-intel-reference",
    # recon-signal / weak-signal orphans deferred to a wiring slice:
    "subdomain-takeover", "parameter-pollution",
})


def _all_skill_dirs() -> set[str]:
    return {d.name for d in Path(SKILLS_DIR).iterdir()
            if (d / "SKILL.md").exists()}


def auto_inject_skills() -> set[str]:
    """Skill dirs that a class/role is expected to auto-inject (not rag-only)."""
    return _all_skill_dirs() - _REFERENCE_ONLY


def emittable_classes() -> set[str]:
    """Every vuln_class token any deterministic rule can produce."""
    from amaterasu.agent.vuln_catalog import CATALOG
    from amaterasu.agent.endpoint_matrix import EMITTED_CLASSES
    classes: set[str] = set(CATALOG.keys())
    classes |= set(EMITTED_CLASSES)
    classes |= set(_SKILL_ALIASES.keys())
    for _needle, cls_list, _conf in TRIAGE_TECH_RULES:
        classes |= set(cls_list)
    return classes
```

Note: `_REFERENCE_ONLY` above is a STARTING list — Step 5 tunes it so the test passes
for exactly the skills that are legitimately rag-only. The reachability test drives which
skills belong here vs. need a rule (Task 4). Do NOT add a genuine vuln class (ato, race,
websocket, ldap) here to silence the test — those get wired in Task 4.

- [ ] **Step 5: Tune `_REFERENCE_ONLY` to the real skill set**

Run the reachability test, read the printed `orphans`, and for EACH orphan decide:
(a) it is a methodology/reference doc or a recon-signal-only skill with no endpoint/
fingerprint signal → add it to `_REFERENCE_ONLY`; (b) it is a genuine vuln class with a
deterministic signal (account-takeover, race-condition, websocket-hunting, ldap-injection)
→ leave it OUT of `_REFERENCE_ONLY`; it will be wired in Task 4 (this test stays RED for
those four until Task 4 lands — that is expected and documented here).

Commit Task 3 with the reachability test asserting the CATALOG-integrity + role-skill
parts green, and the emittability part xfail-marked for the four to-be-wired classes:

```python
import pytest

@pytest.mark.xfail(reason="orphan vuln classes wired in Task 4", strict=True)
def test_every_auto_inject_skill_is_emittable():
    ...
```

- [ ] **Step 6: Run tests**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_skill_reachability.py -q`
Expected: PASS — CATALOG-integrity + role-skill tests green; the emittability test xfails
(strict) on exactly the four to-be-wired classes.

- [ ] **Step 7: Commit**

```bash
cd /home/lucas/projects/bug-bounty/amaterasu
git add agent/personas.py agent/endpoint_matrix.py agent/tests/test_skill_reachability.py
git commit -m "feat(skill): reachability guard + skill categorization

auto_inject_skills / emittable_classes + _REFERENCE_ONLY categorize the 67 skills
into auto-inject (a rule emits their class) vs rag-only reference. A fail-closed
reachability test asserts no auto-inject skill is decorative; it xfails (strict) on
the four genuine vuln classes wired in Task 4 (account-takeover, race-condition,
websocket, ldap). endpoint_matrix.EMITTED_CLASSES is the authoritative emit set.

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 4: Wire the detectable orphan classes

**Files:**
- Modify: `agent/endpoint_matrix.py` (`_raw_classes` + `EMITTED_CLASSES`), `agent/personas.py` (`TRIAGE_TECH_RULES`)
- Test: `agent/tests/test_orphan_class_wiring.py`, and flip the Task-3 xfail to a pass.

**Interfaces:**
- Consumes: `endpoint_matrix._raw_classes`, `personas.tech_signals`.
- Produces: emit rules so `account-takeover`, `race-condition` (endpoint_matrix) and `websocket`, `ldap` (TRIAGE) become emittable; `EMITTED_CLASSES` updated.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_orphan_class_wiring.py`:

```python
"""Spec 5 Task 4 — orphan vuln classes now emitted by a deterministic rule."""
from amaterasu.agent import endpoint_matrix as em
from amaterasu.agent import personas as p


def _classes(ep):
    return {c for c, _param, _t, _r in em._raw_classes(ep)}


def test_password_reset_endpoint_emits_account_takeover():
    got = _classes({"method": "POST", "path": "/rest/user/reset-password"})
    assert "account-takeover" in got


def test_money_mutation_endpoint_emits_race_condition():
    got = _classes({"method": "POST", "path": "/api/wallet/withdraw"})
    assert "race-condition" in got


def test_socketio_fingerprint_emits_websocket():
    sigs = {s["vuln_class"] for s in p.tech_signals({"server": {"tech": ["socket.io"]}})}
    assert "websocket" in sigs


def test_ldap_fingerprint_emits_ldap():
    sigs = {s["vuln_class"] for s in p.tech_signals({"server": {"tech": ["OpenLDAP"]}})}
    assert "ldap" in sigs


def test_emitted_classes_constant_covers_new_endpoint_classes():
    assert {"account-takeover", "race-condition"} <= em.EMITTED_CLASSES
```

- [ ] **Step 2: Run to verify it fails**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_orphan_class_wiring.py -q`
Expected: FAIL — the four classes are not yet emitted.

- [ ] **Step 3: Wire endpoint_matrix — account-takeover + race-condition**

In `agent/endpoint_matrix.py` `_raw_classes`, in the `if _has_auth_token(lpath):` block
(currently emits auth-bypass + sqli), append account-takeover on reset/email/password
auth surface:

```python
    if _has_auth_token(lpath):                      # auth surface
        out += [("auth-bypass", "", 1, 3), ("sqli", "", 1, 2)]
        if any(t in lpath for t in ("reset", "password", "email", "recover", "forgot")):
            out += [("account-takeover", "", 1, 2)]
```

In the `if state and sens:` block (money/PII mutation), append race-condition (double-
spend / limit-bypass on money mutations):

```python
    if state and sens:                           # money/PII mutation
        out += [("business-logic", "", 1, 3), ("race-condition", "", 2, 2)]
```

Update `EMITTED_CLASSES` to add the two:

```python
EMITTED_CLASSES = frozenset({
    "lfi", "ssti", "ssrf", "open-redirect", "idor", "xss", "sqli", "rce",
    "command-injection", "file-upload", "nosqli", "csrf", "business-logic",
    "auth-bypass", "xxe", "deserialization", "prompt-injection",
    "info-disclosure", "supply-chain", "account-takeover", "race-condition",
})
```

- [ ] **Step 4: Wire `TRIAGE_TECH_RULES` — websocket + ldap**

In `agent/personas.py` `TRIAGE_TECH_RULES`, append two rows (the class tokens
`websocket` and `ldap` resolve via `skill_dir_for` to `websocket-hunting` /
`ldap-injection`):

```python
    ("socket.io", ["websocket"], 0.5),
    ("websocket", ["websocket"], 0.5),
    ("ldap", ["ldap"], 0.5),
    ("openldap", ["ldap"], 0.6),
]
```

- [ ] **Step 5: Flip the Task-3 reachability test from xfail to pass**

In `agent/tests/test_skill_reachability.py`, remove the `@pytest.mark.xfail(...)`
decorator from `test_every_auto_inject_skill_is_emittable` — with the four classes now
emittable, the orphan set must be empty.

- [ ] **Step 6: Run tests + full regression**

Run: `cd /home/lucas/projects/bug-bounty/amaterasu && python3 -m pytest agent/tests/test_orphan_class_wiring.py agent/tests/test_skill_reachability.py agent/tests/test_endpoint_matrix.py agent/tests/test_personas.py agent/tests -q`
Expected: PASS (orphan wiring green; reachability now fully green with no xfail; existing
endpoint_matrix + personas + full agent suites green — the new rules are additive at
LOW tier so they don't displace existing classes under the per-endpoint cap in ways the
suite asserts; if an endpoint-matrix cap test breaks because a new class ties into a
capped slot, reconcile the tier/rank so classics are preserved, per the Spec-2 additive
principle — do not delete a classic assertion).

- [ ] **Step 7: Commit**

```bash
cd /home/lucas/projects/bug-bounty/amaterasu
git add agent/endpoint_matrix.py agent/personas.py agent/tests/test_orphan_class_wiring.py agent/tests/test_skill_reachability.py
git commit -m "feat(skill): wire orphan vuln classes so their skills stop being decorative

Emit account-takeover on reset/email/password auth surface + race-condition on
money/PII mutations (endpoint_matrix); websocket on socket.io/ws + ldap on LDAP
fingerprints (TRIAGE_TECH_RULES). The reachability guard is now fully green (no
xfail) — every auto-inject skill is emittable. subdomain-takeover/parameter-pollution
stay rag-reference (no cheap deterministic signal; wired in a later slice).

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

## Self-Review

**Spec coverage (design §3 pillar 5-inject + §10 adaptation):**
- 3.1 categorization → Task 3 (`_REFERENCE_ONLY`, `auto_inject_skills`). ✅
- 3.2 reachability test (fail-closed) + orphan wiring → Task 3 (test) + Task 4 (wiring). ✅
- 3.3 section-aware injection + dedicated budget → Task 1; real headings in `_SKILL_PRIORITY`; head-cut fallback tested. ✅
- §10.B thread-through the hunt path → Task 2. ✅
- §10.A fill-not-recreate the seam; `dedicated=False` byte-identical → Task 1 Step 5 + Task 2 Step 5 (regression). ✅
- §10.E scope = 5-inject only; §10.F don't flip width → honored (no width change; 5-content/5-harvest excluded). ✅

**Placeholder scan:** No TBD/TODO. Every code step is complete. Task 3 Step 5 legitimately uses a strict-xfail as an intermediate state (the orphan classes are wired in Task 4, which flips it to a pass) — this is a real, runnable state, not a placeholder. ✅

**Type consistency:** `load_skill_sections(name, *, budget) -> str` (T1) used by `build_context` + reused by fallback via `load_skill(name, budget=...)`. `run_hunt(..., dedicated=False, skill_budget=None)` (T2) forwards to `run_agent(..., dedicated, skill_budget)` (Spec-4 signature). `_hunt_one_lead` computes `dedicated=bool(skill_dir_for(vc))`. `emittable_classes() -> set[str]` reads `CATALOG` + `endpoint_matrix.EMITTED_CLASSES` + `TRIAGE_TECH_RULES` + `_SKILL_ALIASES`; `auto_inject_skills() -> set[str]`; reachability test consumes both. `EMITTED_CLASSES` updated in the same task (T4) that adds the emitting rules. ✅

## Execution Handoff

**Plan complete and saved to `docs/superpowers/plans/2026-07-15-spec5-inject-full-skills.md`.** Recommended: subagent-driven-development (fresh implementer per task + review), continuing on branch `feat/vuln-class-breadth`.

**Notes for the executor:**
- Task 3→4 use a deliberate strict-xfail handoff: Task 3 lands the reachability guard xfailing on the four to-be-wired classes; Task 4 wires them and removes the xfail. Review Task 3 and Task 4 as a pair for the reachability contract.
- `_REFERENCE_ONLY` (Task 3 Step 4) is a starting list — the implementer MUST run the test and tune it to the real 67-skill set so ONLY legitimately rag-only skills are exempted; never add a genuine vuln class to silence the guard.
- Cost note: dedicated injection raises per-hunt prompt size (6k→≤18k of skill text). Intended (full skill). At `HUNT_WAVE_WIDTH=1` this is per-lead sequential; do not flip width here.
- **Post-merge (paid, user-gated):** a real eval run confirms the fuller skills improve suspected→candidate conversion without blowing the token budget — not an automated code task.
