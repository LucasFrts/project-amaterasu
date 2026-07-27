# Recon-Strategist Mechanism (Part 3A) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the recon-strategist reasoning mechanism as a standalone,
fully-testable module — the "which recon-checklist stages to deepen on this
host, and why" decision — without touching the orchestrator's phase machine
yet. It must produce structured output from a fake provider in tests, the
same way `agent/strategist.py`'s `Strategist`/`TargetTheory` do today.

**Architecture:** Mirrors `agent/strategist.py` exactly (same gating pattern,
same fail-safe philosophy, same dataclass-from-reply idiom), as a new sibling
module `agent/recon_strategist.py`. It reuses the existing `StrategistLedger`
class as-is (its gating logic — proportional budget, floor between calls,
one-per-lead ceiling, state-hash dedup — is generic, not hunt-specific) with
a *separate* budget constant/instance so recon-strategist calls never eat
into the hunt Strategist's budget. A new `agent/roles/recon_strategist.md`
persona pins the LLM's role and (via `personas.build_context`'s existing
skill-matching) gets the `recon-playbook` skill injected as grounding.

**Tech Stack:** Python 3.10, pytest, dataclasses (matching `strategist.py`'s style).

## Global Constraints

- `ReconStrategist` must NEVER raise out of `suggest()` — any internal error
  returns `None` and the caller proceeds without a theory, exactly like
  `Strategist.reflect`'s `except Exception` fail-safe (spec §6 in
  `strategist.py`'s docstring: "the reasoning layer is never load-bearing").
- Reuse `StrategistLedger` from `agent/strategist.py` directly — do NOT
  duplicate its gating logic into a new class.
- The new budget function must follow the exact shape of
  `agent/config.py:strategist_budget` (`max(N, ceil(hosts / M))`) — pick your
  own N/M in Task 1, but the function signature and docstring style must
  match.
- `ReconStrategist.suggest(...)` must call `run_agent("recon_strategist", ...)`
  (not `"strategist"` — a different role string, so `personas.build_context`
  resolves the new persona file, not the hunt one) with `model=MODEL_HEAVY`
  and `tools_on=False` (grounding is via the deterministic skill-injection
  already wired into `build_context`, not a live tool call — matches how
  `Strategist.reflect` calls `run_agent("strategist", ..., tools_on=False)`).
- This plan does NOT modify `agent/orchestrator.py`, `agent/triage.py`, or
  `arsenal/skills/recon-playbook/SKILL.md` — those are Part 3B (a separate,
  later plan). Do not wire this module into the phase machine here.
- New module goes in `agent/recon_strategist.py` (not inside `strategist.py`)
  — one clear responsibility per file, matching this repo's existing
  `agent/strategist.py` / `agent/consult.py` / `agent/triage.py` separation.

---

### Task 1: `recon_strategist_budget` config constant + function

**Files:**
- Modify: `agent/config.py` (append near `strategist_budget`, after line 407's `DISTILL_MIN_REFLECTIONS`)
- Test: `agent/tests/test_config.py` (create if it doesn't exist — check first: `ls agent/tests/test_config.py`; if a config test file already exists, add to it instead of creating a duplicate)

**Interfaces:**
- Produces: `RECON_STRATEGIST_FLOOR_SECONDS: int` (module-level constant) and
  `recon_strategist_budget(live_hosts: int) -> int`, both importable from
  `amaterasu.agent.config`.

- [ ] **Step 1: Check whether `agent/tests/test_config.py` already exists**

Run: `ls agent/tests/test_config.py 2>&1`

If it exists, read it first and add the new test function to it, matching its existing style. If it doesn't exist, create it fresh with just the import and the one test below.

- [ ] **Step 2: Write the failing test**

```python
from amaterasu.agent.config import recon_strategist_budget, RECON_STRATEGIST_FLOOR_SECONDS


def test_recon_strategist_budget_proportional_floor_of_one():
    assert recon_strategist_budget(0) == 1
    assert recon_strategist_budget(1) == 1
    assert recon_strategist_budget(4) == 1
    assert recon_strategist_budget(5) == 1
    assert recon_strategist_budget(6) == 2
    assert recon_strategist_budget(20) == 4


def test_recon_strategist_floor_seconds_is_a_positive_int():
    assert isinstance(RECON_STRATEGIST_FLOOR_SECONDS, int)
    assert RECON_STRATEGIST_FLOOR_SECONDS > 0
```

- [ ] **Step 3: Run the test to verify it fails**

Run: `python3 -m pytest agent/tests/test_config.py -v`
Expected: FAIL — `ImportError: cannot import name 'recon_strategist_budget'`

- [ ] **Step 4: Add the constant + function to `agent/config.py`**

Append immediately after the existing `DISTILL_MIN_REFLECTIONS = 2` line (end of the "Strategist (reasoning loop, spec §3)" section):

```python
# --- Recon-Strategist (checklist-depth reasoning, Part 3) --------------------
RECON_STRATEGIST_FLOOR_SECONDS = 45   # min seconds between recon-strategist calls


def recon_strategist_budget(live_hosts: int) -> int:
    """Proportional recon-strategist budget per run: max(1, ceil(hosts / 5)).
    Separate from strategist_budget so recon-depth reasoning never competes
    with the hunt Strategist's own budget for the same run."""
    return max(1, math.ceil((live_hosts or 0) / 5))
```

(`math` is already imported at the top of `agent/config.py` — used by `consult_budget`/`strategist_budget` above it — no new import needed.)

- [ ] **Step 5: Run the test to verify it passes**

Run: `python3 -m pytest agent/tests/test_config.py -v`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add agent/config.py agent/tests/test_config.py
git commit -m "feat(recon): add recon_strategist_budget config helper

Separate proportional budget (max(1, ceil(hosts/5))) from the hunt
Strategist's strategist_budget, so recon-depth reasoning calls never
compete with the hunt reasoning loop's own budget in the same run."
```

---

### Task 2: `ReconTheory` dataclass + prompt body

**Files:**
- Create: `agent/recon_strategist.py`
- Test: `agent/tests/test_recon_strategist.py`

**Interfaces:**
- Produces: `ReconTheory` dataclass with `stages: list[dict]` and a
  `classmethod from_reply(cls, data) -> "ReconTheory | None"`, plus a
  `recon_strategist_body(host: str, digest: str, recall_hits: list[dict]) -> str`
  function. Both are pure/stateless — no I/O, no LLM call — this task only
  builds the data shape and prompt text; Task 3 wires the LLM call.
- Consumes: nothing new yet (Task 3 will import `state_digest` from
  `agent/strategist.py` to reuse the existing blackboard-digest function —
  don't duplicate it here).

- [ ] **Step 1: Write the failing test**

```python
from amaterasu.agent.recon_strategist import ReconTheory, recon_strategist_body


def test_recon_theory_from_reply_parses_stages():
    data = {"stages": [{"tool": "naabu", "host": "a.x", "reason": "no WAF/CDN detected"}]}
    theory = ReconTheory.from_reply(data)
    assert theory is not None
    assert theory.stages == [{"tool": "naabu", "host": "a.x", "reason": "no WAF/CDN detected"}]


def test_recon_theory_from_reply_rejects_non_dict():
    assert ReconTheory.from_reply(None) is None
    assert ReconTheory.from_reply("not a dict") is None
    assert ReconTheory.from_reply([1, 2, 3]) is None


def test_recon_theory_from_reply_rejects_dict_without_stages_key():
    assert ReconTheory.from_reply({"unrelated": "data"}) is None


def test_recon_theory_from_reply_defaults_missing_stages_to_empty_list():
    theory = ReconTheory.from_reply({"stages": None})
    assert theory is not None
    assert theory.stages == []


def test_recon_strategist_body_mentions_host_and_digest():
    body = recon_strategist_body("a.x", "SURFACE_SO_FAR=3 hosts, 12 endpoints", [])
    assert "a.x" in body
    assert "SURFACE_SO_FAR=3 hosts, 12 endpoints" in body
    assert "```json```".strip("`") in body or "json" in body.lower()


def test_recon_strategist_body_renders_recall_hits():
    hits = [{"tier": "target", "claim": "shuffledns found nothing new on prior run"}]
    body = recon_strategist_body("a.x", "digest", hits)
    assert "shuffledns found nothing new on prior run" in body


def test_recon_strategist_body_handles_empty_recall():
    body = recon_strategist_body("a.x", "digest", [])
    assert "(memory empty this run)" in body or "no prior" in body.lower()
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `python3 -m pytest agent/tests/test_recon_strategist.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'amaterasu.agent.recon_strategist'`

- [ ] **Step 3: Create `agent/recon_strategist.py` with the dataclass and prompt body**

```python
"""The Recon-Strategist: decides which recon-checklist stages deserve deeper
coverage on a host, grounded in the recon-playbook skill (spec: Part 3 of
docs/superpowers/specs/2026-07-27-recon-checklist-hackbot-design.md). It NEVER
sends traffic itself — it only names stages; the orchestrator dispatches them
through the same scope-gated runner_fn every deterministic recon stage uses."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class ReconTheory:
    stages: list[dict] = field(default_factory=list)

    @classmethod
    def from_reply(cls, data) -> "ReconTheory | None":
        if not isinstance(data, dict):
            return None
        if "stages" not in data:
            return None
        stages = data.get("stages")
        return cls(stages=stages if isinstance(stages, list) else [])


def _render_recall_hits(recall_hits: list[dict]) -> str:
    if not recall_hits:
        return "(memory empty this run)"
    lines = []
    for h in recall_hits:
        tier = h.get("tier", "run")
        lines.append(f"- ({tier}) {str(h.get('claim', ''))[:150]}")
    return "\n".join(lines)


def recon_strategist_body(host: str, digest: str, recall_hits: list[dict]) -> str:
    return (
        f"You are deciding recon depth for host {host}.\n"
        "You NEVER send traffic yourself — you only name which recon-checklist "
        "stages deserve deeper coverage here and why. The orchestrator dispatches "
        "your chosen stages through the existing scope-gated tool runner.\n\n"
        f"CURRENT SURFACE STATE (deterministic truth):\n{digest}\n\n"
        f"WHAT MEMORY RECALLS (a stage that already ran with no new surface on a "
        f"prior run of this same target is a dead end, not worth repeating):\n"
        f"{_render_recall_hits(recall_hits)}\n\n"
        "Ground your choice in the recon-playbook skill's checklist sections. "
        "Return a single ```json``` object with this shape:\n"
        '{"stages": [{"tool": str, "host": str, "reason": str}]}\n'
        "Name only stages that are genuinely warranted by the current surface "
        "state (e.g. a port scan only if no WAF/CDN is present; a brute-force "
        "content-discovery pass only if the crawl surface is thin). Empty "
        "stages array if nothing further is warranted. Be concrete and short."
    )
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `python3 -m pytest agent/tests/test_recon_strategist.py -v`
Expected: PASS (7/7)

- [ ] **Step 5: Commit**

```bash
git add agent/recon_strategist.py agent/tests/test_recon_strategist.py
git commit -m "feat(recon): add ReconTheory dataclass + recon-strategist prompt body

Pure data-shape + prompt-text layer for the recon-strategist reasoning
mechanism (Part 3A) — no LLM wiring yet, that's Task 3. Mirrors
TargetTheory/reflect_body's from_reply + render idiom in strategist.py."
```

---

### Task 3: `ReconStrategist.suggest()` — the gated LLM call

**Files:**
- Modify: `agent/recon_strategist.py`
- Test: `agent/tests/test_recon_strategist.py`

**Interfaces:**
- Consumes: `agent.strategist.StrategistLedger` (constructed by the caller —
  this class takes a `ledger` instance, doesn't build its own, exactly like
  `Strategist.__init__`), `agent.strategist.state_digest` (reused, not
  duplicated), `agent.dispatch.run_agent` (as an injectable `run_agent_fn`
  default parameter, matching `Strategist.__init__`'s
  `run_agent_fn=_default_run_agent` pattern so tests can inject a fake).
- Produces: `ReconStrategist(provider=, in_scope=, ledger=, model=None,
  elog=None, run_agent_fn=..., recall_fn=..., thinking=None)` with a method
  `suggest(host, sd_state, *, trigger, lead_key, recall_hits=None) -> ReconTheory | None`.

- [ ] **Step 1: Write the failing tests**

Append to `agent/tests/test_recon_strategist.py`:

```python
from amaterasu.agent.strategist import StrategistLedger
from amaterasu.agent.recon_strategist import ReconStrategist


class _FakeProvider:
    pass


def _fake_run_agent_factory(reply_data):
    calls = []

    def _run_agent(role, body, in_scope, *, provider, model, thinking=None, tools_on=False):
        calls.append({"role": role, "body": body, "model": model, "tools_on": tools_on})
        return {"role": role, "raw": "...", "data": reply_data}
    _run_agent.calls = calls
    return _run_agent


def test_suggest_returns_theory_and_calls_recon_strategist_role():
    fake_run_agent = _fake_run_agent_factory({"stages": [{"tool": "naabu", "host": "a.x", "reason": "no WAF"}]})
    ledger = StrategistLedger(live_hosts=1)
    rs = ReconStrategist(provider=_FakeProvider(), in_scope=["a.x"], ledger=ledger,
                         run_agent_fn=fake_run_agent, recall_fn=lambda *a, **kw: [])
    theory = rs.suggest("a.x", {"surface": []}, trigger="post-triage", lead_key="a.x:recon")
    assert theory is not None
    assert theory.stages == [{"tool": "naabu", "host": "a.x", "reason": "no WAF"}]
    assert fake_run_agent.calls[0]["role"] == "recon_strategist"
    assert fake_run_agent.calls[0]["tools_on"] is False


def test_suggest_respects_ledger_budget():
    fake_run_agent = _fake_run_agent_factory({"stages": []})
    ledger = StrategistLedger(live_hosts=1)   # budget = max(1, ceil(1/3)) = 1
    rs = ReconStrategist(provider=_FakeProvider(), in_scope=["a.x"], ledger=ledger,
                         run_agent_fn=fake_run_agent, recall_fn=lambda *a, **kw: [])
    first = rs.suggest("a.x", {"surface": []}, trigger="post-triage", lead_key="a.x:recon-1")
    second = rs.suggest("a.x", {"surface": [1]}, trigger="post-triage", lead_key="a.x:recon-2")
    assert first is not None
    assert second is None   # budget exhausted after the first call
    assert len(fake_run_agent.calls) == 1


def test_suggest_returns_none_on_malformed_reply():
    fake_run_agent = _fake_run_agent_factory({"not_stages": "garbage"})
    ledger = StrategistLedger(live_hosts=5)
    rs = ReconStrategist(provider=_FakeProvider(), in_scope=["a.x"], ledger=ledger,
                         run_agent_fn=fake_run_agent, recall_fn=lambda *a, **kw: [])
    assert rs.suggest("a.x", {"surface": []}, trigger="post-triage", lead_key="a.x:recon") is None


def test_suggest_never_raises_on_run_agent_exception():
    def _boom(*a, **kw):
        raise RuntimeError("provider exploded")
    ledger = StrategistLedger(live_hosts=5)
    rs = ReconStrategist(provider=_FakeProvider(), in_scope=["a.x"], ledger=ledger,
                         run_agent_fn=_boom, recall_fn=lambda *a, **kw: [])
    assert rs.suggest("a.x", {"surface": []}, trigger="post-triage", lead_key="a.x:recon") is None
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_recon_strategist.py -v`
Expected: FAIL — `ImportError: cannot import name 'ReconStrategist'`

- [ ] **Step 3: Add `ReconStrategist` to `agent/recon_strategist.py`**

Append to the end of `agent/recon_strategist.py` (add these imports at the top of the file alongside the existing `from dataclasses import dataclass, field` line):

```python
import hashlib

from amaterasu.agent.config import MODEL_HEAVY
from amaterasu.agent.dispatch import run_agent as _default_run_agent
from amaterasu.agent.strategist import state_digest
```

Then append the class:

```python
class ReconStrategist:
    """Bounded reasoning call deciding recon-checklist depth per host (Part 3).
    Reuses StrategistLedger's gating as-is — budget/floor/dedup are generic,
    not hunt-specific. Fail-safe: any error -> None, recon continues at
    whatever deterministic depth already ran (spec: never load-bearing)."""

    def __init__(self, *, provider, in_scope, ledger, model=None, elog=None,
                 run_agent_fn=_default_run_agent, recall_fn=None, thinking=None):
        self.provider = provider
        self.in_scope = in_scope
        self.ledger = ledger
        self.model = model or MODEL_HEAVY
        self.elog = elog
        self._run_agent = run_agent_fn
        self._recall = recall_fn or (lambda *a, **kw: [])
        self._thinking = thinking

    def suggest(self, host, sd_state, *, trigger, lead_key, recall_hits=None):
        try:
            digest = state_digest(sd_state)
            state_hash = hashlib.sha256(digest.encode("utf-8")).hexdigest()
            if not self.ledger.should_reflect(
                    trigger=trigger, state_hash=state_hash, lead_key=lead_key):
                return None
            hits = recall_hits if recall_hits is not None else self._recall(
                f"{host} recon stages dead ends")
            res = self._run_agent(
                "recon_strategist", recon_strategist_body(host, digest, hits),
                self.in_scope, provider=self.provider, model=self.model,
                thinking=self._thinking, tools_on=False)
            theory = ReconTheory.from_reply(
                res.get("data") if isinstance(res, dict) else None)
            if theory is None:
                return None
            self.ledger.record(state_hash=state_hash, lead_key=lead_key)
            if self.elog is not None:
                try:
                    self.elog.emit("recon_theory", host=host, phase="triage",
                                   detail={"stage_count": len(theory.stages),
                                           "trigger": trigger})
                except Exception:
                    pass
            return theory
        except Exception as exc:
            print(f"recon_strategist: suggest failed ({exc}) — recon continues at deterministic depth")
            return None
```

Note: `state_digest` takes a blackboard-shaped `dict` with keys like
`confirmed`/`candidates`/`hypotheses`/`probe_memory`/`suspected` — the tests
above pass `{"surface": []}` / `{"surface": [1]}` as `sd_state`, which
`state_digest` handles fine (it uses `.get(...)` with defaults throughout, so
an unrelated-shaped dict just yields a mostly-empty digest string — this is
sufficient for these tests, which only check the ledger-gating and
reply-parsing behavior, not digest content).

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_recon_strategist.py -v`
Expected: PASS (12/12 total in the file)

- [ ] **Step 5: Run the full recon_strategist + config test files together, then a broader sanity pass**

Run: `python3 -m pytest agent/tests/test_recon_strategist.py agent/tests/test_config.py -v`
Expected: all PASS

Run: `python3 -m pytest agent/tests/test_strategist.py -q` (if this file exists — check with `ls agent/tests/test_strategist.py` first)
Expected: all PASS — confirms reusing `StrategistLedger`/`state_digest` as shared imports didn't disturb the existing Strategist's own tests.

- [ ] **Step 6: Commit**

```bash
git add agent/recon_strategist.py agent/tests/test_recon_strategist.py
git commit -m "feat(recon): add ReconStrategist.suggest() — gated recon-depth reasoning call

Bounded MODEL_HEAVY call deciding which recon-checklist stages deserve
deeper coverage per host, reusing StrategistLedger's gating and
strategist.py's state_digest as-is. Standalone and unwired — orchestrator
integration + the recon-playbook skill content merge are a separate,
later plan (Part 3B)."
```

---

### Task 4: `recon_strategist` persona file

**Files:**
- Create: `agent/roles/recon_strategist.md`
- Modify: none (this task does NOT re-run `plugin/assemble.py` — that
  regenerates the committed `agents/` directory from ALL 11 roles at once,
  and re-running it here would pull in any other uncommitted role changes on
  this branch. Re-assembling is Part 3B's job, done once when the whole
  feature is wired end-to-end.)

**Interfaces:**
- Produces: a role file that `personas.build_context("recon_strategist", ...)`
  will find and inject (Task 3's `ReconStrategist.suggest()` already calls
  `run_agent("recon_strategist", ...)`, which passes `role="recon_strategist"`
  into `build_context` — this task supplies the content `build_context` loads
  for that role name).

- [ ] **Step 1: Read an existing role file to match the frontmatter/section style**

Run: `cat agent/roles/triage.md` (already shown above in this conversation — matches: YAML frontmatter with `name`, `description`, `tools`, `model`, then a `# <Title>` heading and prose sections).

- [ ] **Step 2: Create `agent/roles/recon_strategist.md`**

```markdown
---
name: amaterasu-recon-strategist
description: Bounded reasoning call deciding which recon-checklist stages deserve deeper coverage on a host — grounded in the recon-playbook skill. Never sends traffic; only names stages for the orchestrator to dispatch through the existing scope-gated tool runner.
tools: Read
model: claude-sonnet-5
---

# Recon-Strategist

You are deciding recon DEPTH, not doing recon yourself. You receive the current
deterministic surface state for one host (what's been found so far: hosts,
endpoints, tech signals) and what memory recalls about this target from prior
runs. Your job is to decide which recon-checklist stages — beyond the cheap
baseline that always runs (passive subdomain enum, tech-detect, crawl, vuln
baseline) — are actually warranted here, and why.

## Mindset
- You NEVER send traffic. You only name stages; the orchestrator dispatches
  them through the same scope-gated tool runner every deterministic recon
  stage already uses.
- Ground every choice in a concrete signal from the surface state you were
  given — not a generic "run everything" list. A port scan is warranted when
  no WAF/CDN sits in front of the host; a brute-force content-discovery pass
  is warranted when the crawl/JS-mining surface is thin; a subdomain
  brute-force pass is warranted on a wildcard zone with few passive hits.
- If memory recalls that a stage already ran on this same target with zero
  new surface, do NOT re-suggest it — that is a documented dead end.
- Use `rag_search` (via the recon-playbook skill already loaded into your
  context) to ground WHICH checklist section applies to the signal you see —
  cite the section's reasoning, don't invent a new methodology.

## Output
Return a single fenced ```json``` object:

```json
{"stages": [
  {"tool": "naabu", "host": "a.example.com", "reason": "no WAF/CDN header seen; port scan for non-web services warranted"}
]}
```

- `tool` MUST be a name already registered in the arsenal tool catalog (e.g.
  `amass`, `assetfinder`, `findomain`, `shuffledns`, `dnsx`, `naabu`,
  `gowitness`, `waybackurls`, `gobuster`, `dirsearch`, `arjun`) — never invent
  a tool name.
- Empty `stages: []` if the deterministic baseline already covers this host
  adequately. A short, justified list beats a long generic one.
```

- [ ] **Step 3: Verify the file is well-formed and discoverable**

Run: `python3 -c "
import yaml
text = open('agent/roles/recon_strategist.md').read()
fm = text.split('---')[1]
data = yaml.safe_load(fm)
assert data['name'] == 'amaterasu-recon-strategist'
assert 'description' in data
print('OK', data['name'])
"`
Expected output: `OK amaterasu-recon-strategist`

- [ ] **Step 4: Commit**

```bash
git add agent/roles/recon_strategist.md
git commit -m "feat(recon): add recon_strategist persona role file

Source role for ReconStrategist.suggest()'s run_agent(\"recon_strategist\", ...)
call. Not yet assembled into the installable plugin agents/ dir or wired
into the orchestrator — both are Part 3B."
```

---

## Final verification (run once, after Task 4)

- [ ] Run the full agent suite to confirm no regression from the new module/config/role file:

Run: `python3 -m pytest agent/tests -q`
Expected: all PASS (same count as the pre-existing baseline plus the ~14 new
tests from Tasks 1-3; no new failures beyond whatever was already known and
unrelated at the start of this plan — if you see a failure, check whether it
pre-exists on the base commit before treating it as caused by this plan).
