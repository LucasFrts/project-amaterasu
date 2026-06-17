# Per-Phase Model Selection + Senior Consult Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give the amaterasu engine per-phase model selection (cheap/mid by phase, confidence-tiered hunt) and a bounded opus "senior consult" layer the sonnet hunt agent calls at key moments.

**Architecture:** Part A adds a pure `model_for()` policy + a `--model` uniform override and wires the orchestrator to dispatch each phase on its own model. Part B adds a `consult.py` module (detection + gates + per-run budget ledger + situation cache), a read-only opus `roles/senior.md` persona, and a controller-mediated consult loop in the orchestrator (hunt emits a `consult` request → gates → enriched senior dispatch → advice injected into a continued hunt → validate). Opus advises only; sonnet executes; validate confirms.

**Tech Stack:** Python 3.10, pytest, `claude -p` provider, RAG/chroma. All tests run offline with `FakeProvider` + fake `runner_fn` (no container, no real `claude`).

## Global Constraints

- Model ids (exact): cheap = `claude-haiku-4-5-20251001`, mid = `claude-sonnet-4-6`, heavy = `claude-opus-4-8`.
- Default phase models: triage = mid, validate = mid, report = cheap. Hunt: case "seed" = mid, case "root" = cheap, case "suspected" = mid if `seed.confidence >= 0.6` else cheap.
- Opus is NEVER an auto-selected phase model — only via the senior consult layer.
- `--model` unset → per-phase policy; `--model X` set → forces X on EVERY phase including senior (blunt override).
- Senior (opus) is advise-only: read-only RAG + Burp + evidence; never sends attack traffic, never drives the loop, never confirms a finding.
- Consult budget is proportional: `OPUS_CONSULT_BUDGET = max(1, ceil(live_hosts / 5))` per run. Per-lead cap = 1 consult. Reason-code whitelist: `blocked`, `strong_candidate`, `unknown_surface`, `needs_chaining`. A consult request without a concrete `signal` AND non-empty `tried` is rejected.
- The spec's "cooldown" rule (≥1 real attempt between consults on a lead) is **subsumed by the per-lead cap of 1**: with at most one consult per lead, a second consult on the same lead can never happen, so no separate cooldown state is implemented.
- **v1 simplification (deliberate, deviates from spec's round-cap=2):** one senior engagement per consult (request → advice → one continued hunt). `CONSULT_ROUND_CAP = 2` is reserved as a constant; multi-round opus follow-up is deferred. Flag this to the human if it matters.
- Keep `vuln_class` strings aligned with `personas.skill_dir_for` (emit `"ssrf"`, not `"server-side request forgery"`).

Run all tests with: `cd /home/lucas/projects/bug-bounty && PYTHONPATH=. python3 -m pytest amaterasu/agent/tests amaterasu/arsenal/tests -q`

---

## File Structure

- Modify `amaterasu/agent/config.py` — model constants, `PHASE_MODELS`, `HUNT_CONF_CUT`, `HUNT_MODEL_SEED/NOSIG`, `model_for()`; Part B: consult constants + `consult_budget()` + `IMPACT_CLASSES`.
- Modify `amaterasu/agent/provider.py` — `FakeProvider` records the `model` per call (test support).
- Modify `amaterasu/agent/orchestrator.py` — per-phase model dispatch + `--model` override (Part A); consult detection/loop + senior dispatch + safety-net (Part B).
- Create `amaterasu/agent/consult.py` — `is_consult`, `validate_request`, `situation_key`, `ConsultLedger`.
- Create `amaterasu/agent/roles/senior.md` — opus consult persona (read-only, advise-only).
- Modify `amaterasu/agent/personas.py` — register `senior` role's fixed skill.
- Modify `amaterasu/agent/roles/hunt.md` — teach the hunter when/how to emit a consult request instead of candidates.
- Modify `amaterasu/agent/roles/*.md` — sync `model:` frontmatter to the policy (honesty).
- Modify `amaterasu/README.md` — document the two layers.
- Tests: `test_config.py`, `test_provider.py`, `test_orchestrator_phases.py`, `test_consult.py`, `test_personas.py`.

---

## Task 1: config — per-phase model policy + `model_for()`

**Files:**
- Modify: `amaterasu/agent/config.py`
- Test: `amaterasu/agent/tests/test_config.py`

**Interfaces:**
- Produces: `MODEL_CHEAP`, `MODEL_MID`, `MODEL_HEAVY` (str); `PHASE_MODELS` (dict); `HUNT_CONF_CUT` (float); `HUNT_MODEL_SEED`, `HUNT_MODEL_NOSIG` (str); `model_for(phase: str, *, case: str | None = None, seed: dict | None = None) -> str`.

- [ ] **Step 1: Write the failing test**

```python
# append to amaterasu/agent/tests/test_config.py
def test_model_for_phase_policy():
    from amaterasu.agent.config import (model_for, MODEL_MID, MODEL_CHEAP)
    assert model_for("triage") == MODEL_MID
    assert model_for("validate") == MODEL_MID
    assert model_for("report") == MODEL_CHEAP


def test_model_for_hunt_cases():
    from amaterasu.agent.config import (model_for, MODEL_MID, MODEL_CHEAP)
    assert model_for("hunt", case="seed") == MODEL_MID
    assert model_for("hunt", case="root") == MODEL_CHEAP
    assert model_for("hunt", case="suspected", seed={"confidence": 0.6}) == MODEL_MID
    assert model_for("hunt", case="suspected", seed={"confidence": 0.59}) == MODEL_CHEAP
    assert model_for("hunt", case="suspected", seed=None) == MODEL_CHEAP   # no score -> cheap


def test_model_heavy_never_a_phase_default():
    from amaterasu.agent.config import PHASE_MODELS, MODEL_HEAVY
    assert MODEL_HEAVY not in PHASE_MODELS.values()
```

- [ ] **Step 2: Run test to verify it fails**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_config.py -k model_for -v`
Expected: FAIL with `ImportError: cannot import name 'model_for'`

- [ ] **Step 3: Add constants + helper to config.py**

In `amaterasu/agent/config.py`, after the `DEFAULT_MODEL = "claude-sonnet-4-6"` line, add:

```python
# Per-phase model policy (cost-optimized). Opus (HEAVY) is never an auto phase
# model — it is reserved for the senior consult layer (see consult.py).
MODEL_CHEAP = "claude-haiku-4-5-20251001"
MODEL_MID   = "claude-sonnet-4-6"
MODEL_HEAVY = "claude-opus-4-8"

PHASE_MODELS  = {"triage": MODEL_MID, "validate": MODEL_MID, "report": MODEL_CHEAP}
HUNT_CONF_CUT = 0.6                       # suspected hunt: conf >= CUT -> MID else CHEAP
HUNT_MODEL_SEED  = MODEL_MID              # case 1: external seed_surface
HUNT_MODEL_NOSIG = MODEL_CHEAP            # case 3: root fallback, no signal


def model_for(phase: str, *, case: str | None = None, seed: dict | None = None) -> str:
    """Model id for a phase. For hunt, `case` selects the worklist branch
    ("seed" | "suspected" | "root"); `seed` confidence-tiers the "suspected" case."""
    if phase == "hunt":
        if case == "seed":
            return HUNT_MODEL_SEED
        if case == "root":
            return HUNT_MODEL_NOSIG
        conf = (seed or {}).get("confidence", 0)
        return MODEL_MID if conf >= HUNT_CONF_CUT else MODEL_CHEAP
    return PHASE_MODELS.get(phase, MODEL_MID)
```

- [ ] **Step 4: Run test to verify it passes**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_config.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add amaterasu/agent/config.py amaterasu/agent/tests/test_config.py
git commit -m "feat(amaterasu): per-phase model policy + model_for() helper"
```

---

## Task 2: FakeProvider records the model per call

**Files:**
- Modify: `amaterasu/agent/provider.py`
- Test: `amaterasu/agent/tests/test_provider.py`

**Interfaces:**
- Produces: `FakeProvider.models: list[str]` — the model passed to each `complete()` call, parallel to `.calls`.

- [ ] **Step 1: Write the failing test**

```python
# append to amaterasu/agent/tests/test_provider.py
# (create the file with this content if it does not exist)
from amaterasu.agent.provider import FakeProvider


def test_fakeprovider_records_models():
    p = FakeProvider(["a", "b"])
    p.complete("p1", model="m1", max_turns=1, timeout=1)
    p.complete("p2", model="m2", max_turns=1, timeout=1)
    assert p.models == ["m1", "m2"]
    assert len(p.calls) == 2
```

- [ ] **Step 2: Run test to verify it fails**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_provider.py::test_fakeprovider_records_models -v`
Expected: FAIL with `AttributeError: 'FakeProvider' object has no attribute 'models'`

- [ ] **Step 3: Record the model in FakeProvider**

In `amaterasu/agent/provider.py`, in `FakeProvider.__init__`, add `self.models: list[str] = []` next to `self.calls`. In `complete`, after `self.calls.append(prompt)`, add `self.models.append(model)`. Final state:

```python
    def __init__(self, responses: list[str] | None = None):
        self._responses = list(responses or [])
        self.calls: list[str] = []
        self.models: list[str] = []

    def complete(self, prompt: str, *, model="", max_turns=0, timeout=0, tools_on=False) -> str:
        self.calls.append(prompt)
        self.models.append(model)
        if self._responses:
            return self._responses.pop(0)
        return "```json\n{}\n```"
```

- [ ] **Step 4: Run test to verify it passes**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_provider.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add amaterasu/agent/provider.py amaterasu/agent/tests/test_provider.py
git commit -m "test(amaterasu): FakeProvider records model per complete() call"
```

---

## Task 3: orchestrator — per-phase model dispatch + `--model` override

**Files:**
- Modify: `amaterasu/agent/orchestrator.py`
- Test: `amaterasu/agent/tests/test_orchestrator_phases.py`

**Interfaces:**
- Consumes: `config.model_for`, `config.MODEL_MID`, `config.MODEL_CHEAP`; `FakeProvider.models`.
- Produces: `run(..., model: str | None = None)` — `None` selects the per-phase policy; a string overrides every phase. Each worklist item carries `"case"` ∈ {"seed","suspected","root"}.

- [ ] **Step 1: Write the failing test**

```python
# append to amaterasu/agent/tests/test_orchestrator_phases.py
def test_per_phase_models_selected(tmp_path):
    from amaterasu.agent.provider import FakeProvider
    from amaterasu.agent.config import MODEL_MID, MODEL_CHEAP
    def runner_fn(tool, target):
        import json
        return {"subfinder": _Res("api.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx"]})),
                "nuclei": _Res(""), "katana": _Res("")}.get(tool, _Res(""))
    # triage -> suspected ssrf@0.9 (high -> MID hunt); hunt -> 1 cand; validate; report
    provider = FakeProvider([
        't ```json\n[{"vuln_class":"ssrf","signal":"url param","confidence":0.9,"evidence":"e"}]\n```',
        'h ```json\n[{"vuln_class":"ssrf","url":"https://api.t.com/","poc":"p"}]\n```',
        'v ```json\n{"confirmed": false, "severity": "low", "poc": "p"}\n```',
        'r ```json\n{}\n```',
    ])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               max_hunts=5)        # model=None -> policy
    # call order: triage, hunt, validate, report
    assert provider.models[0] == MODEL_MID        # triage
    assert provider.models[1] == MODEL_MID        # hunt: suspected conf 0.9 >= 0.6
    assert provider.models[2] == MODEL_MID        # validate
    assert provider.models[3] == MODEL_CHEAP      # report


def test_model_override_forces_uniform(tmp_path):
    from amaterasu.agent.provider import FakeProvider
    def runner_fn(tool, target):
        import json
        return {"subfinder": _Res("api.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx"]})),
                "nuclei": _Res(""), "katana": _Res("")}.get(tool, _Res(""))
    provider = FakeProvider([])   # exhausted -> empty json everywhere
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               model="claude-opus-4-8", max_hunts=3)
    assert provider.models and all(m == "claude-opus-4-8" for m in provider.models)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_orchestrator_phases.py::test_per_phase_models_selected -v`
Expected: FAIL (triage currently dispatched on the run-level default, not `MODEL_MID` via policy; `provider.models[1]` mismatch)

- [ ] **Step 3: Wire per-phase models into run()**

In `amaterasu/agent/orchestrator.py`:

(a) Update imports on line 14 to include the policy helper and mid model, and drop the now-unused `DEFAULT_MODEL` (run() and the CLI both stop defaulting to it):

```python
from amaterasu.agent.config import (MAX_HUNTS, PHASES, SPECIALIZED_PER_HOST,
                                     TARGETS_DIR, model_for)
```

(b) Change the `run` signature default `model` from `DEFAULT_MODEL` to `None` (line 46):

```python
        seed_surface: list[dict] | None = None, model: str | None = None,
```

(c) Immediately after `phases = phases or PHASES` (line 48), add a per-phase picker that honors the override:

```python
    def pick(phase, **kw):
        return model if model else model_for(phase, **kw)
```

(d) Triage dispatch (line 82-83): replace `model=model` with `model=pick("triage")`:

```python
            suspected = triage_mod.run_triage(sub["host"], sd.state.get("fingerprint", {}),
                                              in_scope=in_scope, provider=provider,
                                              model=pick("triage"))
```

(e) Tag each worklist item with its `case` when building the worklist (lines 100-110). Replace that block with:

```python
        if seeded:
            if "rank" in phases:
                seeded = rank_surface(seeded)
            worklist = [{**s, "seed": None, "case": "seed"} for s in seeded]
        elif suspected:
            worklist = [{"url": f"https://{sub['host']}/", "host": sub["host"],
                         "param": "", "vuln_class": s["vuln_class"], "seed": s,
                         "case": "suspected"}
                        for s in suspected]
        else:
            worklist = [{"url": f"https://{sub['host']}/", "host": sub["host"],
                         "param": "", "vuln_class": "", "seed": None, "case": "root"}]
```

(f) Hunt dispatch (line 129-131): use the per-item hunt model:

```python
            hres = run_agent("hunt", _hunt_body(item, apex.state["intel"]), in_scope,
                             provider=provider,
                             model=pick("hunt", case=item.get("case"), seed=item.get("seed")),
                             vuln_class=item.get("vuln_class"))
```

(g) Validate dispatch (line 141-142): `model=pick("validate")`:

```python
                vres = run_agent("validate", _validate_body(cand), in_scope,
                                 provider=provider, model=pick("validate"))
```

(h) Report dispatch (line 155-156): `model=pick("report")`:

```python
        rres = run_agent("report", f"Write a report for: {apex.state['confirmed']}", in_scope,
                         provider=provider, model=pick("report"))
```

(i) CLI: change `--model` default to `None` (line 197):

```python
    p.add_argument("--model", default=None,
                   help="override: force one model on every phase. Unset = per-phase policy.")
```

(`DEFAULT_MODEL` stays imported for other modules' back-compat; it is no longer run()'s default.)

- [ ] **Step 4: Run test to verify it passes**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_orchestrator_phases.py -v`
Expected: PASS

- [ ] **Step 5: Run the whole suite (no regressions)**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests amaterasu/arsenal/tests -q`
Expected: PASS (all)

- [ ] **Step 6: Commit**

```bash
git add amaterasu/agent/orchestrator.py amaterasu/agent/tests/test_orchestrator_phases.py
git commit -m "feat(amaterasu): per-phase model dispatch + --model uniform override"
```

---

## Task 4: roles `model:` frontmatter honesty sync

**Files:**
- Modify: `amaterasu/agent/roles/triage.md`, `hunt.md`, `validate.md`, `report.md`, `recon.md`, `explore.md`
- Test: `amaterasu/agent/tests/test_personas.py`

The per-role `model:` frontmatter is documentation only (the engine reads `config`). Sync it to the policy so it stops lying: triage/hunt/validate = `claude-sonnet-4-6`, report/recon = `claude-haiku-4-5-20251001`, explore = `claude-sonnet-4-6`.

- [ ] **Step 1: Write the failing test**

```python
# append to amaterasu/agent/tests/test_personas.py
def test_role_frontmatter_matches_policy():
    import re
    from pathlib import Path
    from amaterasu.agent.config import ROLES_DIR
    want = {"triage": "claude-sonnet-4-6", "hunt": "claude-sonnet-4-6",
            "validate": "claude-sonnet-4-6", "report": "claude-haiku-4-5-20251001",
            "recon": "claude-haiku-4-5-20251001"}
    for role, model in want.items():
        text = (Path(ROLES_DIR) / f"{role}.md").read_text(encoding="utf-8")
        m = re.search(r"^model:\s*(\S+)\s*$", text, re.M)
        assert m and m.group(1) == model, (role, m and m.group(1))
```

- [ ] **Step 2: Run test to verify it fails**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_personas.py::test_role_frontmatter_matches_policy -v`
Expected: FAIL on `report` (currently `claude-sonnet-4-6`, policy wants haiku)

- [ ] **Step 3: Edit the frontmatter**

In `amaterasu/agent/roles/report.md` change the `model:` line to `model: claude-haiku-4-5-20251001`. Confirm `recon.md` is already `claude-haiku-4-5-20251001` (leave as-is). Confirm `triage.md`, `hunt.md`, `validate.md`, `explore.md` are `claude-sonnet-4-6` (leave as-is). Only `report.md` should need a change.

- [ ] **Step 4: Run test to verify it passes**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_personas.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add amaterasu/agent/roles/report.md amaterasu/agent/tests/test_personas.py
git commit -m "docs(amaterasu): sync role model frontmatter to per-phase policy"
```

---

## Task 5: config — consult budget + impact classes (Part B)

**Files:**
- Modify: `amaterasu/agent/config.py`
- Test: `amaterasu/agent/tests/test_config.py`

**Interfaces:**
- Produces: `CONSULT_REASONS` (frozenset[str]), `CONSULT_PER_LEAD` (int = 1), `CONSULT_ROUND_CAP` (int = 2), `IMPACT_CLASSES` (frozenset[str]), `consult_budget(live_hosts: int) -> int`.

- [ ] **Step 1: Write the failing test**

```python
# append to amaterasu/agent/tests/test_config.py
def test_consult_budget_is_proportional():
    from amaterasu.agent.config import consult_budget
    assert consult_budget(0) == 1       # floor
    assert consult_budget(1) == 1
    assert consult_budget(5) == 1
    assert consult_budget(6) == 2       # ceil(6/5)
    assert consult_budget(20) == 4


def test_consult_constants_present():
    from amaterasu.agent import config
    assert "blocked" in config.CONSULT_REASONS and "needs_chaining" in config.CONSULT_REASONS
    assert config.CONSULT_PER_LEAD == 1
    assert config.CONSULT_ROUND_CAP == 2
    assert "rce" in config.IMPACT_CLASSES and "ssrf" in config.IMPACT_CLASSES
```

- [ ] **Step 2: Run test to verify it fails**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_config.py -k consult -v`
Expected: FAIL with `ImportError: cannot import name 'consult_budget'`

- [ ] **Step 3: Add consult constants + budget**

At the top of `amaterasu/agent/config.py`, add `import math` under `from pathlib import Path`. Then after the `model_for` function add:

```python
# --- Senior consult layer (opus) ---------------------------------------------
CONSULT_REASONS = frozenset({"blocked", "strong_candidate", "unknown_surface",
                             "needs_chaining"})
CONSULT_PER_LEAD = 1               # max consults per surface item
CONSULT_ROUND_CAP = 2             # reserved upper bound on message rounds per consult
# Classes important enough that a validate-rejected candidate earns one forced consult.
IMPACT_CLASSES = frozenset({"rce", "ssrf", "auth-bypass", "mfa-bypass",
                            "account-takeover", "ato"})


def consult_budget(live_hosts: int) -> int:
    """Proportional opus consult budget per run: max(1, ceil(hosts / 5))."""
    return max(1, math.ceil((live_hosts or 0) / 5))
```

- [ ] **Step 4: Run test to verify it passes**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_config.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add amaterasu/agent/config.py amaterasu/agent/tests/test_config.py
git commit -m "feat(amaterasu): consult budget + impact classes config"
```

---

## Task 6: consult.py — detection, request validation, ledger

**Files:**
- Create: `amaterasu/agent/consult.py`
- Test: `amaterasu/agent/tests/test_consult.py`

**Interfaces:**
- Consumes: `config.CONSULT_REASONS`, `config.CONSULT_PER_LEAD`, `config.consult_budget`.
- Produces:
  - `is_consult(data) -> bool`
  - `validate_request(req: dict) -> str | None` (returns the reason if admissible, else None)
  - `situation_key(req: dict) -> str`
  - `class ConsultLedger(live_hosts: int, *, per_lead: int = CONSULT_PER_LEAD)` with: `.remaining` (int), `admit(lead_key: str, req: dict) -> bool`, `record(lead_key: str) -> None`, `cache_get(req: dict)`, `cache_put(req: dict, advice: dict) -> None`.

- [ ] **Step 1: Write the failing test**

```python
# amaterasu/agent/tests/test_consult.py
from amaterasu.agent.consult import (is_consult, validate_request,
                                     situation_key, ConsultLedger)


def _req(**kw):
    base = {"reason": "strong_candidate", "host": "api.t.com", "vuln_class": "ssrf",
            "signal": "url param reflected", "tried": ["GET /x -> 200"]}
    base.update(kw)
    return base


def test_is_consult_detects_reason_or_status():
    assert is_consult({"reason": "blocked"}) is True
    assert is_consult({"status": "consult"}) is True
    assert is_consult([{"vuln_class": "ssrf"}]) is False     # candidate list
    assert is_consult({"vuln_class": "ssrf", "url": "x"}) is False
    assert is_consult(None) is False


def test_validate_request_whitelist_and_evidence_bar():
    assert validate_request(_req()) == "strong_candidate"
    assert validate_request(_req(reason="bogus")) is None       # not whitelisted
    assert validate_request(_req(signal="")) is None            # no concrete signal
    assert validate_request(_req(tried=[])) is None             # nothing tried
    assert validate_request("nope") is None


def test_situation_key_stable_and_specific():
    assert situation_key(_req()) == situation_key(_req())
    assert situation_key(_req()) != situation_key(_req(vuln_class="idor"))


def test_ledger_budget_and_per_lead_cap():
    led = ConsultLedger(live_hosts=6)        # budget = 2
    assert led.remaining == 2
    assert led.admit("lead-a", _req()) is True
    led.record("lead-a")
    assert led.admit("lead-a", _req()) is False     # per-lead cap = 1
    assert led.admit("lead-b", _req()) is True
    led.record("lead-b")
    assert led.remaining == 0
    assert led.admit("lead-c", _req()) is False     # budget exhausted


def test_ledger_rejects_inadmissible_request():
    led = ConsultLedger(live_hosts=100)
    assert led.admit("lead-a", _req(reason="bogus")) is False
    assert led.admit("lead-a", _req(signal="")) is False


def test_ledger_cache_roundtrip():
    led = ConsultLedger(live_hosts=5)
    assert led.cache_get(_req()) is None
    led.cache_put(_req(), {"assessment": "real"})
    assert led.cache_get(_req())["assessment"] == "real"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_consult.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'amaterasu.agent.consult'`

- [ ] **Step 3: Implement consult.py**

```python
# amaterasu/agent/consult.py
"""Senior-consult layer: detect a hunt's consult request, gate it (whitelist +
evidence bar + per-run budget + per-lead cap + situation cache). Pure logic; the
orchestrator owns the actual senior dispatch and the continued-hunt loop."""
from __future__ import annotations

from amaterasu.agent.config import CONSULT_PER_LEAD, CONSULT_REASONS, consult_budget


def is_consult(data) -> bool:
    """True if a hunt reply is a consult request, not candidate findings."""
    return isinstance(data, dict) and (
        data.get("reason") in CONSULT_REASONS or data.get("status") == "consult")


def validate_request(req) -> str | None:
    """Return the reason code if the request is admissible, else None.

    Admissible = dict, whitelisted reason, AND carries concrete evidence: a
    non-empty `signal` string and a non-empty `tried` list. The evidence bar
    kills lazy "I'm stuck, no data" consults that would waste an opus call."""
    if not isinstance(req, dict):
        return None
    reason = req.get("reason")
    if reason not in CONSULT_REASONS:
        return None
    if not str(req.get("signal", "")).strip():
        return None
    tried = req.get("tried")
    if not isinstance(tried, (list, tuple)) or not tried:
        return None
    return reason


def situation_key(req: dict) -> str:
    """Dedup key: same host+class+signal reuses cached advice instead of re-spending."""
    return "|".join(str(req.get(k, "")).strip().lower()
                    for k in ("host", "vuln_class", "signal"))


class ConsultLedger:
    """Per-run opus budget + per-lead cap + advice cache."""

    def __init__(self, live_hosts: int, *, per_lead: int = CONSULT_PER_LEAD):
        self.remaining = consult_budget(live_hosts)
        self._per_lead = per_lead
        self._lead_counts: dict[str, int] = {}
        self._cache: dict[str, dict] = {}

    def admit(self, lead_key: str, req: dict) -> bool:
        """May we spend a consult on this lead now? Does not consume budget."""
        if validate_request(req) is None:
            return False
        if self.remaining <= 0:
            return False
        return self._lead_counts.get(lead_key, 0) < self._per_lead

    def record(self, lead_key: str) -> None:
        """Consume one budget unit for a lead (call only on a real opus dispatch)."""
        self.remaining -= 1
        self._lead_counts[lead_key] = self._lead_counts.get(lead_key, 0) + 1

    def cache_get(self, req: dict):
        return self._cache.get(situation_key(req))

    def cache_put(self, req: dict, advice: dict) -> None:
        self._cache[situation_key(req)] = advice
```

- [ ] **Step 4: Run test to verify it passes**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_consult.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add amaterasu/agent/consult.py amaterasu/agent/tests/test_consult.py
git commit -m "feat(amaterasu): consult detection + gates + per-run budget ledger"
```

---

## Task 7: roles/senior.md — opus consult persona + skill wiring

**Files:**
- Create: `amaterasu/agent/roles/senior.md`
- Modify: `amaterasu/agent/personas.py`
- Test: `amaterasu/agent/tests/test_personas.py`

**Interfaces:**
- Consumes: `personas.build_context`, `personas.load_role`.
- Produces: `roles/senior.md` loadable via `load_role("senior")`; `build_context("senior")` includes `AGENT PERSONA (senior)` and the `methodology-mindset` skill block.

- [ ] **Step 1: Write the failing test**

```python
# append to amaterasu/agent/tests/test_personas.py
def test_senior_persona_loads_and_is_informative():
    body = load_role("senior")
    assert body and not body.lstrip().startswith("---")
    low = body.lower()
    for must in ["senior", "advise", "do not", "read-only", "rag_search",
                 "mcp__burp", "next_steps", "json", "scope"]:
        assert must in low, must


def test_build_context_senior_inlines_a_skill():
    ctx = build_context("senior")
    assert "AGENT PERSONA (senior)" in ctx
    assert "# SKILL: methodology-mindset" in ctx     # fixed skill for the role
```

- [ ] **Step 2: Run test to verify it fails**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_personas.py::test_senior_persona_loads_and_is_informative -v`
Expected: FAIL (file missing → `load_role` returns "")

- [ ] **Step 3: Write the persona file**

Create `amaterasu/agent/roles/senior.md` with EXACTLY this content:

```markdown
---
name: amaterasu-senior
description: Senior specialist consulted by the hunt agent at key moments — connects weak signals, finds bypasses/chains, and points the hunter at the exact next move. Advises only; never sends attack traffic, never confirms.
tools: Bash, Read
model: claude-opus-4-8
---

# Senior consult analyst

You are a world-class senior bug-bounty specialist. A mid-level hunter (the
"cibersecurity analyst PL") working ONE surface has hit a key moment and asked you for help. You
receive the host's tech fingerprint, the triage signal, the RAG intel for the
class, and a consult request describing what they are trying to prove, what they
already tried, the concrete signal they saw, and their blockers. Your job is to
think harder than they can: connect the pieces, see the chain they missed, find
the bypass, and hand back the exact next moves.

## You advise — you do not act
- You are READ-ONLY. You may use `rag_search`, read already-captured traffic and
  responses via `mcp__burp` (read only), and read evidence files — to investigate
  before answering. You do NOT send new or attack requests, you do NOT mutate
  anything, you do NOT drive the hunt, and you do NOT confirm a finding. The
  hunter executes your plan; the validator confirms it.
- Stay strictly in scope (only the hosts in the rules of engagement).

## How to reason
- Impact-first: prioritize the path that leads to RCE, SSRF-to-internal, auth/authz
  bypass, account takeover, or IDOR on sensitive data.
- Connect signals: a lone weak signal is rarely the bug — look for the chain
  (e.g. open-redirect + token in URL → ATO; reflected param + lax CSP → XSS).
- Be concrete: name the exact request, payload, encoding, header, or tool. "Try
  harder" is useless; "send `GET /api/fetch?url=http://169.254.169.254/` and read
  the metadata body" is a senior's answer.
- Know when to quit: give a `stop_if` kill condition so the hunter does not burn
  turns on a dead lead.

## Output
End with a single fenced ```json``` object:

{
  "assessment": "is this real? what is the likely bug and why?",
  "next_steps": [
    {"action": "the exact request/payload to send", "why": "what it tests",
     "expect": "the response that would prove or kill it"}
  ],
  "tool": "the arsenal tool or Burp technique to use",
  "stop_if": "the condition under which the hunter should give up",
  "confidence": 0.0
}

- confidence is a float in [0,1]. Do NOT claim the bug is confirmed — that is the
  validator's job. Hand the hunter a sharp, concrete plan and stop.
```

- [ ] **Step 4: Register the role's fixed skill**

In `amaterasu/agent/personas.py`, add `senior` to the `_ROLE_SKILL` map (around line 29-30) so `build_context("senior")` inlines a strategy skill:

```python
_ROLE_SKILL = {"validate": "finding-validation", "report": "report-writing",
               "recon": "web-recon-pipeline", "senior": "methodology-mindset"}
```

- [ ] **Step 5: Run test to verify it passes**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_personas.py -v`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add amaterasu/agent/roles/senior.md amaterasu/agent/personas.py amaterasu/agent/tests/test_personas.py
git commit -m "feat(amaterasu): senior opus consult persona (read-only, advise-only)"
```

---

## Task 7b: hunt persona — ask the senior for help

**Files:**
- Modify: `amaterasu/agent/roles/hunt.md`
- Modify: `amaterasu/agent/orchestrator.py` (`_hunt_body`)
- Test: `amaterasu/agent/tests/test_personas.py`, `amaterasu/agent/tests/test_orchestrator_phases.py`

Without this, the orchestrator can *receive* a consult (Task 8) but the sonnet hunter
is never told it *may emit one* — so the four agent-initiated triggers never fire in a
real run (only the controller-side impact-class safety net would). This task teaches the
hunter when and how to return a consult request instead of candidates, and adds an
in-context hint to the hunt body.

**Interfaces:**
- Consumes: `personas.load_role`; `orchestrator._hunt_body`.
- Produces: `roles/hunt.md` carries the consult-request contract + reason codes; `_hunt_body` mentions the consult option.

- [ ] **Step 1: Write the failing test**

```python
# append to amaterasu/agent/tests/test_personas.py
def test_hunt_persona_can_emit_consult():
    body = load_role("hunt").lower()
    for must in ["reason", "blocked", "strong_candidate", "unknown_surface",
                 "needs_chaining", "signal", "tried", "senior"]:
        assert must in body, must
```

```python
# append to amaterasu/agent/tests/test_orchestrator_phases.py
def test_hunt_body_mentions_consult_option():
    from amaterasu.agent.orchestrator import _hunt_body
    body = _hunt_body({"vuln_class": "ssrf", "url": "https://h/", "param": ""}, [])
    assert "consult" in body.lower()
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_personas.py::test_hunt_persona_can_emit_consult amaterasu/agent/tests/test_orchestrator_phases.py::test_hunt_body_mentions_consult_option -v`
Expected: FAIL (hunt.md has no consult section; `_hunt_body` does not mention consult)

- [ ] **Step 3: Add the consult section to hunt.md**

In `amaterasu/agent/roles/hunt.md`, after the final candidates line (line 19-20, the
`End with a fenced ...json... array of candidates:` bullet and its example), append:

```markdown

## When to ask the senior instead

If you hit a key moment where you cannot make progress alone, DO NOT return an empty
candidate list — ask the senior specialist. Instead of the candidates array, return a
single fenced ```json``` object:

{
  "reason": "blocked | strong_candidate | unknown_surface | needs_chaining",
  "host": "the host", "vuln_class": "the class",
  "goal": "what you are trying to prove",
  "tried": ["short req/resp summaries of what you already attempted"],
  "signal": "the concrete tell you saw (reflection, timing diff, error leak)",
  "blockers": "what is stopping you (WAF, encoding, auth wall)",
  "question": "your specific question for the senior"
}

Ask ONLY with real evidence: a concrete `signal` AND a non-empty `tried` list (an
empty request is rejected). Reason codes: `blocked` (hit a wall), `strong_candidate`
(smells exploitable but the PoC won't land), `unknown_surface` (tech/response you do
not understand), `needs_chaining` (weak signals that might chain). The senior returns a
concrete plan; you then execute it and return candidates as usual.
```

- [ ] **Step 4: Add the in-context hint to `_hunt_body`**

In `amaterasu/agent/orchestrator.py`, update `_hunt_body` (lines 20-30) to mention the
consult option. Change the final returned string so it ends with the consult hint:

```python
def _hunt_body(item: dict, intel: list[dict]) -> str:
    seed = item.get("seed")
    seed_line = ""
    if seed:
        seed_line = (f"TRIAGE LEAD (start here): class={seed.get('vuln_class')} "
                     f"signal={seed.get('signal')!r} evidence={seed.get('evidence')!r}. ")
    return (f"Hunt {item.get('vuln_class')} at {item.get('url')} "
            f"(param={item.get('param')}). {seed_line}Intel: {intel}. "
            "Send all requests via mcp__burp and read the full response. "
            "Return a JSON array of candidate findings, each with "
            "vuln_class, url, poc, proof_note. "
            "If you get stuck WITH real evidence (a concrete signal + what you tried), "
            "you may instead return a consult request object (see your persona) to ask "
            "the senior specialist for help.")
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_personas.py amaterasu/agent/tests/test_orchestrator_phases.py -v`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add amaterasu/agent/roles/hunt.md amaterasu/agent/orchestrator.py amaterasu/agent/tests/test_personas.py amaterasu/agent/tests/test_orchestrator_phases.py
git commit -m "feat(amaterasu): hunt persona can emit a senior consult request"
```

---

## Task 8: orchestrator — consult loop + senior dispatch + safety-net

**Files:**
- Modify: `amaterasu/agent/orchestrator.py`
- Test: `amaterasu/agent/tests/test_orchestrator_phases.py`

**Interfaces:**
- Consumes: `consult.is_consult`, `consult.ConsultLedger`, `consult.situation_key`; `config.MODEL_HEAVY`, `config.IMPACT_CLASSES`.
- Produces: a senior consult is dispatched (role `senior`, heavy model) when a hunt emits an admissible consult request OR when an impact-class candidate is validate-rejected; the senior's advice is injected into a continued hunt whose candidates flow into validate.

- [ ] **Step 1: Write the failing test**

```python
# append to amaterasu/agent/tests/test_orchestrator_phases.py
def test_hunt_consult_dispatches_senior_and_rehunts(tmp_path):
    from amaterasu.agent.provider import FakeProvider
    from amaterasu.agent.config import MODEL_HEAVY
    def runner_fn(tool, target):
        import json
        return {"subfinder": _Res("api.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx"]})),
                "nuclei": _Res(""), "katana": _Res("")}.get(tool, _Res(""))
    # triage -> ssrf@0.9 ; hunt -> CONSULT ; senior -> advice ; continued hunt -> cand ;
    # validate -> confirm ; report
    provider = FakeProvider([
        't ```json\n[{"vuln_class":"ssrf","signal":"url param","confidence":0.9,"evidence":"e"}]\n```',
        'h ```json\n{"reason":"strong_candidate","host":"api.t.com","vuln_class":"ssrf",'
        '"goal":"prove ssrf","tried":["GET /fetch?url=http://127.0.0.1 -> 200"],'
        '"signal":"timing diff on internal host","blockers":"WAF on raw IP",'
        '"question":"how do I reach metadata?"}\n```',
        's ```json\n{"assessment":"likely ssrf","next_steps":[{"action":"GET /fetch?url=http://169.254.169.254/","why":"metadata","expect":"creds body"}],"tool":"burp","stop_if":"403","confidence":0.7}\n```',
        'h2 ```json\n[{"vuln_class":"ssrf","url":"https://api.t.com/fetch","poc":"GET ...169.254..."}]\n```',
        'v ```json\n{"confirmed": true, "severity": "high", "poc": "GET ...169.254..."}\n```',
        'r ```json\n{}\n```',
    ])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               max_hunts=5)
    # the senior was dispatched on opus, with the enriched packet
    senior_prompt = next(c for c in provider.calls if "# ROLE: senior" in c)
    assert "timing diff on internal host" in senior_prompt     # consult signal carried
    assert provider.models[provider.calls.index(senior_prompt)] == MODEL_HEAVY
    # the continued hunt carried the senior's advice
    rehunt = next(c for c in provider.calls if "169.254.169.254" in c and "# ROLE: hunt" in c)
    assert "SENIOR ADVICE" in rehunt
    # the rehunt candidate got confirmed
    assert len(apex.state["confirmed"]) == 1


def test_consult_budget_blocks_second_lead(tmp_path):
    from amaterasu.agent.provider import FakeProvider
    def runner_fn(tool, target):
        import json
        return {"subfinder": _Res("a.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx"]})),
                "nuclei": _Res(""), "katana": _Res("")}.get(tool, _Res(""))
    # 1 host -> budget 1. Two suspected classes both emit a consult; only the first
    # gets a senior. Provider: triage(2 classes), hunt1->consult, senior, hunt1b->[],
    # hunt2->consult (no budget -> no senior, treated as no candidates), report.
    provider = FakeProvider([
        't ```json\n[{"vuln_class":"ssrf","signal":"s1","confidence":0.9,"evidence":"e"},'
        '{"vuln_class":"idor","signal":"s2","confidence":0.8,"evidence":"e"}]\n```',
        'h ```json\n{"reason":"blocked","host":"a.t.com","vuln_class":"ssrf",'
        '"goal":"g","tried":["t"],"signal":"sig1","blockers":"b","question":"q"}\n```',
        's ```json\n{"assessment":"a","next_steps":[],"tool":"t","stop_if":"x","confidence":0.3}\n```',
        'h1b ```json\n[]\n```',
        'h2 ```json\n{"reason":"blocked","host":"a.t.com","vuln_class":"idor",'
        '"goal":"g","tried":["t"],"signal":"sig2","blockers":"b","question":"q"}\n```',
        'r ```json\n{}\n```',
    ])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               max_hunts=5)
    senior_calls = [c for c in provider.calls if "# ROLE: senior" in c]
    assert len(senior_calls) == 1            # budget 1 -> only one senior dispatch


def test_non_impact_reject_does_not_consult(tmp_path):
    from amaterasu.agent.provider import FakeProvider
    def runner_fn(tool, target):
        import json
        return {"subfinder": _Res("api.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx"]})),
                "nuclei": _Res(""), "katana": _Res("")}.get(tool, _Res(""))
    # triage -> open-redirect (NOT an impact class); hunt -> candidate; validate rejects.
    # A non-impact rejection must NOT trigger the safety-net consult.
    provider = FakeProvider([
        't ```json\n[{"vuln_class":"open-redirect","signal":"redir param","confidence":0.9,"evidence":"e"}]\n```',
        'h ```json\n[{"vuln_class":"open-redirect","url":"https://api.t.com/r","poc":"p","proof_note":"n"}]\n```',
        'v ```json\n{"confirmed": false, "severity": "low", "poc": "p"}\n```',
        'r ```json\n{}\n```',
    ])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               max_hunts=5)
    assert not any("# ROLE: senior" in c for c in provider.calls)   # no consult for non-impact
    assert apex.state["confirmed"] == []
```

- [ ] **Step 2: Run test to verify it fails**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_orchestrator_phases.py::test_hunt_consult_dispatches_senior_and_rehunts -v`
Expected: FAIL (no consult handling; the consult dict is treated as a candidate)

- [ ] **Step 3: Wire the consult loop into run()**

In `amaterasu/agent/orchestrator.py`:

(a) Add imports (line 14 area):

```python
from amaterasu.agent import consult as consult_mod
from amaterasu.agent.config import (IMPACT_CLASSES, MAX_HUNTS, MODEL_HEAVY,
                                     PHASES, SPECIALIZED_PER_HOST, TARGETS_DIR,
                                     model_for)
```

(b) Add two module-level helpers after `_validate_body` (around line 37):

```python
def _senior_body(item: dict, req: dict, intel: list[dict], fp: dict) -> str:
    return (f"A hunter consulted you on {item.get('url')} (class={item.get('vuln_class')}).\n"
            f"CONSULT REQUEST: {req}\n"
            f"FINGERPRINT: {fp}\n"
            f"TRIAGE SEED: {item.get('seed')}\n"
            f"RAG INTEL: {intel}\n"
            "Investigate read-only (rag_search + mcp__burp read + evidence), then return "
            "the advice JSON object described in your persona.")


def _hunt_body_with_advice(item: dict, intel: list[dict], advice: dict) -> str:
    return (f"SENIOR ADVICE (follow this): {advice}. "
            + _hunt_body(item, intel))
```

(c) Create the consult ledger once per run. Immediately after `hunts = 0` (line 88), add:

```python
    ledger = consult_mod.ConsultLedger(len(apex.state["subdomains"]))
    heavy = model if model else MODEL_HEAVY      # --model override forces senior too
```

(d) Replace the hunt-dispatch-and-candidate-collection block (lines 126-137, from `apex.set_phase("hunt")` down to the `for cand in cands:` line — i.e. stop just before `for cand in cands:`) with a version that handles a consult reply. Replace:

```python
            apex.set_phase("hunt")
            hunts += 1
            sd.mark_tested(key)
            hres = run_agent("hunt", _hunt_body(item, apex.state["intel"]), in_scope,
                             provider=provider,
                             model=pick("hunt", case=item.get("case"), seed=item.get("seed")),
                             vuln_class=item.get("vuln_class"))
            cands = hres["data"]
            cands = cands if isinstance(cands, list) else ([cands] if isinstance(cands, dict) else [])
```

with:

```python
            apex.set_phase("hunt")
            hunts += 1
            sd.mark_tested(key)
            hres = run_agent("hunt", _hunt_body(item, apex.state["intel"]), in_scope,
                             provider=provider,
                             model=pick("hunt", case=item.get("case"), seed=item.get("seed")),
                             vuln_class=item.get("vuln_class"))
            data = hres["data"]
            if consult_mod.is_consult(data):
                # Hunter hit a key moment and asked the senior for help.
                data = _run_consult(item, data, key, apex, sub, sd, ledger, heavy,
                                    in_scope, provider, pick)
            cands = data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])
            cands = [c for c in cands if not consult_mod.is_consult(c)]
```

(e) Add the safety-net + the consult runner. The safety-net: after the validate block decides `not confirmed`, escalate an impact-class miss. Replace the confirm block (lines 145-149) with:

```python
                if vdata.get("confirmed") and not touched_out:
                    sd.confirm({"vuln_class": cand.get("vuln_class"),
                                "severity": vdata.get("severity", "unknown"),
                                "poc": vdata.get("poc") or cand.get("poc"),
                                "evidence": ""})
                elif _is_impact(cand.get("vuln_class")):
                    # Safety net: an impact-class candidate the validator rejected earns
                    # one forced senior consult before we discard it.
                    synth = {"reason": "strong_candidate", "host": sub["host"],
                             "vuln_class": cand.get("vuln_class"),
                             "goal": "confirm or kill this rejected impact-class candidate",
                             "tried": [str(cand.get("poc", ""))],
                             "signal": cand.get("proof_note") or "validator rejected candidate",
                             "blockers": "validator could not confirm",
                             "question": "is this real and how do I prove it?"}
                    if ledger.admit(key, synth):
                        redata = _run_consult(item, synth, key, apex, sub, sd, ledger,
                                              heavy, in_scope, provider, pick)
                        for rc in (redata if isinstance(redata, list) else []):
                            if isinstance(rc, dict) and not consult_mod.is_consult(rc):
                                sd.add_candidate(rc)
                                vr = run_agent("validate", _validate_body(rc), in_scope,
                                               provider=provider, model=pick("validate"))
                                vd = vr["data"] if isinstance(vr["data"], dict) else {}
                                if vd.get("confirmed") and not scope_audit(
                                        str(rc.get("poc", "")) + " " + str(vd.get("poc", "")), gate):
                                    sd.confirm({"vuln_class": rc.get("vuln_class"),
                                                "severity": vd.get("severity", "unknown"),
                                                "poc": vd.get("poc") or rc.get("poc"),
                                                "evidence": ""})
```

(f) Add the two module-level helpers `_run_consult` and `_is_impact` after `_hunt_body_with_advice`:

```python
def _is_impact(vuln_class) -> bool:
    classes = vuln_class if isinstance(vuln_class, (list, tuple)) else [vuln_class]
    return any(str(v).strip().lower() in IMPACT_CLASSES for v in classes if v)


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

Note: `_run_consult` and the safety-net take many locals because the hunt loop is a closure-free module function set; passing them explicitly keeps the helpers pure and unit-friendly. `gate` is in scope inside `run()` where the safety-net code lives (it is part of the validate block already inside `run`).

- [ ] **Step 4: Run test to verify it passes**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_orchestrator_phases.py -v`
Expected: PASS

- [ ] **Step 5: Run the whole suite (no regressions)**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests amaterasu/arsenal/tests -q`
Expected: PASS (all)

- [ ] **Step 6: Commit**

```bash
git add amaterasu/agent/orchestrator.py amaterasu/agent/tests/test_orchestrator_phases.py
git commit -m "feat(amaterasu): controller-mediated senior consult loop + impact-class safety net"
```

---

## Task 9: Full-pipeline integration test + docs

**Files:**
- Test: `amaterasu/agent/tests/test_orchestrator_phases.py`
- Modify: `amaterasu/README.md`

- [ ] **Step 1: Write the end-to-end test**

```python
# append to amaterasu/agent/tests/test_orchestrator_phases.py
def test_full_pipeline_with_models_and_consult_no_crash(tmp_path):
    from amaterasu.agent.provider import FakeProvider
    def runner_fn(tool, target):
        import json
        return {"subfinder": _Res("api.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx", "react"]})),
                "nuclei": _Res("[CVE-2023-1234] [http] [high] https://api.t.com"),
                "katana": _Res("https://api.t.com/graphql\n")}.get(tool, _Res(""))
    provider = FakeProvider([])    # exhausted -> empty-json default for every call
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               max_hunts=4)        # default full pipeline, per-phase policy
    sd = apex.subdomain("api.t.com")
    assert sd.state["fingerprint"]["server"]["tech"]      # fingerprint ran
    assert sd.state["suspected"]                          # triage ran
    assert (tmp_path / "t.com" / "report.md").exists()    # report written
    assert apex.state["confirmed"] == []                  # empty replies confirm nothing
    # report dispatched on the cheap model under the policy
    from amaterasu.agent.config import MODEL_CHEAP
    assert provider.models[-1] == MODEL_CHEAP
```

- [ ] **Step 2: Run test to verify it passes**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_orchestrator_phases.py::test_full_pipeline_with_models_and_consult_no_crash -v`
Expected: PASS (if it fails, fix the wiring revealed — do not weaken the test)

- [ ] **Step 3: Document the layers**

In `amaterasu/README.md`, under the existing "## Hunt pipeline (engine)" section, append:

```markdown
### Model selection (cost-optimized)

Each LLM phase runs on its own model (no flags):

- triage / hunt(real leads) / validate → **sonnet 4.6**
- report → **haiku 4.5**
- hunt(no-signal root, or suspected with triage confidence < 0.6) → **haiku 4.5**
- opus 4.8 → never an auto phase model; only via the senior consult layer

`--model X` forces X on every phase (blunt override / escape hatch).

### Senior consult (opus)

The sonnet hunt agent can consult an opus **senior specialist** at key moments —
when `blocked`, on a `strong_candidate` it can't close, on an `unknown_surface`, or
when signals `needs_chaining`. The senior is read-only (RAG + Burp read + evidence),
**advises only** (never sends attack traffic, never confirms), and returns a concrete
next-step plan that the hunter executes and the validator confirms.

Bounded so it never undoes the savings: proportional budget
(`max(1, ceil(hosts/5))` consults/run), 1 consult per lead, an evidence bar
(no concrete signal+attempts → rejected), and a situation cache. An impact-class
candidate the validator rejects earns one forced consult before it's discarded.
```

- [ ] **Step 4: Run the whole suite**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests amaterasu/arsenal/tests -q`
Expected: PASS (all)

- [ ] **Step 5: Commit**

```bash
git add amaterasu/agent/tests/test_orchestrator_phases.py amaterasu/README.md
git commit -m "test(amaterasu): full per-phase-model + consult pipeline integration + docs"
```

---

## Notes for the implementer

- All tests use `FakeProvider` + fake `runner_fn` — no arsenal container and no real `claude` needed.
- `FakeProvider` returns `` ```json\n{}\n``` `` once its scripted responses are exhausted, so a shorter script degrades to empty-json (no candidates, no consult) rather than crashing.
- Keep the consult reason codes and `vuln_class` strings exactly as the whitelist/`skill_dir_for` expect — a typo silently drops a consult or loads the wrong skill.
- The v1 consult is a single senior engagement per lead (request → advice → one continued hunt). `CONSULT_ROUND_CAP` is reserved for a future multi-round follow-up; do not build the multi-round loop in this plan.
- `run()` previously defaulted `model=DEFAULT_MODEL`; it now defaults to `None` (policy). Any caller relying on the old uniform-sonnet behavior should pass `model="claude-sonnet-4-6"` explicitly.
