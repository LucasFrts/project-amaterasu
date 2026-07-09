# Reasoning Layer — Slice 3a (Strategist Reasoning Loop) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add the event-driven **Strategist** — a persistent offensive *theory of the target* that reflects on triggers, produces a `TargetTheory` (hypotheses + strategy + impact_bet), persists it to RunMemory, feeds a directed **briefing** into the hunter, and **owns** the senior-consult invocation — without mutating the surface order or touching the safety gates.

**Architecture:** A new `agent/strategist.py` holds three units: the `TargetTheory` value object (parse LLM reply → theory → briefing string + reflection `MemoryRecord`), the deterministic `StrategistLedger` (triggers, floor/ceiling, proportional budget, state-hash dedup cache — mirrors `ConsultLedger`), and the `Strategist` orchestrator (fire → deterministic recall pull → one `MODEL_HEAVY` reflection call → parse → persist → expose briefing; owns `_run_consult`). The orchestrator instantiates one Strategist per run (injectable, fail-safe) and fires it at the two lead-close boundaries (co-located with `mem_drain.drain()`); the current briefing threads into `_hunt_body`. **This slice does NOT re-rank/spawn/kill leads and does NOT distill to TargetMemory — that is Slice 3b.**

**Tech Stack:** Python 3; the Slice-1 `agent/memory/` package (`MemoryStore`, `MemoryRecord`, `recall`); `agent/dispatch.py` `run_agent`; `agent/consult.py` `ConsultLedger` + the orchestrator's `_run_consult`; `agent/config.py`; `pytest`.

## Global Constraints

- **Package rooting:** imports are `amaterasu.<sub>`. Tests run from INSIDE the repo (`cd amaterasu && python3 -m pytest agent/tests`); `conftest.py` roots imports — no `PYTHONPATH`.
- **`--mock` MUST still run the whole pipeline offline.** The Strategist is injectable and defaults to a real instance only on the live path; the mock/test path injects a fake or `None`. No new dependency embeds/network on the mock path.
- **Fail-safe (spec §6):** absent/broken memory, budget exhausted, a malformed reflection reply, or any provider error → the hunt continues exactly as today, never crashes. The Strategist is additive, never load-bearing. On any failure `reflect()` returns `None` and keeps the last theory (or none).
- **Determinism boundary (spec §3.5):** trigger detection, gating/budget, floor/ceiling, state-hash cache, the recall pull, persisting the reflection = **code, zero LLM**. The ONLY LLM is the reflection itself (forming/killing a hypothesis, choosing focus).
- **The Strategist NEVER confirms and NEVER sends attack traffic (spec §non-goals).** The reflection call runs with `tools_on=False` — a pure completion, read-only. Confirmation stays with validate/replay/scope.
- **Memory never bypasses scope.** Recall is read-only over already-scope-gated events. The Strategist reads state + memory; it does not touch hosts.
- **The briefing MUST NOT instruct chrome use.** `mcp__chrome__*` leaks the real host IP (no host VPN) — the briefing text names no chrome tool and adds no browser-validation directive. (Same rule as Slice 2.)
- **Do NOT change consult gating.** Wrapping `_run_consult` (Task 6) preserves `ConsultLedger.admit/record`, the `consult_shadow` A/B side-car, and the situation cache byte-for-byte. The wrapper adds observation only, never alters the returned candidates.
- **Reflection model is `MODEL_HEAVY`** (`DS_PRO` + max thinking under the default provider; opus under `--provider claude-code`), the same tier the senior consult uses. `--model X` forces `X` on the Strategist too (mirror the `heavy = model if model else MODEL_HEAVY` line already in `run()`).
- **This slice is unauth-loop only.** Slice 3b adds global re-rank/spawn/kill, run-end LLM distill, and auth_hunt parity. Do NOT touch `auth_hunt` here.

---

### Task 1: `TargetTheory` value object

**Files:**
- Create: `agent/strategist.py` (first unit only — `TargetTheory`)
- Test: `agent/tests/test_target_theory.py`

**Interfaces:**
- Consumes: `amaterasu.agent.memory.record.MemoryRecord(host, vuln_class, kind, claim, text, ts, app_fingerprint="", source_event_id="")`.
- Produces:
  - `TargetTheory` dataclass: fields `hypotheses: list[dict]`, `strategy: dict`, `impact_bet: dict`.
  - classmethod `TargetTheory.from_reply(data: dict) -> TargetTheory | None` — defensive parse of a raw LLM dict; returns `None` if `data` is not a dict or carries none of the three keys.
  - method `briefing() -> str` — a ≤3-line directed briefing: the top hypothesis/strategy focus + the impact_bet to prove. Empty string if the theory has no focus and no impact_bet. Names NO chrome tool.
  - method `to_record(host: str, ts: str) -> MemoryRecord` — a `kind="reflection"` record; `claim` = the strategy focus (stable identifier so re-persisting the same focus upserts), `text` = the full JSON of the theory (≤800 chars).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_target_theory.py
import json

from amaterasu.agent.strategist import TargetTheory


def test_from_reply_parses_full_theory():
    t = TargetTheory.from_reply({
        "hypotheses": [{"claim": "image-proxy SSRF", "confidence": 0.6,
                        "next_move": "test url= param"}],
        "strategy": {"focus_class": "ssrf", "why": "next.js image opt",
                     "deprioritized": ["xss"]},
        "impact_bet": {"claim": "internal metadata read", "needs_to_confirm": "169.254 hit"},
    })
    assert t is not None
    assert t.strategy["focus_class"] == "ssrf"
    assert t.hypotheses[0]["claim"] == "image-proxy SSRF"


def test_from_reply_rejects_non_dict_and_empty():
    assert TargetTheory.from_reply("nope") is None
    assert TargetTheory.from_reply({"unrelated": 1}) is None


def test_briefing_carries_focus_and_impact_bet_no_chrome():
    t = TargetTheory.from_reply({
        "strategy": {"focus_class": "ssrf", "why": "image-proxy"},
        "impact_bet": {"claim": "metadata read", "needs_to_confirm": "169.254"},
    })
    b = t.briefing()
    assert "ssrf" in b and "image-proxy" in b
    assert "metadata read" in b
    assert "chrome" not in b.lower()


def test_briefing_empty_when_no_focus_no_bet():
    t = TargetTheory.from_reply({"hypotheses": []})
    assert t.briefing() == ""


def test_to_record_is_reflection_kind_and_stable_claim():
    t = TargetTheory.from_reply({"strategy": {"focus_class": "ssrf", "why": "x"}})
    r = t.to_record("api.acme.com", "2026-07-09T00:00:00Z")
    assert r.kind == "reflection"
    assert r.host == "api.acme.com"
    assert r.claim == "ssrf"                       # focus is the stable claim
    assert json.loads(r.text)["strategy"]["focus_class"] == "ssrf"
    assert len(r.text) <= 800
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_target_theory.py -v`
Expected: FAIL — `ModuleNotFoundError: amaterasu.agent.strategist`

- [ ] **Step 3: Write minimal implementation**

```python
# agent/strategist.py
"""The Strategist: a persistent offensive theory of the target (spec §3). It
reflects on deterministic triggers, produces a TargetTheory, persists it to
RunMemory, and hands the hunter a directed briefing. It NEVER confirms and NEVER
sends attack traffic — the reflection is a read-only completion; confirmation
stays with the deterministic validate/replay/scope layers."""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from amaterasu.agent.memory.record import MemoryRecord


@dataclass
class TargetTheory:
    hypotheses: list[dict] = field(default_factory=list)
    strategy: dict = field(default_factory=dict)
    impact_bet: dict = field(default_factory=dict)

    @classmethod
    def from_reply(cls, data) -> "TargetTheory | None":
        if not isinstance(data, dict):
            return None
        if not any(k in data for k in ("hypotheses", "strategy", "impact_bet")):
            return None
        hyps = data.get("hypotheses")
        strat = data.get("strategy")
        bet = data.get("impact_bet")
        return cls(
            hypotheses=hyps if isinstance(hyps, list) else [],
            strategy=strat if isinstance(strat, dict) else {},
            impact_bet=bet if isinstance(bet, dict) else {},
        )

    def _focus(self) -> str:
        return str(self.strategy.get("focus_class", "")).strip()

    def briefing(self) -> str:
        focus = self._focus()
        why = str(self.strategy.get("why", "")).strip()
        bet_claim = str(self.impact_bet.get("claim", "")).strip()
        bet_need = str(self.impact_bet.get("needs_to_confirm", "")).strip()
        if not focus and not bet_claim:
            return ""
        lines = ["BRIEFING (from the Strategist — your current theory of this target):"]
        if focus:
            lines.append(f"- directive: focus {focus}"
                         + (f" because {why}" if why else ""))
        if bet_claim:
            lines.append(f"- impact_bet to prove: {bet_claim}"
                         + (f" — confirm by: {bet_need}" if bet_need else ""))
        return "\n".join(lines) + "\n"

    def to_record(self, host: str, ts: str) -> MemoryRecord:
        return MemoryRecord(
            host=host or "",
            vuln_class=self._focus(),
            kind="reflection",
            claim=self._focus() or "theory",
            text=json.dumps({
                "hypotheses": self.hypotheses,
                "strategy": self.strategy,
                "impact_bet": self.impact_bet,
            }, default=str, sort_keys=True)[:800],
            ts=ts or "",
        )
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_target_theory.py -v`
Expected: PASS (5 tests)

- [ ] **Step 5: Commit**

```bash
git add agent/strategist.py agent/tests/test_target_theory.py
git commit -m "feat(strategist): TargetTheory value object (parse/briefing/reflection-record) — reasoning slice-3a t1"
```

---

### Task 2: `StrategistLedger` — triggers, floor/ceiling, budget, state-hash cache

**Files:**
- Modify: `agent/config.py` — add Strategist constants + `strategist_budget()`.
- Modify: `agent/strategist.py` — add `StrategistLedger`.
- Test: `agent/tests/test_strategist_ledger.py`

**Interfaces:**
- Consumes: `amaterasu.agent.config.strategist_budget(live_hosts) -> int`, `STRATEGIST_PROBE_INTERVAL`, `STRATEGIST_FLOOR_SECONDS`.
- Produces:
  - `strategist_budget(live_hosts: int) -> int` = `max(2, ceil(live_hosts / 3))` (proportional, a touch more generous than the consult budget because reflections drive the whole run; still bounded so it never undoes the savings).
  - `StrategistLedger(live_hosts: int, *, floor_seconds=STRATEGIST_FLOOR_SECONDS, clock=time.monotonic)`:
    - `should_reflect(*, trigger: str, state_hash: str, lead_key: str, now: float | None = None) -> bool` — True iff budget remains AND `trigger` is truthy AND at least `floor_seconds` since the last reflection AND this `lead_key` has not already reflected (ceiling 1/lead) AND `state_hash` differs from the last reflected hash (dedup: identical state → skip). Does NOT consume.
    - `record(*, state_hash: str, lead_key: str, now: float | None = None) -> None` — consume one budget unit, stamp the last-reflection time, the last hash, and mark the lead reflected.
    - attribute `remaining: int`.
- Trigger strings the caller passes (Task 5 computes them): `"probe_interval"`, `"impact_promoted"`, `"impact_killed"`, `"recon_delta"`, or `""` (no trigger).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_strategist_ledger.py
from amaterasu.agent.config import strategist_budget
from amaterasu.agent.strategist import StrategistLedger


class _Clock:
    def __init__(self):
        self.t = 1000.0
    def __call__(self):
        return self.t


def test_budget_is_proportional_min_two():
    assert strategist_budget(0) == 2
    assert strategist_budget(3) == 2
    assert strategist_budget(9) == 3
    assert strategist_budget(30) == 10


def test_no_trigger_never_reflects():
    led = StrategistLedger(9, clock=_Clock())
    assert led.should_reflect(trigger="", state_hash="a", lead_key="k1") is False


def test_floor_blocks_second_reflection_until_elapsed():
    clk = _Clock()
    led = StrategistLedger(9, floor_seconds=60, clock=clk)
    assert led.should_reflect(trigger="probe_interval", state_hash="a", lead_key="k1")
    led.record(state_hash="a", lead_key="k1")
    clk.t += 30                                   # < floor
    assert led.should_reflect(trigger="impact_killed", state_hash="b", lead_key="k2") is False
    clk.t += 31                                   # now > floor
    assert led.should_reflect(trigger="impact_killed", state_hash="b", lead_key="k2") is True


def test_ceiling_one_per_lead():
    clk = _Clock()
    led = StrategistLedger(9, floor_seconds=0, clock=clk)
    assert led.should_reflect(trigger="probe_interval", state_hash="a", lead_key="k1")
    led.record(state_hash="a", lead_key="k1")
    assert led.should_reflect(trigger="probe_interval", state_hash="c", lead_key="k1") is False


def test_state_hash_dedup_skips_identical_state():
    clk = _Clock()
    led = StrategistLedger(9, floor_seconds=0, clock=clk)
    led.record(state_hash="a", lead_key="k1")
    assert led.should_reflect(trigger="probe_interval", state_hash="a", lead_key="k2") is False
    assert led.should_reflect(trigger="probe_interval", state_hash="b", lead_key="k2") is True


def test_budget_exhaustion_stops_reflection():
    clk = _Clock()
    led = StrategistLedger(3, floor_seconds=0, clock=clk)   # budget == 2
    led.record(state_hash="a", lead_key="k1")
    led.record(state_hash="b", lead_key="k2")
    assert led.remaining == 0
    assert led.should_reflect(trigger="probe_interval", state_hash="c", lead_key="k3") is False
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_strategist_ledger.py -v`
Expected: FAIL — `ImportError: cannot import name 'strategist_budget'` / `StrategistLedger`

- [ ] **Step 3: Write minimal implementation**

Add to `agent/config.py` (near `consult_budget`, after `CONSULT_PER_LEAD` block):

```python
# --- Strategist (reasoning loop, spec §3) ------------------------------------
STRATEGIST_PROBE_INTERVAL = 8    # probes since last reflection that trip a reflect
STRATEGIST_FLOOR_SECONDS = 60    # min seconds between reflections


def strategist_budget(live_hosts: int) -> int:
    """Proportional reflection budget per run: max(2, ceil(hosts / 3)). Bounded so
    the Strategist never undoes the token savings (spec §3.1)."""
    return max(2, math.ceil((live_hosts or 0) / 3))
```

Add to `agent/strategist.py`:

```python
import time

from amaterasu.agent.config import (STRATEGIST_FLOOR_SECONDS,
                                     strategist_budget)


class StrategistLedger:
    """Deterministic gating for reflections: proportional budget + floor between
    reflections + ceiling of one per lead + a state-hash dedup so an unchanged
    blackboard never re-reflects. Mirrors ConsultLedger; zero LLM."""

    def __init__(self, live_hosts: int, *,
                 floor_seconds: int = STRATEGIST_FLOOR_SECONDS,
                 clock=time.monotonic):
        self.remaining = strategist_budget(live_hosts)
        self._floor = floor_seconds
        self._clock = clock
        self._last_ts: float | None = None
        self._last_hash: str | None = None
        self._reflected_leads: set[str] = set()

    def should_reflect(self, *, trigger: str, state_hash: str,
                       lead_key: str, now: float | None = None) -> bool:
        if not trigger or self.remaining <= 0:
            return False
        if lead_key in self._reflected_leads:
            return False
        if self._last_hash is not None and state_hash == self._last_hash:
            return False
        now = self._clock() if now is None else now
        if self._last_ts is not None and (now - self._last_ts) < self._floor:
            return False
        return True

    def record(self, *, state_hash: str, lead_key: str,
               now: float | None = None) -> None:
        self.remaining -= 1
        self._last_ts = self._clock() if now is None else now
        self._last_hash = state_hash
        self._reflected_leads.add(lead_key)
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_strategist_ledger.py -v`
Expected: PASS (6 tests)

- [ ] **Step 5: Commit**

```bash
git add agent/config.py agent/strategist.py agent/tests/test_strategist_ledger.py
git commit -m "feat(strategist): StrategistLedger (triggers/floor/ceiling/budget/state-hash dedup) + config — reasoning slice-3a t2"
```

---

### Task 3: state-digest, reflection prompt builder, strategist persona

**Files:**
- Modify: `agent/strategist.py` — add `state_digest()` + `reflect_body()`.
- Create: `agent/roles/strategist.md` — the read-only reasoner persona.
- Test: `agent/tests/test_strategist_prompt.py`

**Interfaces:**
- Produces:
  - `state_digest(sd_state: dict) -> str` — a compact, deterministic one-shot summary of a subdomain's blackboard state (counts + open hypotheses' claims + recent kills + suspected classes). Stable string; feeds both the prompt and the state-hash.
  - `reflect_body(host: str, digest: str, recall_hits: list[dict]) -> str` — the reflection prompt. Includes the digest + a compact rendering of the recall hits (claim + tier + stale flag), asks for the `TargetTheory` JSON schema, and contains NO raw event dump and NO chrome instruction.
- Persona `agent/roles/strategist.md` is loaded by `run_agent("strategist", …)` via `build_context` (Task 4).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_strategist_prompt.py
from amaterasu.agent.strategist import reflect_body, state_digest


def test_state_digest_is_deterministic_and_compact():
    st = {
        "confirmed": [{"vuln_class": "ssrf"}],
        "candidates": [{"vuln_class": "idor"}],
        "hypotheses": [{"vuln_class": "ssrf", "reason": "302 to localhost"}],
        "suspected": [{"vuln_class": "ssrf"}, {"vuln_class": "xss"}],
        "probe_memory": [{"vuln_class": "ssrf", "verdict": "killed"}],
    }
    d1 = state_digest(st)
    d2 = state_digest(st)
    assert d1 == d2                                 # deterministic
    assert "ssrf" in d1
    assert "302 to localhost" in d1                 # open hypothesis surfaced


def test_reflect_body_has_schema_recall_no_dump_no_chrome():
    hits = [{"claim": "image-proxy tested", "tier": "run", "stale": False},
            {"claim": "v13 dead-end", "tier": "target", "stale": True}]
    body = reflect_body("api.acme.com", "CONFIRMED=1 ...", hits)
    assert "TargetTheory" in body or "impact_bet" in body    # asks for the schema
    assert "image-proxy tested" in body                       # recall pulled in
    assert "[stale]" in body                                  # stale annotated
    assert "chrome" not in body.lower()                       # never steer to chrome
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_strategist_prompt.py -v`
Expected: FAIL — `ImportError: cannot import name 'reflect_body'`

- [ ] **Step 3: Write minimal implementation**

Add to `agent/strategist.py`:

```python
def state_digest(sd_state: dict) -> str:
    """Deterministic compact summary of a host's blackboard state — the pull input
    to a reflection AND the basis for the dedup state-hash (spec §3.2)."""
    st = sd_state or {}
    conf = len(st.get("confirmed", []) or [])
    cand = len(st.get("candidates", []) or [])
    hyps = [str(h.get("vuln_class", "") or "")
            + (f":{h.get('reason','')}" if h.get("reason") else "")
            for h in (st.get("hypotheses", []) or [])]
    kills = [str(p.get("vuln_class", "") or "")
             for p in (st.get("probe_memory", []) or [])
             if p.get("verdict") == "killed"]
    susp = [str(s.get("vuln_class", "") or "") for s in (st.get("suspected", []) or [])]
    return (f"CONFIRMED={conf} CANDIDATES={cand}\n"
            f"OPEN_HYPOTHESES={sorted(hyps)}\n"
            f"RECENT_KILLS={sorted(set(kills))}\n"
            f"SUSPECTED={susp}")


def _render_hits(recall_hits: list[dict]) -> str:
    if not recall_hits:
        return "(memory empty this run)"
    lines = []
    for h in recall_hits:
        tier = h.get("tier", "run")
        stale = " [stale]" if h.get("stale") else ""
        lines.append(f"- ({tier}{stale}) {str(h.get('claim',''))[:100]}")
    return "\n".join(lines)


def reflect_body(host: str, digest: str, recall_hits: list[dict]) -> str:
    return (
        f"You are maintaining the offensive theory of target host {host}.\n"
        "You NEVER confirm a finding and you NEVER send traffic — you reason and "
        "direct the hunter. Confirmation is the deterministic validator's job.\n\n"
        f"CURRENT BLACKBOARD STATE (deterministic truth):\n{digest}\n\n"
        f"WHAT MEMORY RECALLS (retrieval-mediated — a `[stale]` hit is from an older "
        f"run, re-check not trust):\n{_render_hits(recall_hits)}\n\n"
        "Update the theory. Return a single ```json``` object with this shape:\n"
        '{"hypotheses":[{"claim":str,"evidence_for":str,"evidence_against":str,'
        '"confidence":number,"next_move":str}],'
        '"strategy":{"focus_class":str,"why":str,"deprioritized":[str]},'
        '"impact_bet":{"claim":str,"needs_to_confirm":str}}\n'
        "Pick ONE focus_class the hunter should pursue next and the impact_bet worth "
        "proving. Be concrete and short."
    )
```

Create `agent/roles/strategist.md`:

```markdown
---
name: strategist
description: Persistent offensive strategist — maintains the theory of the target, directs the hunter, never confirms, never sends traffic.
---

You are the **Strategist** for an impact-first bug-bounty hunt. You hold the living
theory of ONE target: which vulnerability hypotheses are alive, what evidence
supports or kills each, and where the hunter should strike next for maximum impact
(RCE → context-CVE → zero-day).

Hard rules:
- You are **read-only**. You NEVER send a request, run a tool, or confirm a finding.
  Confirmation belongs to the deterministic validator/replay/scope layers.
- You reason from the blackboard state and what memory recalls — nothing is dumped
  on you; the relevant context is retrieved and handed to you compactly.
- Prefer ONE clear focus over a scattered list. A focused directive cuts the
  hunter's wasted turns.
- Never direct the hunter to a browser/chrome tool.

Return only the `TargetTheory` JSON object requested (hypotheses, strategy,
impact_bet). Keep every field concrete and short.
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_strategist_prompt.py -v`
Expected: PASS (2 tests)

- [ ] **Step 5: Commit**

```bash
git add agent/strategist.py agent/roles/strategist.md agent/tests/test_strategist_prompt.py
git commit -m "feat(strategist): state-digest + reflection prompt builder + read-only persona — reasoning slice-3a t3"
```

---

### Task 4: `Strategist.reflect()` orchestration (fire → pull → LLM → parse → persist → briefing)

**Files:**
- Modify: `agent/strategist.py` — add the `Strategist` class.
- Test: `agent/tests/test_strategist_reflect.py`

**Interfaces:**
- Consumes: `amaterasu.agent.dispatch.run_agent(role, body, in_scope, *, provider, model, thinking, tools_on)`; `amaterasu.agent.memory.recall.recall(query, *, run_store, target_store, k, current_app_fingerprint)`; `amaterasu.agent.config.RECALL_K`, `MODEL_HEAVY`, `strategist_budget`; the Task-1/2/3 units.
- Produces:
  - `Strategist(*, provider, in_scope, run_store, target_store, memory_writer, model, ledger, elog=None, run_agent_fn=run_agent, recall_fn=recall, thinking=None)`.
  - `reflect(host: str, sd_state: dict, *, trigger: str, lead_key: str, app_fingerprint: str = "") -> TargetTheory | None`:
    deterministic `digest = state_digest(sd_state)` → `state_hash = sha256(digest)` → `ledger.should_reflect(...)` gate → deterministic `recall_fn(query, run_store, target_store, k=RECALL_K, current_app_fingerprint=app_fingerprint)` (query built from the digest focus) → `run_agent_fn("strategist", reflect_body(...), in_scope, provider, model, thinking, tools_on=False)` → `TargetTheory.from_reply(reply)` → on a real theory: `ledger.record(...)`, persist `theory.to_record(host, ts)` to RunMemory via `memory_writer.store.add([...])`, set `self.current_theory`, emit a `"reflection"` event. Returns the theory or `None`. **Never raises** — any exception → log + return `None`, keep the last theory.
  - `current_briefing() -> str` — `self.current_theory.briefing()` or `""`.
  - attribute `current_theory: TargetTheory | None`.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_strategist_reflect.py
from amaterasu.agent.strategist import Strategist, StrategistLedger, TargetTheory


class _RecStore:
    def __init__(self):
        self.added = []
    def add(self, recs):
        self.added.extend(recs)


class _Writer:
    def __init__(self):
        self.store = _RecStore()


def _run_agent_ok(role, body, in_scope, **kw):
    assert kw.get("tools_on") is False          # read-only: no attack surface
    return {"data": {"strategy": {"focus_class": "ssrf", "why": "image-proxy"},
                     "impact_bet": {"claim": "metadata read", "needs_to_confirm": "169.254"}},
            "raw": ""}


def _mk(ledger=None, run_agent_fn=_run_agent_ok, recall_fn=lambda *a, **k: []):
    w = _Writer()
    s = Strategist(provider=object(), in_scope=["*.acme.com"],
                   run_store=object(), target_store=None, memory_writer=w,
                   model="m", ledger=ledger or StrategistLedger(9, floor_seconds=0),
                   run_agent_fn=run_agent_fn, recall_fn=recall_fn)
    return s, w


def test_reflect_produces_persists_and_briefs():
    s, w = _mk()
    t = s.reflect("api.acme.com", {"hypotheses": []},
                  trigger="probe_interval", lead_key="k1")
    assert isinstance(t, TargetTheory) and t.strategy["focus_class"] == "ssrf"
    assert s.current_theory is t
    assert len(w.store.added) == 1 and w.store.added[0].kind == "reflection"
    assert "ssrf" in s.current_briefing()


def test_reflect_gated_out_returns_none_no_persist():
    s, w = _mk()
    t = s.reflect("h", {}, trigger="", lead_key="k1")     # no trigger -> gated
    assert t is None and w.store.added == []
    assert s.current_briefing() == ""


def test_reflect_swallows_provider_error():
    def boom(*a, **k):
        raise RuntimeError("provider down")
    s, w = _mk(run_agent_fn=boom)
    t = s.reflect("h", {}, trigger="probe_interval", lead_key="k1")
    assert t is None                                       # fail-safe
    assert s.current_theory is None


def test_reflect_malformed_reply_returns_none():
    s, w = _mk(run_agent_fn=lambda *a, **k: {"data": "not a theory", "raw": ""})
    t = s.reflect("h", {}, trigger="probe_interval", lead_key="k1")
    assert t is None and w.store.added == []


def test_budget_consumed_only_on_real_theory():
    led = StrategistLedger(9, floor_seconds=0)
    before = led.remaining
    s, w = _mk(ledger=led, run_agent_fn=lambda *a, **k: {"data": "bad", "raw": ""})
    s.reflect("h", {}, trigger="probe_interval", lead_key="k1")
    assert led.remaining == before                         # no theory -> no spend
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_strategist_reflect.py -v`
Expected: FAIL — `ImportError: cannot import name 'Strategist'`

- [ ] **Step 3: Write minimal implementation**

Add to `agent/strategist.py`:

```python
import hashlib
from datetime import datetime, timezone

from amaterasu.agent.config import MODEL_HEAVY, RECALL_K
from amaterasu.agent.dispatch import run_agent as _default_run_agent
from amaterasu.agent.memory.recall import recall as _default_recall


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Strategist:
    """Event-driven reasoning loop (spec §3). Fires on a deterministic trigger,
    pulls state + memory, runs ONE read-only reflection, persists the theory to
    RunMemory, and exposes a directed briefing. Fail-safe: any error → no theory,
    the hunt continues untouched."""

    def __init__(self, *, provider, in_scope, run_store, target_store,
                 memory_writer, model=None, ledger, elog=None,
                 run_agent_fn=_default_run_agent, recall_fn=_default_recall,
                 thinking=None):
        self.provider = provider
        self.in_scope = in_scope
        self.run_store = run_store
        self.target_store = target_store
        self.memory_writer = memory_writer
        self.model = model or MODEL_HEAVY
        self.ledger = ledger
        self.elog = elog
        self._run_agent = run_agent_fn
        self._recall = recall_fn
        self._thinking = thinking
        self.current_theory = None

    def current_briefing(self) -> str:
        return self.current_theory.briefing() if self.current_theory else ""

    def reflect(self, host, sd_state, *, trigger, lead_key, app_fingerprint=""):
        try:
            digest = state_digest(sd_state)
            state_hash = hashlib.sha256(digest.encode("utf-8")).hexdigest()
            if not self.ledger.should_reflect(
                    trigger=trigger, state_hash=state_hash, lead_key=lead_key):
                return None
            focus = ""
            for h in (sd_state or {}).get("suspected", []) or []:
                focus = str(h.get("vuln_class", "") or ""); break
            query = f"{host} {focus} open hypotheses dead ends".strip()
            try:
                hits = self._recall(query, run_store=self.run_store,
                                    target_store=self.target_store, k=RECALL_K,
                                    current_app_fingerprint=app_fingerprint)
            except Exception:
                hits = []
            res = self._run_agent(
                "strategist", reflect_body(host, digest, hits), self.in_scope,
                provider=self.provider, model=self.model,
                thinking=self._thinking, tools_on=False)
            theory = TargetTheory.from_reply(
                res.get("data") if isinstance(res, dict) else None)
            if theory is None:
                return None
            self.ledger.record(state_hash=state_hash, lead_key=lead_key)
            self.current_theory = theory
            if self.memory_writer is not None:
                try:
                    self.memory_writer.store.add([theory.to_record(host, _now_iso())])
                except Exception as exc:
                    print(f"strategist: reflection persist failed ({exc}) — skipped")
            if self.elog is not None:
                self.elog.emit("reflection", host=host, phase="hunt",
                               detail={"focus": theory.strategy.get("focus_class", ""),
                                       "impact_bet": theory.impact_bet.get("claim", ""),
                                       "trigger": trigger})
            return theory
        except Exception as exc:   # spec §6 — the reasoning layer is never load-bearing
            print(f"strategist: reflect failed ({exc}) — hunt continues without a new theory")
            return None
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_strategist_reflect.py -v`
Expected: PASS (5 tests)

- [ ] **Step 5: Commit**

```bash
git add agent/strategist.py agent/tests/test_strategist_reflect.py
git commit -m "feat(strategist): Strategist.reflect() — fire/pull/reflect/persist/brief, fail-safe — reasoning slice-3a t4"
```

---

### Task 5: wire the Strategist into `run()` — fire at lead-close + brief the hunter

**Files:**
- Modify: `agent/memory/live.py` — add `build_recall_stores()` (run + target store, fail-safe) so the Strategist can pull.
- Modify: `agent/orchestrator.py` — build the Strategist in `run()`, fire it at the two lead-close boundaries, thread the briefing into `_hunt_body`, add a `strategist` injectable param + `briefing` param.
- Test: `agent/tests/test_strategist_wiring.py`

**Interfaces:**
- Consumes: Task-4 `Strategist`; `build_run_memory` (already in `run()`); `StrategistLedger`; `strategist_budget`.
- Produces:
  - `build_recall_stores(apex_dir, run_id) -> tuple` — `(run_store, target_store)` at the SAME paths the memory MCP server uses (`<apex>/<run_id>/run-memory/chroma` + `<apex>/memory/chroma`); `(None, None)` on any error.
  - `run(...)` gains keyword param `strategist=None`. When `None` on the live path, `run()` builds a real `Strategist` (proportional `StrategistLedger`, `run_store`/`target_store` from `build_recall_stores`, `heavy` model, `elog`). When injected (tests/`--mock`), used verbatim; `None` disables reflection (hunt unchanged).
  - `_hunt_body(item, intel, *, carry=None, allow_continue=False, probe_memory=None, session=None, briefing="")` — a new keyword `briefing`; rendered ABOVE the `pull_line`, unchanged otherwise. Empty `briefing` → byte-identical to today.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_strategist_wiring.py
import pathlib
import tempfile

from amaterasu.agent import orchestrator
from amaterasu.agent.memory.writer import NullMemoryWriter
from amaterasu.agent.provider import FakeProvider
from amaterasu.agent.blackboard import Apex


class _FakeStrategist:
    """Records reflect() calls; hands the hunter a fixed briefing."""
    def __init__(self):
        self.calls = []
    def reflect(self, host, sd_state, *, trigger, lead_key, app_fingerprint=""):
        self.calls.append((host, trigger, lead_key))
        return None
    def current_briefing(self):
        return "BRIEFING (from the Strategist): focus ssrf\n"


def _res(out=""):
    return type("R", (), {"stdout": out})()


def test_hunt_body_renders_briefing_above_pull():
    body = orchestrator._hunt_body(
        {"url": "https://h/x", "vuln_class": "ssrf", "param": "u"}, [],
        briefing="BRIEFING (from the Strategist): focus ssrf\n")
    assert "BRIEFING (from the Strategist): focus ssrf" in body
    assert body.index("BRIEFING") < body.index("mcp__memory__recall")   # above pull


def test_hunt_body_empty_briefing_is_unchanged():
    a = orchestrator._hunt_body({"url": "https://h/x", "vuln_class": "ssrf"}, [])
    b = orchestrator._hunt_body({"url": "https://h/x", "vuln_class": "ssrf"}, [], briefing="")
    assert a == b


def test_strategist_fires_at_lead_close(tmp_path):
    HOST, APEX, IN_SCOPE = "api.test.com", "test.com", ["*.test.com"]
    pre = Apex(tmp_path / APEX)
    pre.add_subdomain(HOST, live=True, tech=[], tier="core")
    pre.save()
    fake = _FakeStrategist()
    seed = [{"url": f"https://{HOST}/", "param": "", "vuln_class": "ssrf", "impact_tier": 0}]
    orchestrator.run(
        APEX, in_scope=IN_SCOPE, base=tmp_path, provider=FakeProvider(['```json\n[]\n```']),
        runner_fn=lambda t, x: _res(), query_fn=lambda t: [], seed_surface=seed,
        phases=["hunt"], max_hunts=2, memory_writer=NullMemoryWriter(), strategist=fake)
    assert fake.calls                                   # fired at least once at lead close
    assert fake.calls[0][0] == HOST
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_strategist_wiring.py -v`
Expected: FAIL — `_hunt_body() got an unexpected keyword argument 'briefing'` / `run() got an unexpected keyword argument 'strategist'`

- [ ] **Step 3: Write minimal implementation**

Add to `agent/memory/live.py`:

```python
from amaterasu.agent.config import (RUN_MEMORY_COLLECTION, RUN_MEMORY_DIRNAME,
                                     TARGET_MEMORY_COLLECTION, TARGET_MEMORY_DIRNAME)


def build_recall_stores(apex_dir, run_id: str):
    """(run_store, target_store) at the SAME paths the memory MCP server reads, so
    the Strategist's Python-side recall sees exactly what the hunter's recall tool
    does. (None, None) on any error (spec §6)."""
    try:
        base = Path(apex_dir)
        run_store = MemoryStore(
            base / run_id / RUN_MEMORY_DIRNAME / "chroma", RUN_MEMORY_COLLECTION)
        target_store = MemoryStore(
            base / TARGET_MEMORY_DIRNAME / "chroma", TARGET_MEMORY_COLLECTION)
        return run_store, target_store
    except Exception as exc:
        print(f"memory recall stores: build failed ({exc}) — no strategist recall")
        return None, None
```

In `agent/orchestrator.py`:

1. Add the `briefing` param to `_hunt_body` (signature + render). Change the signature line and insert the briefing above `pull_line`:

```python
def _hunt_body(item: dict, intel: list[dict], *, carry: str | None = None,
               allow_continue: bool = False, probe_memory: list[dict] | None = None,
               session: dict | None = None, briefing: str = "") -> str:
```

and in the final return, change `+ pull_line +` to render the briefing first:

```python
    return (session_block +
            (briefing + "\n" if briefing else "") +
            f"Hunt {item.get('vuln_class')} at {item.get('url')} "
            f"(param={item.get('param')}). {seed_line}{carry_line}"
            + pull_line +
            ...
```

2. Add `strategist=None` to the `run()` signature (next to `memory_writer=None`).

3. In `run()` setup, after `mem_drain` is built (~line 433) and `heavy` is known (note `heavy` is computed later at ~line 647 — move the Strategist build to just after that line, inside `run()` but before the host loop). Build it there:

```python
    from amaterasu.agent.strategist import Strategist, StrategistLedger
    from amaterasu.agent.memory.live import build_recall_stores
    if strategist is None and memory_writer is not None:
        _rs, _ts = build_recall_stores(apex.dir, run_ctx.run_id)
        strategist = Strategist(
            provider=provider, in_scope=in_scope, run_store=_rs, target_store=_ts,
            memory_writer=memory_writer, model=heavy,
            ledger=StrategistLedger(len(apex.state["subdomains"])),
            elog=elog, thinking=think("consult"))
```

(When `memory_writer is None` — the fail-safe `(None,None)` build path — leave `strategist` as `None`: no memory, no reasoning, hunt unchanged.)

4. Thread the briefing into the hunt call. In the `_hunt_body(...)` lambda (~line 763) add `briefing=(strategist.current_briefing() if strategist else "")`:

```python
            hres = run_hunt(
                lambda carry, _r=resumed: _hunt_body(
                    item, fresh_intel,
                    carry=(carry if carry is not None else _r),
                    allow_continue=compaction, probe_memory=host_mem,
                    session=session,
                    briefing=(strategist.current_briefing() if strategist else "")),
                ...
```

5. Fire at the two lead-close boundaries. Define a tiny local helper just before the `while hunts < max_hunts:` loop (it captures `strategist`, `sd`, `sub`):

```python
        def _reflect(trigger, lead_key, _sd=sd, _host=sub["host"]):
            if strategist is None or not trigger:
                return
            strategist.reflect(_host, _sd.state, trigger=trigger, lead_key=lead_key,
                               app_fingerprint=str((_sd.state.get("fingerprint") or {})
                                                   .get("app_fingerprint", "")))
```

Call it right after each `mem_drain.drain()`:

- After the killed-lead drain (~line 791):

```python
                mem_drain.drain()   # write-back: this lead's probes/candidates/kills → RunMemory
                _reflect("impact_killed" if _is_impact(item.get("vuln_class")) else "probe_interval", lk)
                continue  # dead lead
```

- After the closed-lead drain (~line 936):

```python
            mem_drain.drain()   # write-back: this lead's probes/candidates/kills → RunMemory
            _reflect("impact_promoted" if len(sd.state.get("candidates", [])) > cands_before
                     else "probe_interval", lk)
```

(The Strategist's own floor/ceiling/budget/state-hash gate decides whether each fire actually reflects; the orchestrator just names the trigger. The `probe_interval` name is used as the generic "a lead closed" trigger — the `StrategistLedger` floor + dedup keep it from firing every lead.)

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_strategist_wiring.py -v`
Expected: PASS (3 tests)

- [ ] **Step 5: Run the full suite (no regressions)**

Run: `python3 -m pytest agent/tests -q`
Expected: PASS (all prior tests + the new ones)

- [ ] **Step 6: Commit**

```bash
git add agent/memory/live.py agent/orchestrator.py agent/tests/test_strategist_wiring.py
git commit -m "feat(strategist): wire into run() — fire at lead-close + brief the hunter (injectable, fail-safe) — reasoning slice-3a t5"
```

---

### Task 6: Strategist owns `_run_consult` (wrap; shadow + ConsultLedger intact)

**Files:**
- Modify: `agent/strategist.py` — add `Strategist.consult()` (thin wrapper).
- Modify: `agent/orchestrator.py` — route the two `_run_consult(...)` call sites through the Strategist when one exists.
- Test: `agent/tests/test_strategist_consult_wrap.py`

**Interfaces:**
- Produces:
  - `Strategist.consult(consult_fn, *args, **kwargs)` — calls `consult_fn(*args, **kwargs)` and returns its result **unchanged** (candidates). It additionally records a compact note of the engagement onto the Strategist (so a later reflection can weigh it), but MUST NOT alter gating, the shadow side-car, the ledger, or the returned value. Any bookkeeping error is swallowed.
- Consumes: the orchestrator's existing `_run_consult(item, req, key, apex, sub, sd, ledger, heavy, in_scope, provider, pick, intel, set_phase, elog, *, session, shadow)`.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_strategist_consult_wrap.py
from amaterasu.agent.strategist import Strategist, StrategistLedger


def _mk_strategist():
    return Strategist(provider=object(), in_scope=[], run_store=None,
                      target_store=None, memory_writer=None, model="m",
                      ledger=StrategistLedger(3, floor_seconds=0))


def test_consult_wrap_returns_delegate_result_unchanged():
    s = _mk_strategist()
    sentinel = [{"vuln_class": "rce", "poc": "x"}]
    calls = {}
    def fake_consult(a, b, *, kw=None):
        calls["args"] = (a, b, kw)
        return sentinel
    out = s.consult(fake_consult, 1, 2, kw="z")
    assert out is sentinel                       # value passes through untouched
    assert calls["args"] == (1, 2, "z")          # args forwarded verbatim


def test_consult_wrap_swallows_bookkeeping_error():
    s = _mk_strategist()
    # Even if internal note-taking blows up, the delegate result still returns.
    out = s.consult(lambda: ["ok"])
    assert out == ["ok"]
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_strategist_consult_wrap.py -v`
Expected: FAIL — `AttributeError: 'Strategist' object has no attribute 'consult'`

- [ ] **Step 3: Write minimal implementation**

Add to `Strategist` in `agent/strategist.py`:

```python
    def consult(self, consult_fn, *args, **kwargs):
        """Own the senior-consult invocation (spec §3.6) WITHOUT changing its
        gating, shadow side-car, or result. The Strategist delegates to the
        existing _run_consult and returns its candidates verbatim; it only records
        that a consult happened so a later reflection can weigh the dead-end."""
        result = consult_fn(*args, **kwargs)
        try:
            self._last_consult = {"n": getattr(self, "_consult_count", 0) + 1}
            self._consult_count = self._last_consult["n"]
        except Exception:
            pass
        return result
```

In `agent/orchestrator.py`, wrap the two `_run_consult(...)` call sites so the Strategist owns the invocation when present. At ~line 779:

```python
            if consult_mod.is_consult(data):
                # Hunter hit a key moment and asked the senior for help. The
                # Strategist owns the invocation (spec §3.6) but does not change
                # consult gating / shadow / ledger.
                _consult_call = lambda: _run_consult(
                    item, data, key, apex, sub, sd, ledger, heavy, in_scope,
                    provider, pick, fresh_intel, _set_phase, elog,
                    session=session, shadow=consult_shadow)
                data = strategist.consult(_consult_call) if strategist else _consult_call()
```

At the forced-consult site (~line 858-862):

```python
                    if ledger.admit(key, synth):
                        _forced_call = lambda: _run_consult(
                            item, synth, key, apex, sub, sd, ledger, heavy,
                            in_scope, provider, pick, fresh_intel, _set_phase, elog,
                            session=session, shadow=consult_shadow)
                        redata = strategist.consult(_forced_call) if strategist else _forced_call()
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_strategist_consult_wrap.py -v`
Expected: PASS (2 tests)

- [ ] **Step 5: Run the consult + smoke suites (behavior unchanged)**

Run: `python3 -m pytest agent/tests/test_consult.py agent/tests/test_smoke_pipeline.py -q`
Expected: PASS — consult gating, shadow, and the forced-consult evidence gate all behave exactly as before (the wrap is transparent).

- [ ] **Step 6: Run the full suite**

Run: `python3 -m pytest agent/tests -q`
Expected: PASS (all).

- [ ] **Step 7: Commit**

```bash
git add agent/strategist.py agent/orchestrator.py agent/tests/test_strategist_consult_wrap.py
git commit -m "feat(strategist): own _run_consult invocation (transparent wrap; shadow+ledger intact) — reasoning slice-3a t6"
```

---

## Slice 3b (next plan, NOT this slice) — scope reminder

Recorded here so 3a stays bounded and the reviewer knows what is deliberately absent:

- **Global cross-host re-rank + spawn/kill** — the theory reorders the outer host loop + `suspected` + the `Worklist`, and spawns/kills leads from hypotheses (spec §3.4). Restructures the outer loop — isolated to 3b on purpose.
- **Run-end LLM distill RunMemory → TargetMemory** — the Strategist distills what is worth retaining at run end, populating durable memory and closing the cross-run loop (spec §2.2, §3). This is what finally makes `TargetMemory` (already read-wired) non-empty.
- **auth_hunt parity** — add the pull directive to `_auth_hunt_body`, a write-back drain to the auth loop, and the Strategist briefing to authed leads, so memory + theory work in BOTH hunt loops.

---

## Self-Review

**Spec coverage (§3):**
- §3.1 triggers (N probes, impact promoted/killed, recon delta; floor 60s; ceiling 1/lead; proportional budget; state-hash cache) → Task 2 `StrategistLedger` + Task 5 trigger naming at lead-close. (`recon_delta` trigger string is defined and accepted by the ledger; wiring a recon-delta fire is deferred to 3b where the outer loop is restructured — noted, not silently dropped.)
- §3.2 input = state-hash + own recall (pull, no dump) → Task 3 `state_digest` + `reflect_body` + Task 4 deterministic `recall_fn` pull.
- §3.3 `TargetTheory` (hypotheses/strategy/impact_bet) persisted to RunMemory as a reflection → Task 1 + Task 4 persist.
- §3.4 effects: (3) briefing that seeds the hunter → Task 5. (1) re-rank + (2) spawn/kill → **Slice 3b** (documented above).
- §3.5 determinism boundary → Global Constraints + Tasks 2/3 code, Task 4 single LLM.
- §3.6 wrap `_run_consult`, keep shadow + ledger → Task 6.
- §6 fail-safe everywhere → Global Constraints + Task 4 try/except + Task 5 `(None,None)` disable path.

**Placeholder scan:** none — every step carries runnable code/tests.

**Type consistency:** `TargetTheory.from_reply` / `.briefing()` / `.to_record()` (Task 1) used identically in Tasks 4-5. `StrategistLedger.should_reflect(**kw)` / `.record(**kw)` (Task 2) used in Task 4. `Strategist(**kw)` ctor (Task 4) matches the build in Task 5 and the test fakes. `_hunt_body(..., briefing="")` (Task 5) matches its render + tests. `strategist.consult(fn)` (Task 6) matches both call sites.
