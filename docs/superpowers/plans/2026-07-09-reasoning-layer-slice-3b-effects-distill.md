# Reasoning Layer — Slice 3b (Strategist Effects + Distill + auth parity) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the Strategist's theory *act* on the hunt — globally re-rank remaining surface (focus-first, drop noise), spawn/kill leads cross-host, distill a run's memory into durable `TargetMemory` at run end, and bring the authenticated hunt loop up to parity (pull + write-back + briefing) — all deterministic effects over the theory, with the LLM used ONLY for the reflection (Slice 3a) and the one run-end distill.

**Architecture:** The Strategist already produces a `TargetTheory` at each reflection (Slice 3a); Slice 3b makes that theory *drive* the loop. A new `agent/strategist_effects.py` holds the deterministic application: a cross-host `PendingLeads` queue, `apply_theory_effects` (boost/drop the current Worklist + enqueue the theory's `next_leads` cross-host), and `reorder_hosts` (re-sort not-yet-hunted hosts by the theory's focus). `Worklist` gains `reprioritize`. `TargetTheory` gains a structured `next_leads` field (a new optional reflection output). The orchestrator applies effects right after `reflect()` returns a theory, drains pending leads at each host entry, and re-sorts the remaining-host tail at each host boundary. At run end (after both hunt loops), a **gated** `Strategist.distill()` runs one `MODEL_HEAVY` call to write durable `TargetMemory`. Finally `_auth_hunt_body` gets the pull directive + briefing and the auth loop gets a write-back drain. **Re-rank uses the light priority-hint mechanism (boost/deprioritize + tail re-sort), NOT a full outer-loop rewrite** — the loop's budget/resume/no-progress guarantees stay intact.

**Tech Stack:** Python 3; the Slice-3a `agent/strategist.py` (`TargetTheory`, `Strategist`, `reflect_body`); `agent/pivots.py` (`Worklist`, `Lead`, `make_lead`); `agent/memory/` (`MemoryStore`, `MemoryRecord`, `recall`); `agent/config.py`; `pytest`.

## Global Constraints

- **Package rooting:** imports are `amaterasu.<sub>`. Tests run INSIDE the repo (`cd amaterasu && python3 -m pytest agent/tests`); `conftest.py` roots imports — no `PYTHONPATH`.
- **`--mock` runs the whole pipeline offline.** Every new dependency is injectable / fail-safe; the mock path (a `None`/`NullMemoryWriter` strategist) applies NO effects and runs NO distill. No new embed/network on the mock path. (Slice 3a's `isinstance(memory_writer, MemoryWriter)` gate already ensures a mock run builds no real Strategist — do not weaken it.)
- **Fail-safe (spec §6):** absent/broken memory, budget exhausted, a malformed theory, an empty/absent `next_leads`, or any provider error → the hunt continues exactly as today; effects degrade to no-ops, distill degrades to a no-op. Never crashes. The reasoning layer is additive, never load-bearing.
- **Determinism boundary (spec §3.5):** applying the re-rank, boosting/dropping/spawning/killing leads, reordering hosts, gating the distill = **code, ZERO LLM**. The ONLY LLM calls are the Slice-3a reflection and the ONE run-end distill.
- **The Strategist NEVER confirms and NEVER sends attack traffic.** Effects only reorder/enqueue leads; every spawned lead is still scope-gated by `Worklist.push` and still runs through the SAME hunt → evidence gate → validate → post-PoC scope audit. The 3 deterministic safety gates are UNTOUCHED.
- **Every spawned/queued lead is scope-gated.** `Worklist.push` (existing) enforces `in_scope` + depth cap + dedup; `PendingLeads` drains THROUGH `worklist.push`, never around it. No effect may enqueue an out-of-scope host.
- **The hunt loop's budget/resume/no-progress guarantees are preserved.** Host-order re-rank only re-sorts the not-yet-hunted TAIL of the remaining-host list; it never re-visits a hunted host, never changes `max_hunts`, `hunts`, `unhunted`, or the `inflight_hunt` resume. The per-host `for`-body is unchanged except for indexed iteration.
- **The briefing / any new prompt text MUST NOT instruct chrome use** (`mcp__chrome__*` leaks the real host IP; no host VPN). Note: `_auth_hunt_body` ALREADY references "chrome-devtools navigation" (pre-existing SP3 text) — the parity additions in Task 7 must NOT add or expand chrome usage; leave the existing text as-is (its fix is tracked separately) and add only the pull/briefing lines.
- **Distill model is `MODEL_HEAVY`** (the run's `heavy`), gated: it runs only when the run produced signal — `≥1 confirmed finding OR ≥ DISTILL_MIN_REFLECTIONS reflections`. One call per run, fail-safe.
- **`next_leads` is bounded.** A reflection may propose at most `THEORY_MAX_SPAWN` (config) concrete leads per reflection; excess is truncated deterministically before enqueue, so a runaway LLM reply can't flood the worklist.
- **Do NOT touch** the scope gate, ROE, evidence gate, replay/diff, or the consult path. Slice 3b only adds theory-driven ordering + spawn/kill + distill + auth parity.

---

### Task 1: `TargetTheory.next_leads` + reflection schema extension

**Files:**
- Modify: `agent/strategist.py` — `TargetTheory` (new `next_leads` field + accessors) + `reflect_body` (schema).
- Modify: `agent/config.py` — `THEORY_MAX_SPAWN`.
- Test: `agent/tests/test_theory_next_leads.py`

**Interfaces:**
- Consumes: existing `TargetTheory` (Slice 3a), `agent/config.THEORY_MAX_SPAWN`.
- Produces:
  - `config.THEORY_MAX_SPAWN = 3` — max concrete leads a single reflection may spawn.
  - `TargetTheory.next_leads: list[dict]` — new field (default `[]`); each item is a `{host,url,param,vuln_class,why}` dict. `from_reply` parses `data["next_leads"]` when it is a list, keeping only dict items, truncated to `THEORY_MAX_SPAWN`.
  - `TargetTheory.boost_class() -> str` — `strategy.get("focus_class","")` (stripped).
  - `TargetTheory.drop_classes() -> set[str]` — lowercased set from `strategy.get("deprioritized", [])` (empty set if absent/not a list).
  - `reflect_body(...)` — the JSON schema gains an optional `"next_leads":[{"host":str,"url":str,"param":str,"vuln_class":str,"why":str}]` line described as "at most a few concrete probes to hunt next — may target ANY in-scope host you have evidence for". No chrome mention.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_theory_next_leads.py
from amaterasu.agent.strategist import TargetTheory, reflect_body


def test_next_leads_parsed_and_truncated():
    reply = {"strategy": {"focus_class": "SSRF", "deprioritized": ["XSS", "csrf"]},
             "next_leads": [
                 {"host": "a.acme.com", "url": "https://a.acme.com/img", "param": "u",
                  "vuln_class": "ssrf", "why": "next.js image proxy"},
                 {"host": "b.acme.com", "url": "https://b.acme.com/x", "param": "q",
                  "vuln_class": "ssrf", "why": "same stack"},
                 {"host": "c.acme.com", "url": "https://c.acme.com/y", "param": "r",
                  "vuln_class": "ssrf", "why": "same"},
                 {"host": "d.acme.com", "url": "https://d.acme.com/z", "param": "s",
                  "vuln_class": "ssrf", "why": "overflow past cap"}]}
    t = TargetTheory.from_reply(reply)
    assert len(t.next_leads) == 3                 # truncated to THEORY_MAX_SPAWN
    assert t.next_leads[0]["host"] == "a.acme.com"


def test_boost_and_drop_accessors_normalize():
    t = TargetTheory.from_reply({"strategy": {"focus_class": "SSRF",
                                              "deprioritized": ["XSS", "CSRF"]}})
    assert t.boost_class() == "SSRF"
    assert t.drop_classes() == {"xss", "csrf"}


def test_next_leads_absent_or_malformed_is_empty():
    assert TargetTheory.from_reply({"strategy": {"focus_class": "x"}}).next_leads == []
    assert TargetTheory.from_reply({"next_leads": "nope"}).next_leads == []
    assert TargetTheory.from_reply({"next_leads": [1, "x", {"host": "h", "url": "u"}]}
                                   ).next_leads == [{"host": "h", "url": "u"}]


def test_reflect_body_advertises_next_leads_no_chrome():
    body = reflect_body("h", "DIGEST", [])
    assert "next_leads" in body
    assert "chrome" not in body.lower()
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_theory_next_leads.py -v`
Expected: FAIL — `AttributeError: 'TargetTheory' object has no attribute 'next_leads'`

- [ ] **Step 3: Write minimal implementation**

In `agent/config.py` (near `PROBE_MEMORY_CAP`):

```python
THEORY_MAX_SPAWN = 3   # max concrete leads a single Strategist reflection may spawn
```

In `agent/strategist.py` — add to the `TargetTheory` dataclass fields (after `impact_bet`):

```python
    next_leads: list[dict] = field(default_factory=list)
```

Import the cap at the top of `strategist.py` (with the other config imports):

```python
from amaterasu.agent.config import THEORY_MAX_SPAWN
```

In `TargetTheory.from_reply`, after building `bet`, parse `next_leads` and pass it in:

```python
        raw_leads = data.get("next_leads")
        leads = [x for x in raw_leads if isinstance(x, dict)][:THEORY_MAX_SPAWN] \
            if isinstance(raw_leads, list) else []
        return cls(
            hypotheses=hyps if isinstance(hyps, list) else [],
            strategy=strat if isinstance(strat, dict) else {},
            impact_bet=bet if isinstance(bet, dict) else {},
            next_leads=leads,
        )
```

Add the accessors to `TargetTheory`:

```python
    def boost_class(self) -> str:
        return str(self.strategy.get("focus_class", "")).strip()

    def drop_classes(self) -> set[str]:
        dp = self.strategy.get("deprioritized", [])
        return {str(c).strip().lower() for c in dp if str(c).strip()} \
            if isinstance(dp, list) else set()
```

In `reflect_body`, extend the requested JSON schema — add the `next_leads` line inside the returned schema string (before the closing `}` guidance):

```python
        '"impact_bet":{"claim":str,"needs_to_confirm":str},'
        '"next_leads":[{"host":str,"url":str,"param":str,"vuln_class":str,"why":str}]}\n'
        "Pick ONE focus_class the hunter should pursue next and the impact_bet worth "
        "proving. In next_leads, name at most a few CONCRETE probes to hunt next — each "
        "may target ANY in-scope host you already have evidence for. Be concrete and short."
```

(Replace the existing final schema line + trailing guidance sentence with the above; keep the rest of `reflect_body` unchanged.)

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_theory_next_leads.py -v`
Expected: PASS (4 tests)

- [ ] **Step 5: Run the Slice-3a theory/prompt tests (no regression)**

Run: `python3 -m pytest agent/tests/test_target_theory.py agent/tests/test_strategist_prompt.py -q`
Expected: PASS — the added field/schema does not break Slice-3a assertions.

- [ ] **Step 6: Commit**

```bash
git add agent/strategist.py agent/config.py agent/tests/test_theory_next_leads.py
git commit -m "feat(strategist): TargetTheory.next_leads + boost/drop accessors + reflection schema (slice-3b t1)"
```

---

### Task 2: `Worklist.reprioritize` — boost focus, kill deprioritized

**Files:**
- Modify: `agent/pivots.py` — add `Worklist.reprioritize`.
- Test: `agent/tests/test_worklist_reprioritize.py`

**Interfaces:**
- Consumes: existing `Worklist`, `Lead`, `make_lead`, `config.impact_weight`.
- Produces:
  - `Worklist.reprioritize(*, boost_class: str = "", drop_classes: set[str] | None = None, boost_bonus: float = 1.0) -> int` — rebuilds the heap: leads whose `vuln_class` (lowercased) is in `drop_classes` are REMOVED (killed) and their keys retained in `self._queued` so they are never re-enqueued; leads whose `vuln_class` equals `boost_class` (lowercased, non-empty) get `priority -= boost_bonus` (pops earlier — heap is a min-heap of negated scores). Returns the count of killed leads. Leaves `_is_tested`/`_in_scope` untouched. A no-op (`boost_class=""`, no `drop_classes`) changes nothing.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_worklist_reprioritize.py
from amaterasu.agent.pivots import Worklist, make_lead


def _wl(*leads):
    return Worklist(list(leads), is_tested=lambda k: False, in_scope=lambda h: True)


def test_boost_pulls_focus_class_to_front():
    a = make_lead(url="https://h/a", host="h", vuln_class="xss")
    b = make_lead(url="https://h/b", host="h", vuln_class="ssrf")
    wl = _wl(a, b)
    wl.reprioritize(boost_class="ssrf")
    assert wl.pop().vuln_class == "ssrf"          # boosted past xss


def test_drop_kills_deprioritized_and_blocks_reenqueue():
    a = make_lead(url="https://h/a", host="h", vuln_class="xss")
    b = make_lead(url="https://h/b", host="h", vuln_class="ssrf")
    wl = _wl(a, b)
    killed = wl.reprioritize(drop_classes={"xss"})
    assert killed == 1
    remaining = [wl.pop(), wl.pop()]
    assert remaining[0].vuln_class == "ssrf" and remaining[1] is None
    # a re-push of the killed lead is rejected (key retained in _queued)
    assert wl.push(a) is False


def test_noop_reprioritize_preserves_order():
    a = make_lead(url="https://h/a", host="h", vuln_class="rce")   # impact -> higher score
    b = make_lead(url="https://h/b", host="h", vuln_class="xss")
    wl = _wl(a, b)
    wl.reprioritize()
    assert wl.pop().vuln_class == "rce"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_worklist_reprioritize.py -v`
Expected: FAIL — `AttributeError: 'Worklist' object has no attribute 'reprioritize'`

- [ ] **Step 3: Write minimal implementation**

Add to `Worklist` in `agent/pivots.py` (after `pop`):

```python
    def reprioritize(self, *, boost_class: str = "", drop_classes=None,
                     boost_bonus: float = 1.0) -> int:
        """Re-order the queue from a Strategist theory: kill deprioritized-class
        leads (their keys stay in _queued so they never re-enqueue) and pull the
        focus class to the front. Deterministic; does not change scope/tested."""
        drop = {c.strip().lower() for c in (drop_classes or set())}
        boost = (boost_class or "").strip().lower()
        killed = 0
        kept: list[Lead] = []
        for lead in self._heap:
            vc = (lead.vuln_class or "").strip().lower()
            if vc in drop:
                killed += 1
                continue                       # dropped; key remains in _queued
            if boost and vc == boost:
                lead.priority -= boost_bonus   # smaller => pops earlier (min-heap)
            kept.append(lead)
        heapq.heapify(kept)
        self._heap = kept
        return killed
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_worklist_reprioritize.py -v`
Expected: PASS (3 tests)

- [ ] **Step 5: Commit**

```bash
git add agent/pivots.py agent/tests/test_worklist_reprioritize.py
git commit -m "feat(pivots): Worklist.reprioritize — theory-driven boost/kill (slice-3b t2)"
```

---

### Task 3: `PendingLeads` cross-host queue + `apply_theory_effects`

**Files:**
- Create: `agent/strategist_effects.py`
- Test: `agent/tests/test_strategist_effects.py`

**Interfaces:**
- Consumes: `agent/pivots.py` `make_lead`, `Worklist`; the Task-1 `TargetTheory`.
- Produces:
  - `PendingLeads` — a cross-host lead buffer. `add(host: str, leads: list[Lead]) -> None`; `drain(host: str) -> list[Lead]` (returns + clears that host's leads; `[]` if none). Deterministic, no scope logic (scope is enforced at `worklist.push` on drain).
  - `apply_theory_effects(theory, *, worklist, pending, current_host: str, make_lead_fn=make_lead) -> dict` — deterministic application of one theory to the live loop:
    1. `killed = worklist.reprioritize(boost_class=theory.boost_class(), drop_classes=theory.drop_classes())`
    2. for each `nl` in `theory.next_leads`: build a `Lead` (via `make_lead_fn`, `case="theory"`, `signal=True`); if its host == `current_host` → `worklist.push(lead)` (scope-gated); else `pending.add(host, [lead])`.
    Returns `{"killed": int, "spawned_here": int, "spawned_pending": int}`. Never raises (wrap; on error return zeros).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_strategist_effects.py
from amaterasu.agent.pivots import Worklist, make_lead
from amaterasu.agent.strategist import TargetTheory
from amaterasu.agent.strategist_effects import PendingLeads, apply_theory_effects


def _wl(*leads):
    return Worklist(list(leads), is_tested=lambda k: False, in_scope=lambda h: True)


def test_pending_add_and_drain_is_per_host():
    p = PendingLeads()
    p.add("b.acme.com", [make_lead(url="https://b.acme.com/x", host="b.acme.com")])
    assert p.drain("a.acme.com") == []
    got = p.drain("b.acme.com")
    assert len(got) == 1 and got[0].host == "b.acme.com"
    assert p.drain("b.acme.com") == []              # cleared after drain


def test_apply_effects_boosts_kills_and_routes_spawns():
    here = make_lead(url="https://a.acme.com/1", host="a.acme.com", vuln_class="xss")
    wl = _wl(here)
    pending = PendingLeads()
    theory = TargetTheory.from_reply({
        "strategy": {"focus_class": "ssrf", "deprioritized": ["xss"]},
        "next_leads": [
            {"host": "a.acme.com", "url": "https://a.acme.com/img", "param": "u", "vuln_class": "ssrf"},
            {"host": "b.acme.com", "url": "https://b.acme.com/x", "param": "q", "vuln_class": "ssrf"}]})
    out = apply_theory_effects(theory, worklist=wl, pending=pending, current_host="a.acme.com")
    assert out["killed"] == 1                         # xss dropped
    assert out["spawned_here"] == 1                   # a.acme.com lead into worklist
    assert out["spawned_pending"] == 1               # b.acme.com lead into pending
    assert wl.pop().vuln_class == "ssrf"             # the spawned focus lead is hunted
    assert len(pending.drain("b.acme.com")) == 1


def test_apply_effects_out_of_scope_spawn_here_is_gated():
    wl = Worklist([], is_tested=lambda k: False, in_scope=lambda h: h == "a.acme.com")
    pending = PendingLeads()
    theory = TargetTheory.from_reply({"next_leads": [
        {"host": "a.acme.com", "url": "https://evil.com/x", "param": "q", "vuln_class": "ssrf"}]})
    # url host (evil.com) is out of scope -> push rejects it
    out = apply_theory_effects(theory, worklist=wl, pending=pending, current_host="a.acme.com")
    assert out["spawned_here"] == 0
    assert wl.pop() is None
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_strategist_effects.py -v`
Expected: FAIL — `ModuleNotFoundError: amaterasu.agent.strategist_effects`

- [ ] **Step 3: Write minimal implementation**

```python
# agent/strategist_effects.py
"""Deterministic application of a Strategist TargetTheory to the live hunt loop
(spec §3.4). ZERO LLM: boost/kill the current Worklist, route the theory's
concrete next_leads to the right host (current worklist or a cross-host pending
queue), all scope-gated through Worklist.push. Never raises — a bad theory
degrades to a no-op so the hunt is never blocked."""
from __future__ import annotations

from amaterasu.agent.pivots import Lead, make_lead


class PendingLeads:
    """Cross-host buffer: a hypothesis formed while hunting host A can spawn a lead
    for host B; it waits here until B is hunted. Scope is enforced when B drains
    these into its Worklist (via Worklist.push), never here."""

    def __init__(self):
        self._by_host: dict[str, list[Lead]] = {}

    def add(self, host: str, leads: list[Lead]) -> None:
        if not host or not leads:
            return
        self._by_host.setdefault(host, []).extend(leads)

    def drain(self, host: str) -> list[Lead]:
        return self._by_host.pop(host, [])


def _lead_from(nl: dict, make_lead_fn) -> Lead | None:
    url = str(nl.get("url", "")).strip()
    host = str(nl.get("host", "")).strip()
    if not url or not host:
        return None
    return make_lead_fn(url=url, host=host, param=str(nl.get("param", "")),
                        vuln_class=str(nl.get("vuln_class", "")),
                        case="theory", signal=True)


def apply_theory_effects(theory, *, worklist, pending, current_host,
                         make_lead_fn=make_lead) -> dict:
    out = {"killed": 0, "spawned_here": 0, "spawned_pending": 0}
    if theory is None:
        return out
    try:
        out["killed"] = worklist.reprioritize(
            boost_class=theory.boost_class(), drop_classes=theory.drop_classes())
        for nl in theory.next_leads:
            if not isinstance(nl, dict):
                continue
            lead = _lead_from(nl, make_lead_fn)
            if lead is None:
                continue
            if lead.host == current_host:
                if worklist.push(lead):
                    out["spawned_here"] += 1
            else:
                pending.add(lead.host, [lead])
                out["spawned_pending"] += 1
    except Exception as exc:   # spec §6 — effects are never load-bearing
        print(f"strategist effects: apply failed ({exc}) — skipped")
    return out
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_strategist_effects.py -v`
Expected: PASS (3 tests)

- [ ] **Step 5: Commit**

```bash
git add agent/strategist_effects.py agent/tests/test_strategist_effects.py
git commit -m "feat(strategist): PendingLeads cross-host queue + apply_theory_effects (scope-gated, fail-safe) (slice-3b t3)"
```

---

### Task 4: `reorder_hosts` — theory-driven host-order re-rank

**Files:**
- Modify: `agent/strategist_effects.py` — add `reorder_hosts`.
- Test: `agent/tests/test_reorder_hosts.py`

**Interfaces:**
- Produces:
  - `reorder_hosts(remaining: list[dict], theory, *, score_fn, subdomain_state_fn) -> list[dict]` — stable re-sort of the not-yet-hunted host records `remaining` by a key `(theory_bonus, score_fn(host))` descending. `theory_bonus` = `1.0` when the theory's `boost_class()` appears in that host's `suspected` vuln_classes (via `subdomain_state_fn(host) -> state dict`), else `0.0`. When `theory is None` or `boost_class()` is empty, returns `remaining` unchanged (stable). Never raises (on error returns `remaining` unchanged).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_reorder_hosts.py
from amaterasu.agent.strategist import TargetTheory
from amaterasu.agent.strategist_effects import reorder_hosts


def test_focus_host_rises_above_higher_raw_score():
    remaining = [{"host": "hi.acme.com"}, {"host": "lo.acme.com"}]
    # hi has higher raw score, but lo has the focus class in suspected
    scores = {"hi.acme.com": 0.9, "lo.acme.com": 0.1}
    states = {"hi.acme.com": {"suspected": [{"vuln_class": "xss"}]},
              "lo.acme.com": {"suspected": [{"vuln_class": "ssrf"}]}}
    theory = TargetTheory.from_reply({"strategy": {"focus_class": "ssrf"}})
    out = reorder_hosts(remaining, theory,
                        score_fn=lambda h: scores[h],
                        subdomain_state_fn=lambda h: states[h])
    assert [r["host"] for r in out] == ["lo.acme.com", "hi.acme.com"]


def test_no_theory_preserves_order():
    remaining = [{"host": "a"}, {"host": "b"}]
    out = reorder_hosts(remaining, None, score_fn=lambda h: 0.0,
                        subdomain_state_fn=lambda h: {})
    assert out == remaining


def test_empty_focus_preserves_order():
    remaining = [{"host": "a"}, {"host": "b"}]
    theory = TargetTheory.from_reply({"strategy": {"why": "no focus"}})
    out = reorder_hosts(remaining, theory, score_fn=lambda h: 0.0,
                        subdomain_state_fn=lambda h: {})
    assert out == remaining
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_reorder_hosts.py -v`
Expected: FAIL — `ImportError: cannot import name 'reorder_hosts'`

- [ ] **Step 3: Write minimal implementation**

Add to `agent/strategist_effects.py`:

```python
def reorder_hosts(remaining, theory, *, score_fn, subdomain_state_fn):
    """Re-sort the not-yet-hunted host tail so hosts whose `suspected` contains the
    theory's focus_class rise (then by raw score_fn). Stable, deterministic; a no-op
    when there is no focus. Never raises — degrade to the input order."""
    if theory is None:
        return remaining
    focus = theory.boost_class().lower()
    if not focus:
        return remaining
    try:
        def _bonus(rec):
            st = subdomain_state_fn(rec["host"]) or {}
            classes = {str(s.get("vuln_class", "")).strip().lower()
                       for s in (st.get("suspected", []) or [])}
            return 1.0 if focus in classes else 0.0
        return sorted(remaining,
                      key=lambda rec: (_bonus(rec), score_fn(rec["host"])),
                      reverse=True)
    except Exception as exc:
        print(f"strategist effects: reorder_hosts failed ({exc}) — original order")
        return remaining
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_reorder_hosts.py -v`
Expected: PASS (3 tests)

- [ ] **Step 5: Commit**

```bash
git add agent/strategist_effects.py agent/tests/test_reorder_hosts.py
git commit -m "feat(strategist): reorder_hosts — theory-driven host-order re-rank (stable, fail-safe) (slice-3b t4)"
```

---

### Task 5: wire effects into `run()` — apply after reflect, drain pending, re-sort host tail

**Files:**
- Modify: `agent/orchestrator.py` — the unauth hunt loop (`run()`).
- Test: `agent/tests/test_effects_wiring.py`

**Interfaces:**
- Consumes: Task-3 `PendingLeads` + `apply_theory_effects`; Task-4 `reorder_hosts`; the Slice-3a `strategist` local.
- Produces: behavioral wiring only (no new public API). Specifically:
  - A `PendingLeads()` instance created once per run, before the host loop.
  - The outer `for sub in sorted(...)` becomes an indexed `while` over a mutable `remaining` list (same initial sort). After each host's `sd.save()`, the not-yet-hunted TAIL is re-sorted via `reorder_hosts(...)` using `strategist.current_theory`.
  - At host entry, `pending.drain(host)` leads are pushed into that host's `worklist` (scope-gated).
  - The `_reflect` helper captures the reflect RESULT (a `TargetTheory | None`) and calls `apply_theory_effects(theory, worklist=worklist, pending=pending, current_host=host)` when a theory is produced. (`worklist` is in scope at both `_reflect` call sites.)

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_effects_wiring.py
import pathlib
from amaterasu.agent import orchestrator
from amaterasu.agent.blackboard import Apex
from amaterasu.agent.memory.writer import NullMemoryWriter
from amaterasu.agent.provider import FakeProvider


def _res(out=""):
    return type("R", (), {"stdout": out})()


class _SpawnStrategist:
    """A fake strategist whose one reflection spawns a cross-host pending lead and
    boosts a class, so wiring can be asserted without an LLM."""
    def __init__(self):
        from amaterasu.agent.strategist import TargetTheory
        self._theory = TargetTheory.from_reply({
            "strategy": {"focus_class": "ssrf"},
            "next_leads": [{"host": "api.test.com", "url": "https://api.test.com/spawned",
                            "param": "u", "vuln_class": "ssrf"}]})
        self.applied = 0
    def reflect(self, host, sd_state, *, trigger, lead_key, app_fingerprint=""):
        self.applied += 1
        return self._theory
    def current_briefing(self):
        return ""
    @property
    def current_theory(self):
        return self._theory


def test_theory_spawn_lands_and_is_hunted(tmp_path):
    HOST, APEX, IN = "api.test.com", "test.com", ["*.test.com"]
    pre = Apex(tmp_path / APEX)
    pre.add_subdomain(HOST, live=True, tech=[], tier="core")
    pre.save()
    # Record every hunt URL the provider is asked about.
    seen = []
    class _Rec(FakeProvider):
        def complete(self, prompt, **kw):
            seen.append(prompt)
            return "```json\n[]\n```"
    seed = [{"url": f"https://{HOST}/", "param": "", "vuln_class": "ssrf", "impact_tier": 0}]
    orchestrator.run(
        APEX, in_scope=IN, base=tmp_path, provider=_Rec([]),
        runner_fn=lambda t, x: _res(), query_fn=lambda t: [], seed_surface=seed,
        phases=["hunt"], max_hunts=5, memory_writer=NullMemoryWriter(),
        strategist=_SpawnStrategist())
    hunt_prompts = [p for p in seen if "# ROLE: hunt\n" in p]
    assert any("/spawned" in p for p in hunt_prompts)   # the theory-spawned lead was hunted
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_effects_wiring.py -v`
Expected: FAIL — the spawned `/spawned` URL is never hunted (effects not wired yet).

- [ ] **Step 3: Write minimal implementation**

In `agent/orchestrator.py`, at the top of the changed region add the import (with the other local imports inside `run()` or at module top alongside `pivots_mod`):

```python
    from amaterasu.agent.strategist_effects import (PendingLeads,
                                                    apply_theory_effects, reorder_hosts)
    pending = PendingLeads()
```

(Place `pending = PendingLeads()` just before the host loop, next to `unhunted = 0`.)

Convert the outer host loop from `for sub in sorted(...)` to an indexed, re-sortable walk. Replace:

```python
    for sub in sorted(apex.state["subdomains"],
                      key=lambda s: _host_signal_score(
                          apex.subdomain(s["host"]).state.get("fingerprint") or {}),
                      reverse=True):
```

with:

```python
    def _host_score(h):
        return _host_signal_score(apex.subdomain(h).state.get("fingerprint") or {})
    remaining = sorted(apex.state["subdomains"], key=lambda s: _host_score(s["host"]),
                       reverse=True)
    _hi = 0
    while _hi < len(remaining):
        sub = remaining[_hi]
        _hi += 1
```

(Everything inside the loop body stays the same — it is now indented under the `while` instead of the `for`. `continue` still works.)

At host entry, after `worklist = pivots_mod.Worklist(...)` is built, drain any pending cross-host leads into it:

```python
        for _pl in pending.drain(sub["host"]):
            worklist.push(_pl)   # scope-gated by push
```

Update the `_reflect` helper to apply effects with the returned theory (it must also capture `worklist` — define `_reflect` AFTER `worklist` exists, or pass `worklist` in). Replace the existing `_reflect` with:

```python
        def _reflect(trigger, lead_key, _sd=sd, _host=sub["host"], _wl=worklist):
            if strategist is None or not trigger:
                return
            theory = strategist.reflect(
                _host, _sd.state, trigger=trigger, lead_key=lead_key,
                app_fingerprint=str((_sd.state.get("fingerprint") or {})
                                    .get("app_fingerprint", "")))
            if theory is not None:
                apply_theory_effects(theory, worklist=_wl, pending=pending,
                                     current_host=_host)
```

After the host's `sd.save()` (end of the `while hunts < max_hunts` block), re-sort the not-yet-hunted tail:

```python
        sd.save()
        if strategist is not None and strategist.current_theory is not None:
            remaining[_hi:] = reorder_hosts(
                remaining[_hi:], strategist.current_theory,
                score_fn=_host_score,
                subdomain_state_fn=lambda h: apex.subdomain(h).state)
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_effects_wiring.py -v`
Expected: PASS

- [ ] **Step 5: Run the full suite (this touches the live loop)**

Run: `python3 -m pytest agent/tests -q`
Expected: PASS (all prior + new). Pay attention to the smoke + resume + budget tests — the indexed-walk refactor must not change their outcomes.

- [ ] **Step 6: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_effects_wiring.py
git commit -m "feat(strategist): wire theory effects into run() — apply/spawn/drain/reorder (slice-3b t5)"
```

---

### Task 6: run-end gated distill RunMemory → TargetMemory

**Files:**
- Modify: `agent/strategist.py` — add `Strategist.distill`.
- Modify: `agent/config.py` — `DISTILL_MIN_REFLECTIONS`.
- Modify: `agent/orchestrator.py` — call distill at run end (after auth_hunt, before `apex.rollup()`).
- Test: `agent/tests/test_strategist_distill.py`

**Interfaces:**
- Consumes: the Slice-3a `Strategist` (`run_store`, `target_store`, `memory_writer`, `model`, `_run_agent`); `MemoryRecord`; `run_store.count()`/`search`.
- Produces:
  - `config.DISTILL_MIN_REFLECTIONS = 2` — a run with fewer reflections and no confirmed finding is not worth distilling.
  - `Strategist.distill(*, confirmed_count: int, apex_host: str) -> int` — GATED: returns `0` immediately unless `confirmed_count >= 1` OR the Strategist reflected at least `DISTILL_MIN_REFLECTIONS` times this run. When it runs: pull the run's reflections/records from `run_store` (a bounded `search` for the target theory), build a `distill_body(...)`, make ONE `run_agent("strategist", body, ..., tools_on=False, model=self.model)` call, parse a JSON list of durable claims, write each as a `kind="target-theory"` `MemoryRecord` to `self.target_store`. Returns the count written. NEVER raises; any error → `0`. Requires `target_store`; if `None` → `0`.
  - The Strategist counts its own successful reflections (a `self._reflections` counter incremented in `reflect()` when a theory is produced) so `distill` can gate on it.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_strategist_distill.py
from amaterasu.agent.strategist import Strategist, StrategistLedger


class _Store:
    def __init__(self, hits=None):
        self.added = []
        self._hits = hits or []
    def add(self, recs):
        self.added.extend(recs)
    def search(self, q, k):
        return self._hits


def _mk(target_store, run_agent_fn, reflections=0):
    s = Strategist(provider=object(), in_scope=[], run_store=_Store(),
                   target_store=target_store, memory_writer=None, model="m",
                   ledger=StrategistLedger(9, floor_seconds=0),
                   run_agent_fn=run_agent_fn, recall_fn=lambda *a, **k: [])
    s._reflections = reflections
    return s


def _distill_reply(*a, **k):
    return {"data": [{"claim": "image-proxy SSRF confirmed on v14",
                      "vuln_class": "ssrf", "text": "durable note"}], "raw": ""}


def test_distill_gated_out_when_no_signal():
    ts = _Store()
    s = _mk(ts, _distill_reply, reflections=1)          # <2 reflections, 0 confirmed
    assert s.distill(confirmed_count=0, apex_host="acme.com") == 0
    assert ts.added == []


def test_distill_runs_on_confirmed_finding():
    ts = _Store()
    s = _mk(ts, _distill_reply, reflections=0)
    n = s.distill(confirmed_count=1, apex_host="acme.com")
    assert n == 1
    assert ts.added[0].kind == "target-theory"


def test_distill_runs_on_enough_reflections():
    ts = _Store()
    s = _mk(ts, _distill_reply, reflections=2)
    assert s.distill(confirmed_count=0, apex_host="acme.com") == 1


def test_distill_no_target_store_is_zero():
    s = _mk(None, _distill_reply, reflections=5)
    assert s.distill(confirmed_count=9, apex_host="acme.com") == 0


def test_distill_swallows_provider_error():
    ts = _Store()
    def boom(*a, **k):
        raise RuntimeError("down")
    s = _mk(ts, boom, reflections=5)
    assert s.distill(confirmed_count=1, apex_host="acme.com") == 0
    assert ts.added == []
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_strategist_distill.py -v`
Expected: FAIL — `AttributeError: 'Strategist' object has no attribute 'distill'`

- [ ] **Step 3: Write minimal implementation**

In `agent/config.py`:

```python
DISTILL_MIN_REFLECTIONS = 2   # a run with fewer reflections + no confirmed isn't worth distilling
```

In `agent/strategist.py` — initialize the counter in `Strategist.__init__` (`self._reflections = 0`) and increment it in `reflect()` right after `self.current_theory = theory` (a theory was produced). Add the import `from amaterasu.agent.config import DISTILL_MIN_REFLECTIONS` and a `distill_body` + method:

```python
def distill_body(apex_host: str, memory_hits: list[dict]) -> str:
    lines = "\n".join(f"- {str(h.get('claim',''))[:120]}" for h in memory_hits) \
        or "(no reflections recorded)"
    return (
        f"You are closing out a hunt run on {apex_host}. Below is this run's working "
        f"memory (hypotheses, dead-ends, findings):\n{lines}\n\n"
        "Distill ONLY what is worth remembering for the NEXT run of this same target: "
        "durable dead-ends (with why), still-open high-value hypotheses, confirmed "
        "weaknesses. Drop run-specific noise. Return a ```json``` array of objects "
        '{"claim":str,"vuln_class":str,"text":str}. Keep it short and concrete.')
```

```python
    def distill(self, *, confirmed_count: int, apex_host: str) -> int:
        if self.target_store is None:
            return 0
        if confirmed_count < 1 and self._reflections < DISTILL_MIN_REFLECTIONS:
            return 0
        try:
            hits = []
            try:
                hits = self.run_store.search(f"{apex_host} theory hypotheses dead ends", 20)
            except Exception:
                hits = []
            res = self._run_agent("strategist", distill_body(apex_host, hits),
                                  self.in_scope, provider=self.provider,
                                  model=self.model, thinking=self._thinking,
                                  tools_on=False)
            items = res.get("data") if isinstance(res, dict) else None
            if not isinstance(items, list):
                return 0
            recs = []
            for it in items:
                if not isinstance(it, dict):
                    continue
                recs.append(MemoryRecord(
                    host=apex_host, vuln_class=str(it.get("vuln_class", "")),
                    kind="target-theory", claim=str(it.get("claim", "") or "theory"),
                    text=str(it.get("text", ""))[:800], ts=_now_iso()))
            if recs:
                self.target_store.add(recs)
            if self.elog is not None:
                try:
                    self.elog.emit("distill", host=apex_host, phase="report",
                                   detail={"written": len(recs)})
                except Exception:
                    pass
            return len(recs)
        except Exception as exc:   # spec §6 — distill is never load-bearing
            print(f"strategist: distill failed ({exc}) — nothing written to TargetMemory")
            return 0
```

In `agent/orchestrator.py`, at run end — after the `auth_hunt` block and BEFORE `apex.rollup()` — call distill:

```python
    if strategist is not None:
        strategist.distill(confirmed_count=len(apex.state.get("confirmed", [])),
                           apex_host=apex_host)
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_strategist_distill.py -v`
Expected: PASS (5 tests)

- [ ] **Step 5: Run the reflect + wiring tests (counter didn't break Slice 3a)**

Run: `python3 -m pytest agent/tests/test_strategist_reflect.py agent/tests/test_strategist_wiring.py -q`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add agent/strategist.py agent/config.py agent/orchestrator.py agent/tests/test_strategist_distill.py
git commit -m "feat(strategist): run-end gated distill RunMemory->TargetMemory (slice-3b t6)"
```

---

### Task 7: auth_hunt parity — pull directive + briefing + write-back drain

**Files:**
- Modify: `agent/orchestrator.py` — `_auth_hunt_body` (pull + briefing) + the auth loop (drain).
- Test: `agent/tests/test_auth_hunt_parity.py`

**Interfaces:**
- Consumes: the run's `strategist` (briefing) + `mem_drain` (already built in `run()`); the existing `_auth_hunt_body`, `run_agent`, auth loop.
- Produces:
  - `_auth_hunt_body(item, live_ctxs, *, briefing: str = "") -> str` — a new `briefing` keyword rendered at the top (empty → byte-identical to today) + a pull directive block (`mcp__memory__recall` + `mcp__rag__rag_search`) mirroring `_hunt_body`'s `pull_line`. **Adds NO chrome text**; leaves the pre-existing "chrome-devtools navigation" sentence untouched.
  - In the auth loop, after each `_record_auth_candidates(...)`, a `mem_drain.drain()` write-back so authed probes/candidates feed RunMemory (parity with the unauth loop). The `_auth_hunt_body(...)` call passes `briefing=(strategist.current_briefing() if strategist else "")`.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_auth_hunt_parity.py
from amaterasu.agent import orchestrator


def test_auth_body_renders_briefing_and_pull_no_new_chrome():
    item = {"host": "h", "vuln_class": "idor", "url": "https://h/x", "param": "id", "case": "authed"}
    body = orchestrator._auth_hunt_body(item, ["alice", "bob"],
                                        briefing="BRIEFING (from the Strategist): focus idor\n")
    assert "BRIEFING (from the Strategist): focus idor" in body
    assert "mcp__memory__recall" in body           # pull directive present (parity)
    assert "mcp__rag__rag_search" in body


def test_auth_body_empty_briefing_still_has_pull():
    item = {"host": "h", "vuln_class": "idor", "url": "https://h/x", "param": "id"}
    a = orchestrator._auth_hunt_body(item, ["alice"])
    assert "mcp__memory__recall" in a
    # empty briefing adds no leading BRIEFING line
    assert not a.startswith("BRIEFING")
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_auth_hunt_parity.py -v`
Expected: FAIL — `_auth_hunt_body() got an unexpected keyword argument 'briefing'`

- [ ] **Step 3: Write minimal implementation**

Replace `_auth_hunt_body` in `agent/orchestrator.py`:

```python
def _auth_hunt_body(item, live_ctxs, *, briefing: str = "") -> str:
    """The authed hunt prompt: the object-scoped lead + the identities available,
    plus the retrieval-first pull directive (parity with _hunt_body) and the
    Strategist briefing when one exists."""
    pull_line = (
        "# PULL before you craft a payload — ASK memory + knowledge base first.\n"
        "- mcp__memory__recall(\"<param/host/class + identity you're testing>\") — "
        "already probed this object cross-account? what died here?\n"
        "- mcp__rag__rag_search(\"<tech + idor/bac + context>\") — which patterns "
        "apply? build the check FROM the hit.\n")
    return (
        (briefing + "\n" if briefing else "") +
        f"AUTHENTICATED lead on {item.get('host','')}: {item.get('vuln_class','')} "
        f"at {item.get('url','')} (param {item.get('param','')!r}, "
        f"case {item.get('case','')}). Logged-in identities: {live_ctxs}. Use the "
        f"replay / replay_race MCP tools (and chrome-devtools navigation) to test "
        f"cross-account access and, where state-changing, a race. "
        + pull_line +
        f"Report what you OBSERVED as JSON candidates; a single replay is a lead, "
        f"not a confirmation.")
```

In the auth loop, thread the briefing into the call and drain after recording. Find:

```python
                    hres = run_agent(
                        "auth_hunt", _auth_hunt_body(item, live_ctxs), in_scope,
                        provider=provider, model=pick("hunt", case=item.get("case")),
                        vuln_class=item.get("vuln_class"), tools_on=True)
                    sd.mark_tested(_authed_key(item))
                    _record_auth_candidates(sd, sub["host"], item, hres, gate, elog)
```

and change to:

```python
                    hres = run_agent(
                        "auth_hunt",
                        _auth_hunt_body(item, live_ctxs,
                                        briefing=(strategist.current_briefing()
                                                  if strategist else "")),
                        in_scope,
                        provider=provider, model=pick("hunt", case=item.get("case")),
                        vuln_class=item.get("vuln_class"), tools_on=True)
                    sd.mark_tested(_authed_key(item))
                    _record_auth_candidates(sd, sub["host"], item, hres, gate, elog)
                    mem_drain.drain()   # write-back: authed probes/candidates -> RunMemory
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_auth_hunt_parity.py -v`
Expected: PASS (2 tests)

- [ ] **Step 5: Run the full suite**

Run: `python3 -m pytest agent/tests -q`
Expected: PASS (all).

- [ ] **Step 6: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_auth_hunt_parity.py
git commit -m "feat(strategist): auth_hunt parity — pull directive + briefing + write-back drain (slice-3b t7)"
```

---

## Self-Review

**Spec coverage (§3.4 effects + §2.2 distill + parity):**
- §3.4(1) re-rank remaining surface → Task 2 (`Worklist.reprioritize` boost/kill within host) + Task 4 (`reorder_hosts` across not-yet-hunted hosts) + Task 5 (wiring). Priority-hint mechanism per the approved decision.
- §3.4(2) spawn/kill leads → Task 1 (`next_leads` schema) + Task 3 (`apply_theory_effects` spawn cross-host via `PendingLeads`; kill via `reprioritize` drop) + Task 5 (wiring + pending drain at host entry).
- §3.4(3) briefing seeds the next hunter → already Slice 3a; Task 7 extends it to the authed hunter.
- §2.2 / §3 distill RunMemory → TargetMemory at run end (Strategist distills, only what's worth retaining) → Task 6, GATED per the approved decision, one `MODEL_HEAVY` call, fail-safe. This makes `TargetMemory` (read-wired since Slice 1) finally non-empty.
- auth_hunt parity (memory works in BOTH hunt loops) → Task 7 (pull + briefing + write-back).

**Determinism boundary:** all effects (Tasks 2-5) + gating (Task 6) are pure code; only the Slice-3a reflection and the one Task-6 distill are LLM. ✅

**Safety:** every spawned lead flows through `Worklist.push` (scope + depth + dedup) — Tasks 3/5 route pending THROUGH push, tested by `test_apply_effects_out_of_scope_spawn_here_is_gated`. No confirm authority, no attack traffic, no chrome text added (Tasks 1/6/7 assert `"chrome" not in ...` / leave the pre-existing auth text untouched). The 3 gates + budget/resume are untouched (Task 5 re-sorts only the not-yet-hunted tail). ✅

**Fail-safe:** `apply_theory_effects` (Task 3), `reorder_hosts` (Task 4), and `distill` (Task 6) each wrap in try/except → no-op on error; a `None`/mock strategist applies nothing and distills nothing (Tasks 5/6). ✅

**Placeholder scan:** none — every step carries runnable code + tests.

**Type consistency:** `TargetTheory.next_leads` / `boost_class()` / `drop_classes()` (Task 1) are consumed identically in Tasks 3-4. `Worklist.reprioritize(**kw)` (Task 2) is called in `apply_theory_effects` (Task 3). `PendingLeads.add/drain` (Task 3) match Task 5's drain. `reorder_hosts(**kw)` (Task 4) matches Task 5's call. `Strategist.distill(**kw)` (Task 6) matches the orchestrator call. `_auth_hunt_body(..., briefing="")` (Task 7) matches its call site + tests.

**Scope check:** no impact-bet→replay wiring (that is Slice 4); no new "environment"; the effects are the §3.4 set only.
