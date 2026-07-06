# Hunt "Confirm-or-Die" Reform Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make every hunt lead resolve to a durable, auditable verdict — `confirmed` (with attached machine-checkable proof), `killed` (with a reason), or `continue` (promising, earns more budget) — so no lead is silently guillotined at the turn cap and the run's `done` reflects real surface worked.

**Architecture:** Four workstreams over `agent/`. W1 adds chain telemetry first (measure baseline). W2 turns the evidence gate three-state and verifies impact-class proof deterministically against the agent's attached response (no Python Burp client exists — verification is a pure function over data the agent already captured). W3 turns compaction on, extends promising leads lap-by-lap, and persists carry-forward for crash-resume. W4 fixes budget accounting (today a flat global cap of 40 *leads* starves 96% of hosts) and makes `session_end` honest about unhunted leads.

**Tech Stack:** Python 3, pytest. No new runtime deps. All external deps stay injectable (the `--mock` path and `FakeProvider` must keep working).

## Global Constraints

- **Package rooting:** every module imports as `amaterasu.<sub>`. Run tests from INSIDE the repo: `python3 -m pytest agent/tests` (conftest.py roots imports; no PYTHONPATH).
- **Determinism:** scope, gate, telemetry, budget accounting are code — never LLM judgment. Keep provider/blackboard/scope injectable.
- **Telemetry must never crash the pipeline** (`EventLog.emit` already swallows OSError — preserve that).
- **Fail-closed:** a candidate with no in-scope attached request stays a hypothesis. Never promote out-of-scope PoC.
- **No Python Burp client:** verification is a pure function over the candidate's attached `request`/`response`. Do NOT add a Burp connection to the orchestrator.
- **Impact classes:** reuse existing constants. `IMPACT_CLASSES = {rce, ssrf, auth-bypass, mfa-bypass, account-takeover, ato}` and `PIVOT_PRIORITY_CLASSES = IMPACT_CLASSES | {idor, sqli, ssti, xxe}` live in `agent/config.py`.

---

## File Structure

- `agent/config.py` — new constants: `HUNT_LEAD_LAP_CAP`, `PROOF_REQUIRED`; changed default `HUNT_COMPACTION=True`, retuned `HUNT_BUDGET_CAP`/`HUNT_PER_HOST`.
- `agent/verdict.py` — **new**: parse a hunt reply into a 3-state verdict; the deterministic `proof_check` function. One responsibility: turn an agent reply into `{status, ...}` + verify proof markers.
- `agent/evidence.py` — `gate()` gains a `proof_check` param (replaces dead `burp_verify`).
- `agent/hunt_runner.py` — `run_hunt()` gains an `on_lap` callback for progress-gated extension + per-lap carry persistence.
- `agent/orchestrator.py` — emit `hunt_verdict`; thread `lead_key` onto evidence/hypothesis/pivot; delete silent `no_probe→found=0`; wire `proof_check`; resume in-flight carry; honest `session_end`.
- `agent/cost_report.py` — two new sections: "leads without verdict", "capped mid-investigation".
- `agent/telemetry.py` — `compute_health_from` already handles `session_end`; add nothing unless a test needs it (W4 keeps `reason:"done"` semantics, adds fields).
- Tests under `agent/tests/`.

---

## Task 1: `hunt_verdict` event + causal `lead_key` linkage (W1)

**Files:**
- Modify: `agent/orchestrator.py` (hunt loop, ~555–732)
- Test: `agent/tests/test_hunt_verdict_telemetry.py` (new)

**Interfaces:**
- Consumes: `elog.emit(type, *, host, phase, detail, parent) -> str` (telemetry.py:37); `worklist.key(lead) -> str` (pivots).
- Produces: a `hunt_verdict` event `{outcome: "confirmed"|"killed"|"continue"|"capped", reason, cut_reason, turns_used, lead_key, vuln_class}` emitted exactly once per closed lead; `lead_key` added to the `detail` of every `evidence`, `hypothesis`, and `pivot` emit.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_hunt_verdict_telemetry.py
import json
from pathlib import Path
from amaterasu.agent.telemetry import EventLog


def test_every_closed_lead_has_one_hunt_verdict(tmp_path):
    # Simulate the orchestrator's emit calls for one lead that dies at the cap.
    elog = EventLog(tmp_path)
    lead_key = "https://h/|q|xss"
    elog.emit("hypothesis", host="h", phase="hunt",
              detail={"vuln_class": "xss", "reason": "no_probe", "lead_key": lead_key})
    elog.emit("pivot", host="h", phase="hunt",
              detail={"found": 0, "accepted": 0, "depth": 1, "lead_key": lead_key})
    elog.emit("hunt_verdict", host="h", phase="hunt",
              detail={"outcome": "capped", "reason": "turn_cap", "cut_reason": "budget_exhausted",
                      "turns_used": 26, "lead_key": lead_key, "vuln_class": "xss"})

    events = [json.loads(l) for l in (tmp_path / "events.jsonl").read_text().splitlines()]
    verdicts = [e for e in events if e["type"] == "hunt_verdict"]
    assert len(verdicts) == 1
    assert verdicts[0]["detail"]["lead_key"] == lead_key
    # every hunt event for this lead carries the lead_key for chain reconstruction
    for e in events:
        if e["type"] in ("hypothesis", "pivot", "hunt_verdict"):
            assert e["detail"]["lead_key"] == lead_key
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_hunt_verdict_telemetry.py -v`
Expected: PASS on the telemetry-shape assertions (this test only exercises `EventLog`). If it fails, `EventLog` import/path is wrong — fix before proceeding. This test locks the *event contract* the orchestrator must satisfy.

- [ ] **Step 3: Thread `lead_key` + emit `hunt_verdict` in the orchestrator**

In `agent/orchestrator.py`, inside the hunt `while` loop, add `lk = key` once after `key = worklist.key(lead)` and include `"lead_key": lk` in the `detail` dicts of the existing `evidence` emit (~609), `hypothesis` emit (~619), and `pivot` emit (~713). After the pivot emit and the no-progress bookkeeping, before the loop continues, emit exactly one verdict:

```python
            # --- one terminal verdict per closed lead (W1) ---
            outcome, cut = _lead_outcome(data, made_progress,
                                         cands_after=len(sd.state.get("candidates", [])),
                                         cands_before=cands_before,
                                         no_progress=no_progress)
            elog.emit("hunt_verdict", host=sub["host"], phase="hunt",
                      detail={"outcome": outcome, "reason": cut,
                              "cut_reason": cut, "turns_used": hres.get("turns_used"),
                              "lead_key": lk, "vuln_class": item.get("vuln_class")})
```

Add the helper near the other module-level helpers:

```python
def _lead_outcome(data, made_progress, *, cands_after, cands_before, no_progress):
    """Deterministic terminal classification of a closed lead → (outcome, cut_reason).
    W2 later refines 'killed'/'continue'; W1 only needs a faithful baseline that
    reproduces today's behavior (capped leads that produced no candidate)."""
    if cands_after > cands_before:
        return ("confirmed", "candidate_promoted")
    if isinstance(data, dict) and data.get("status") == "continue":
        return ("continue", "agent_continue")
    if isinstance(data, dict) and data.get("status") == "killed":
        return ("killed", str(data.get("kill_reason") or "agent_killed"))
    if no_progress:  # stalled without a candidate
        return ("capped", "no_progress")
    return ("capped", "budget_exhausted")
```

- [ ] **Step 4: Add a `turns_used` passthrough (best-effort)**

`run_hunt` returns the final `run_agent` result. If the provider result already carries a turn count, surface it as `hres["turns_used"]`; otherwise leave it `None` (the field is diagnostic, not load-bearing). In `hunt_runner.run_hunt`, before each `return last`, set `last.setdefault("turns_used", None)`. Do not fabricate a count.

- [ ] **Step 5: Run the full agent suite**

Run: `python3 -m pytest agent/tests -q`
Expected: PASS (no regressions; new event is additive).

- [ ] **Step 6: Baseline replay assertion (reproduce the failure before fixing it)**

Add to the test file:

```python
def test_baseline_tiktok_fixture_all_capped(tmp_path):
    """Guard: on the pre-reform behavior, leads that produced no candidate must
    classify as 'capped', never silently vanish. Locks the RC1/RC2 baseline."""
    from amaterasu.agent.orchestrator import _lead_outcome
    # no candidate, stalled -> capped/no_progress (today's silent found=0)
    assert _lead_outcome({}, False, cands_after=0, cands_before=0, no_progress=5) \
        == ("capped", "no_progress")
    # explicit continue survives
    assert _lead_outcome({"status": "continue"}, True, cands_after=0,
                         cands_before=0, no_progress=0) == ("continue", "agent_continue")
```

Run: `python3 -m pytest agent/tests/test_hunt_verdict_telemetry.py -v`
Expected: PASS.

- [ ] **Step 7: Commit**

```bash
git add agent/orchestrator.py agent/hunt_runner.py agent/tests/test_hunt_verdict_telemetry.py
git commit -m "feat(agent): emit hunt_verdict per lead + lead_key chain linkage (W1)"
```

---

## Task 2: cost_report — "leads without verdict" + "capped mid-investigation" (W1)

**Files:**
- Modify: `agent/cost_report.py`
- Test: `agent/tests/test_cost_report_verdicts.py` (new)

**Interfaces:**
- Consumes: `parse_events(path) -> list[dict]` (telemetry.py:94); `hunt_verdict` events from Task 1.
- Produces: `analyze_run(events)` dict gains keys `leads_without_verdict: int` and `capped_mid_investigation: list[str]` (lead_keys whose verdict outcome is `capped` with `cut_reason != "no_progress"`).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_cost_report_verdicts.py
from amaterasu.agent.cost_report import analyze_run


def test_flags_leads_without_verdict_and_capped_progress():
    events = [
        {"type": "pivot", "host": "h", "detail": {"lead_key": "a", "found": 0}},
        {"type": "hunt_verdict", "host": "h",
         "detail": {"lead_key": "b", "outcome": "capped", "cut_reason": "budget_exhausted"}},
        {"type": "pivot", "host": "h", "detail": {"lead_key": "b", "found": 0}},
    ]
    out = analyze_run(events)
    # lead "a" was pivoted/closed but never got a hunt_verdict -> flagged
    assert out["leads_without_verdict"] == 1
    # lead "b" was capped while not stalled -> mid-investigation guillotine
    assert "b" in out["capped_mid_investigation"]
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_cost_report_verdicts.py -v`
Expected: FAIL with `KeyError: 'leads_without_verdict'`.

- [ ] **Step 3: Implement the two sections**

In `agent/cost_report.py`'s `analyze_run`, after the existing aggregation, add:

```python
    closed = {e["detail"]["lead_key"] for e in events
              if e.get("type") == "pivot" and e.get("detail", {}).get("lead_key")}
    verdicted = {e["detail"]["lead_key"] for e in events
                 if e.get("type") == "hunt_verdict" and e.get("detail", {}).get("lead_key")}
    capped_mid = [e["detail"]["lead_key"] for e in events
                  if e.get("type") == "hunt_verdict"
                  and e["detail"].get("outcome") == "capped"
                  and e["detail"].get("cut_reason") != "no_progress"]
    out["leads_without_verdict"] = len(closed - verdicted)
    out["capped_mid_investigation"] = capped_mid
```

(If `pivot` events pre-date `lead_key`, `closed` is empty and the count is 0 — safe on old fixtures.)

- [ ] **Step 4: Print the sections in `_format`**

In `_format`, append:

```python
    lines.append(f"== leads without verdict: {run['leads_without_verdict']} ==")
    lines.append(f"== capped mid-investigation: {len(run['capped_mid_investigation'])} ==")
    for lk in run["capped_mid_investigation"]:
        lines.append(f"  {lk}")
```

(Match the existing `_format` structure — if it builds a string differently, follow that; the two headers must appear in output.)

- [ ] **Step 5: Run tests**

Run: `python3 -m pytest agent/tests/test_cost_report_verdicts.py -v`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add agent/cost_report.py agent/tests/test_cost_report_verdicts.py
git commit -m "feat(agent): cost_report flags leads without verdict + capped mid-investigation (W1)"
```

---

## Task 3: `verdict.py` — 3-state parse + deterministic `proof_check` (W2)

**Files:**
- Create: `agent/verdict.py`
- Modify: `agent/config.py` (add `PROOF_REQUIRED`)
- Test: `agent/tests/test_verdict.py` (new)

**Interfaces:**
- Produces:
  - `PROOF_REQUIRED: frozenset[str]` in config (= `PIVOT_PRIORITY_CLASSES`).
  - `parse_verdict(data) -> dict | None` — normalizes an agent reply to `{"status": "confirmed"|"killed"|"continue", ...}`; returns `None` if the reply is not a recognizable verdict (caller falls back to legacy candidate-list handling).
  - `proof_check(cand: dict) -> Optional[bool]` — `True` if the declared `proof_note` marker is present in the attached `response`; `False` if the response is present but the marker is provably absent; `None` if it can't be determined (no/garbled response).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_verdict.py
from amaterasu.agent.verdict import parse_verdict, proof_check
from amaterasu.agent.config import PROOF_REQUIRED


def test_parse_three_states():
    assert parse_verdict({"status": "killed", "kill_reason": "static SPA"})["status"] == "killed"
    assert parse_verdict({"status": "continue", "carry_forward": "next: try /admin"})["status"] == "continue"
    assert parse_verdict({"status": "confirmed", "vuln_class": "ssrf",
                          "request": "GET / HTTP/1.1\nHost: h",
                          "response": "HTTP/1.1 200\nroot:x:0:0"})["status"] == "confirmed"
    # a bare candidate list is not a verdict -> None (legacy path)
    assert parse_verdict([{"vuln_class": "xss"}]) is None


def test_proof_check_marker_present_absent_unknown():
    present = {"proof_note": "reflected token zz9", "response": "<b>zz9</b> ok"}
    absent = {"proof_note": "reflected token zz9", "response": "nothing here"}
    unknown = {"proof_note": "reflected token zz9", "response": ""}
    assert proof_check(present) is True
    assert proof_check(absent) is False
    assert proof_check(unknown) is None


def test_proof_required_is_pivot_priority():
    assert "sqli" in PROOF_REQUIRED and "rce" in PROOF_REQUIRED and "ssrf" in PROOF_REQUIRED
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_verdict.py -v`
Expected: FAIL with `ModuleNotFoundError: amaterasu.agent.verdict`.

- [ ] **Step 3: Add `PROOF_REQUIRED` to config**

In `agent/config.py`, after `PIVOT_PRIORITY_CLASSES` (line ~206):

```python
# Classes whose `confirmed` verdict must pass a deterministic proof-marker check
# against the agent's attached response (no Python Burp client exists — the check
# is a pure function over data the agent already captured). See agent/verdict.py.
PROOF_REQUIRED = PIVOT_PRIORITY_CLASSES
```

- [ ] **Step 4: Implement `agent/verdict.py`**

```python
"""Three-state hunt verdict + deterministic proof verification.

A hunt reply is normalized to exactly one of confirmed / killed / continue.
`proof_check` verifies an impact-class candidate's declared proof marker against
the response the agent attached — a pure function, no Burp connection (the
orchestrator has no Python Burp client; the agent already captured the response
via mcp__burp__send_http1_request)."""
from __future__ import annotations

import re
from typing import Optional

_STATUSES = {"confirmed", "killed", "continue"}


def parse_verdict(data) -> Optional[dict]:
    """Normalize an agent reply to a verdict dict, or None if it is not a verdict
    (e.g. a legacy candidate list) so the caller can fall back to legacy handling."""
    if isinstance(data, dict) and data.get("status") in _STATUSES:
        return data
    return None


def _marker_tokens(proof_note: str) -> list[str]:
    """Extract the concrete strings a proof claims to observe: quoted spans,
    reflected tokens, status codes, or the longest alnum run as a last resort."""
    if not proof_note:
        return []
    quoted = re.findall(r"[`'\"]([^`'\"]{3,})[`'\"]", proof_note)
    if quoted:
        return [q.strip() for q in quoted if q.strip()]
    # fall back to distinctive alnum tokens >= 3 chars (e.g. an injected marker)
    toks = re.findall(r"[A-Za-z0-9_:/.-]{3,}", proof_note)
    return toks[-3:] if toks else []


def proof_check(cand: dict) -> Optional[bool]:
    """True: a claimed marker is present in the attached response.
    False: response present but no claimed marker found (provably absent).
    None: cannot determine (no response, or no extractable marker)."""
    response = str(cand.get("response", "")).strip()
    if not response:
        return None
    markers = _marker_tokens(str(cand.get("proof_note", "")))
    if not markers:
        return None
    return any(m in response for m in markers)
```

- [ ] **Step 5: Run tests**

Run: `python3 -m pytest agent/tests/test_verdict.py -v`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add agent/verdict.py agent/config.py agent/tests/test_verdict.py
git commit -m "feat(agent): 3-state verdict parse + deterministic proof_check (W2)"
```

---

## Task 4: Wire `proof_check` into `evidence.gate` (W2)

**Files:**
- Modify: `agent/evidence.py`
- Test: `agent/tests/test_evidence.py` (extend; create if absent)

**Interfaces:**
- Consumes: `proof_check(cand) -> Optional[bool]` from Task 3.
- Produces: `gate(cand, in_scope_host, *, proof_check=None) -> {verdict, evidence_source, reason}`. `verdict` values unchanged (`candidate`/`hypothesis`); new `reason: "unverified_vs_proof"` when `proof_check` returns `False`; `evidence_source: "self_report"` when accepted without a proof check.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_evidence.py  (add these)
from amaterasu.agent.evidence import gate

IN = lambda h: h == "h"
REQ = "GET / HTTP/1.1\nHost: h"


def test_proof_check_pass_promotes_with_source():
    cand = {"vuln_class": "ssrf", "request": REQ, "response": "root:x:0:0",
            "proof_note": "response contains `root:x:0:0`"}
    out = gate(cand, IN, proof_check=lambda c: True)
    assert out["verdict"] == "candidate" and out["evidence_source"] == "proof"


def test_proof_check_fail_demotes():
    cand = {"vuln_class": "ssrf", "request": REQ, "response": "nope",
            "proof_note": "response contains `root:x:0:0`"}
    out = gate(cand, IN, proof_check=lambda c: False)
    assert out["verdict"] == "hypothesis" and out["reason"] == "unverified_vs_proof"


def test_proof_check_unknown_accepts_self_report():
    cand = {"vuln_class": "ssrf", "request": REQ, "response": "x", "proof_note": ""}
    out = gate(cand, IN, proof_check=lambda c: None)
    assert out["verdict"] == "candidate" and out["evidence_source"] == "self"


def test_no_probe_still_hypothesis():
    assert gate({"vuln_class": "ssrf"}, IN)["reason"] == "no_probe"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_evidence.py -v`
Expected: FAIL (`gate()` has no `proof_check` kwarg).

- [ ] **Step 3: Replace the dead `burp_verify` hook with `proof_check`**

In `agent/evidence.py`, change the signature and the verification block:

```python
def gate(cand: dict, in_scope_host: Callable[[str], bool], *,
         proof_check: Optional[Callable[[dict], Optional[bool]]] = None) -> dict:
    """Classify a candidate. Fail-closed: no in-scope attached probe → hypothesis.
    When proof_check is supplied (impact-class), a provably-absent marker demotes;
    an indeterminate check falls back to accepting the self-report."""
    def out(verdict, source, reason):
        return {"verdict": verdict, "evidence_source": source, "reason": reason}

    if not has_probe_evidence(cand):
        return out("hypothesis", "none", "no_probe")
    host = request_host(cand)
    if not host or not in_scope_host(host):
        return out("hypothesis", "none", "out_of_scope_probe")
    if proof_check is not None:
        try:
            verdict = proof_check(cand)
        except Exception:
            verdict = None      # check errored → don't fail the hunt
        if verdict is True:
            return out("candidate", "proof", "")
        if verdict is False:
            return out("hypothesis", "self", "unverified_vs_proof")
        # None → indeterminate; accept self-report below
    return out("candidate", "self", "")
```

- [ ] **Step 4: Run tests**

Run: `python3 -m pytest agent/tests/test_evidence.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add agent/evidence.py agent/tests/test_evidence.py
git commit -m "refactor(agent): evidence.gate uses proof_check over dead burp_verify (W2)"
```

---

## Task 5: 3-state verdict in the orchestrator hunt loop (W2)

**Files:**
- Modify: `agent/orchestrator.py` (hunt loop + `_hunt_body`)
- Test: `agent/tests/test_orchestrator_verdict.py` (new)

**Interfaces:**
- Consumes: `parse_verdict`, `proof_check`, `PROOF_REQUIRED`; `evidence.gate(..., proof_check=...)`.
- Produces: a `killed` verdict emits `hunt_verdict{outcome:"killed", reason:kill_reason}` and adds NO candidate; a `confirmed` impact-class candidate is gated with `proof_check`; `continue` is handled by Task 6. The `_lead_outcome` helper from Task 1 now reads the parsed verdict.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_orchestrator_verdict.py
from amaterasu.agent.verdict import parse_verdict, proof_check
from amaterasu.agent.config import PROOF_REQUIRED
from amaterasu.agent.evidence import gate

IN = lambda h: h == "h"
REQ = "GET / HTTP/1.1\nHost: h"


def _gate_for(cand):
    """Mirror the orchestrator's wiring decision: impact-class gets proof_check."""
    vc = str(cand.get("vuln_class", "")).lower()
    pc = proof_check if vc in PROOF_REQUIRED else None
    return gate(cand, IN, proof_check=pc)


def test_impact_confirmed_needs_proof():
    good = {"vuln_class": "ssrf", "request": REQ, "response": "root:x:0:0",
            "proof_note": "`root:x:0:0`"}
    bad = {"vuln_class": "ssrf", "request": REQ, "response": "nope",
           "proof_note": "`root:x:0:0`"}
    assert _gate_for(good)["verdict"] == "candidate"
    assert _gate_for(bad)["verdict"] == "hypothesis"


def test_nonimpact_confirmed_self_report_ok():
    c = {"vuln_class": "open-redirect", "request": REQ, "response": "Location: //evil",
         "proof_note": "redirects offsite"}
    assert _gate_for(c)["verdict"] == "candidate"


def test_killed_parses():
    assert parse_verdict({"status": "killed", "kill_reason": "no backend"})["status"] == "killed"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_orchestrator_verdict.py -v`
Expected: PASS on the pure-function wiring assertions (this test validates the *decision logic* the orchestrator will use). If import fails, fix paths first.

- [ ] **Step 3: Wire the decision into the orchestrator**

In `agent/orchestrator.py`, import at top: `from amaterasu.agent.verdict import parse_verdict, proof_check as _proof_check` and `PROOF_REQUIRED` from config. Right after `data = hres["data"]` and the consult check, insert killed-handling before the `cands` extraction:

```python
            verdict = parse_verdict(data)
            if verdict is not None and verdict["status"] == "killed":
                sd.mark_tested(key)
                elog.emit("hunt_verdict", host=sub["host"], phase="hunt",
                          detail={"outcome": "killed",
                                  "reason": str(verdict.get("kill_reason") or "agent_killed"),
                                  "cut_reason": "killed_by_agent", "turns_used": hres.get("turns_used"),
                                  "lead_key": lk, "vuln_class": item.get("vuln_class")})
                continue  # dead lead — explicit, no silent no_probe→found=0
```

Then in the `for cand in cands:` loop, replace the gate call:

```python
                vc = str(cand.get("vuln_class", "")).lower()
                pc = _proof_check if vc in PROOF_REQUIRED else None
                g = evidence_mod.gate(cand, gate.allows, proof_check=pc)
```

Apply the identical `proof_check` wiring at the re-hunt gate call (~671).

- [ ] **Step 4: Update `_hunt_body` to demand the verdict schema**

In `_hunt_body`, extend the return-instructions so the agent knows the three closing shapes and that `confirmed` needs the attached request+response:

```python
            "Return a JSON array of candidate findings, each with "
            "vuln_class, url, poc, proof_note, AND the exact request you sent + the "
            "response you got (fields `request`, `response`) — a confirmed impact-class "
            "finding without an attached response cannot be verified. "
            "When you are certain a lead is dead, return "
            '{"status":"killed","kill_reason":"<why>"} instead of a weak guess. '
```

- [ ] **Step 5: Run the agent suite**

Run: `python3 -m pytest agent/tests -q`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_orchestrator_verdict.py
git commit -m "feat(agent): 3-state verdict in hunt loop — killed is explicit, impact needs proof (W2)"
```

---

## Task 6: Compaction on + progress-gated extension + carry persistence (W3)

**Files:**
- Modify: `agent/config.py` (`HUNT_COMPACTION`, `HUNT_LEAD_LAP_CAP`)
- Modify: `agent/hunt_runner.py` (`run_hunt` gains `on_lap`)
- Test: `agent/tests/test_hunt_runner.py` (extend; create if absent)

**Interfaces:**
- Produces: `run_hunt(..., on_lap=None)`. `on_lap(carry: str, lap_index: int) -> bool` is called after each lap that emitted a `continue`; returning `False` stops the chain (no more laps), `True` allows another lap up to `HUNT_LEAD_LAP_CAP`. `HUNT_COMPACTION = True`. `HUNT_LEAD_LAP_CAP: int` caps total laps per lead.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_hunt_runner.py  (add)
from amaterasu.agent.hunt_runner import run_hunt


class _Recorder:
    """Fake run_agent: returns scripted replies in order."""
    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = 0
    def __call__(self, role, body, in_scope, **kw):
        self.calls += 1
        return {"role": role, "raw": "", "data": self.replies.pop(0)}


def test_extension_stops_when_on_lap_returns_false():
    # two 'continue' then a candidate; on_lap allows lap 1, denies lap 2
    replies = [{"status": "continue", "carry_forward": "a"},
               {"status": "continue", "carry_forward": "b"},
               [{"vuln_class": "xss"}]]
    ra = _Recorder(replies)
    seen = []
    def on_lap(carry, i):
        seen.append((carry, i))
        return i < 1  # allow only the first extension
    out = run_hunt(lambda c: "body", ["h"], provider=None, model="m",
                   max_turns=40, lap_turns=10, compaction=True,
                   on_lap=on_lap, run_agent=ra)
    assert seen == [("a", 0)]        # denied after first continue
    assert ra.calls == 2             # initial lap + one extension, then stopped


def test_lead_lap_cap_bounds_runaway():
    replies = [{"status": "continue", "carry_forward": str(i)} for i in range(50)]
    ra = _Recorder(replies)
    out = run_hunt(lambda c: "body", ["h"], provider=None, model="m",
                   max_turns=999, lap_turns=10, compaction=True,
                   on_lap=lambda c, i: True, lead_lap_cap=3, run_agent=ra)
    assert ra.calls == 3             # hard ceiling, even though on_lap always True
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_hunt_runner.py -v`
Expected: FAIL (`run_hunt` has no `on_lap`/`lead_lap_cap`).

- [ ] **Step 3: Add config**

In `agent/config.py`: change `HUNT_COMPACTION = False` → `HUNT_COMPACTION = True`, and after `HUNT_LAP_MAX_TURNS` add:

```python
HUNT_LEAD_LAP_CAP = 6             # hard ceiling on laps a single promising lead may
                                   # earn via 'continue' — bounds progress-gated
                                   # extension so it cannot run away (see W3).
```

- [ ] **Step 4: Extend `run_hunt`**

Rewrite the compacted branch of `agent/hunt_runner.py`:

```python
def run_hunt(body_fn, in_scope, *, provider, model, max_turns,
             lap_turns, compaction, vuln_class=None, thinking=None,
             on_lap=None, lead_lap_cap=None, run_agent=_run_agent) -> dict:
    if not compaction or max_turns <= lap_turns:
        last = run_agent("hunt", body_fn(None), in_scope, provider=provider,
                         model=model, max_turns=max_turns, vuln_class=vuln_class,
                         thinking=thinking)
        last.setdefault("turns_used", None)
        return last

    from amaterasu.agent.config import HUNT_LEAD_LAP_CAP
    cap = lead_lap_cap if lead_lap_cap is not None else HUNT_LEAD_LAP_CAP
    base_laps = ceil(max_turns / lap_turns)
    carry = None
    last = None
    lap = 0
    while lap < min(base_laps if on_lap is None else cap, cap):
        last = run_agent("hunt", body_fn(carry), in_scope, provider=provider,
                         model=model, max_turns=lap_turns, vuln_class=vuln_class,
                         thinking=thinking)
        data = last["data"]
        if is_consult(data):
            last.setdefault("turns_used", None)
            return last
        carry = extract_carry_forward(data)
        if carry is None:
            last.setdefault("turns_used", None)
            return last                      # terminal reply -> done
        # a 'continue' was emitted; ask the caller whether to extend
        if on_lap is not None and not on_lap(carry, lap):
            break
        lap += 1
    last.setdefault("turns_used", None)
    return last
```

- [ ] **Step 5: Run tests**

Run: `python3 -m pytest agent/tests/test_hunt_runner.py -v`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add agent/config.py agent/hunt_runner.py agent/tests/test_hunt_runner.py
git commit -m "feat(agent): compaction on + progress-gated lead extension w/ hard cap (W3)"
```

---

## Task 7: Progress-gated `on_lap` + crash-durable carry in the orchestrator (W3)

**Files:**
- Modify: `agent/orchestrator.py` (hunt dispatch + resume)
- Test: `agent/tests/test_orchestrator_resume_carry.py` (new)

**Interfaces:**
- Consumes: `run_hunt(..., on_lap=...)`; `sd.state` (the per-subdomain blackboard dict, persisted atomically by `sd.save()`).
- Produces: on each lap the orchestrator persists `sd.state["inflight_hunt"] = {"lead_key": lk, "carry": carry, "lap": i}` and `sd.save()`; on entry to a lead it reads any `inflight_hunt` matching `lk` and seeds the first lap's carry from it, then clears it on lead close.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_orchestrator_resume_carry.py
from amaterasu.agent.orchestrator import _resume_carry, _persist_inflight


class _SD:
    def __init__(self, state): self.state = state; self.saved = 0
    def save(self): self.saved += 1


def test_persist_and_resume_carry_roundtrip():
    sd = _SD({})
    _persist_inflight(sd, lead_key="k", carry="did X, next Y", lap=2)
    assert sd.state["inflight_hunt"] == {"lead_key": "k", "carry": "did X, next Y", "lap": 2}
    assert sd.saved == 1
    # a matching lead resumes its carry; a different lead does not
    assert _resume_carry(sd, "k") == "did X, next Y"
    assert _resume_carry(sd, "other") is None


def test_resume_clears_after_read():
    sd = _SD({"inflight_hunt": {"lead_key": "k", "carry": "c", "lap": 1}})
    assert _resume_carry(sd, "k") == "c"
    _clear = sd.state.get("inflight_hunt")
    # resume does not delete; the loop clears on close via _persist_inflight(None)
    _persist_inflight(sd, lead_key=None, carry=None, lap=None)
    assert sd.state.get("inflight_hunt") is None
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_orchestrator_resume_carry.py -v`
Expected: FAIL (`_resume_carry`/`_persist_inflight` undefined).

- [ ] **Step 3: Add the persistence helpers**

In `agent/orchestrator.py` near the other helpers:

```python
def _persist_inflight(sd, *, lead_key, carry, lap):
    """Atomically record (or clear, when lead_key is None) the in-flight hunt so a
    crash between laps can resume from the last carry-forward instead of scratch."""
    if lead_key is None:
        sd.state.pop("inflight_hunt", None)
    else:
        sd.state["inflight_hunt"] = {"lead_key": lead_key, "carry": carry, "lap": lap}
    sd.save()


def _resume_carry(sd, lead_key):
    """Carry-forward to seed a resumed lead's first lap, or None if none matches."""
    inflight = sd.state.get("inflight_hunt")
    if isinstance(inflight, dict) and inflight.get("lead_key") == lead_key:
        return inflight.get("carry")
    return None
```

- [ ] **Step 4: Wire `on_lap` at the `run_hunt` call site**

In the hunt loop, build a progress-gated `on_lap` that persists carry each lap and stops when the lead stops progressing (reuse the existing `made_progress` signal semantics — a lap is progress if it enqueued in-scope surface or produced a candidate; a `continue` with no such signal counts toward the stall cap):

```python
            stalls = {"n": 0}
            def _on_lap(carry, i, _sd=sd, _lk=key):
                _persist_inflight(_sd, lead_key=_lk, carry=carry, lap=i)
                # extension is earned only while progressing; NO_PROGRESS_CAP bounds a stall
                if _last_lap_made_progress(_sd, cands_before):
                    stalls["n"] = 0
                    return True
                stalls["n"] += 1
                return stalls["n"] < NO_PROGRESS_CAP
```

Pass `on_lap=_on_lap` into `run_hunt(...)`. Add a minimal `_last_lap_made_progress(sd, cands_before)` that returns `len(sd.state.get("candidates", [])) > cands_before` (surface-accept progress is already captured by the outer `accepted` bookkeeping in the non-compacted close; for the lap loop, candidate growth is the durable signal). After the lead fully closes (candidate/killed/capped), call `_persist_inflight(sd, lead_key=None, carry=None, lap=None)` to clear.

At the top of the per-lead body, seed resume: `resumed = _resume_carry(sd, key)` and, if non-None, pass it as the first-lap carry by having `_hunt_body(..., carry=resumed)` when `carry is None`.

- [ ] **Step 5: Run the agent suite**

Run: `python3 -m pytest agent/tests -q`
Expected: PASS.

- [ ] **Step 6: Mock end-to-end smoke**

Run: `cd /home/lucas/projects/bug-bounty && python3 -m amaterasu.agent.orchestrator example.com --scope amaterasu/targets/example.com --mock --phases recon,fingerprint,triage,hunt`
Expected: completes; `events.jsonl` contains `hunt_verdict` events; no crash. (If `example.com` scope dir is absent, use `demo.example.com`.)

- [ ] **Step 7: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_orchestrator_resume_carry.py
git commit -m "feat(agent): progress-gated lap extension + crash-durable carry resume (W3)"
```

---

## Task 8: Host-aware hunt budget (W4)

**Files:**
- Modify: `agent/config.py` (`compute_hunt_budget`, `HUNT_BUDGET_CAP`, `HUNT_PER_HOST`)
- Test: `agent/tests/test_config_budget.py` (extend; create if absent)

**Interfaces:**
- Produces: `compute_hunt_budget(explicit, live_hosts) -> int` retuned so a large program works its ranked suspected leads instead of stopping at a flat 40. An explicit `--max-hunts` is still honored verbatim.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_config_budget.py
from amaterasu.agent.config import compute_hunt_budget, MAX_HUNTS


def test_explicit_is_honored():
    assert compute_hunt_budget(5, 1000) == 5


def test_large_program_gets_room_for_hosts_not_flat_40():
    # 692 core hosts must not be capped to ~13 hosts' worth of leads.
    b = compute_hunt_budget(None, 692)
    assert b >= 692            # at least one hunt per live host is reachable
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_config_budget.py -v`
Expected: FAIL (`b == 40`, the old cap).

- [ ] **Step 3: Retune the budget**

In `agent/config.py`:

```python
HUNT_PER_HOST = 3               # leads allotted per live host when --max-hunts unset
HUNT_BUDGET_CAP = 4000          # global safety ceiling only — compaction (W3) makes
                                 # each hunt cheap, so the real limiter is ranked
                                 # coverage + no-progress, not a tiny flat cap.
```

and:

```python
def compute_hunt_budget(explicit, live_hosts: int) -> int:
    """Effective hunt budget. Explicit --max-hunts honored verbatim; unset scales
    with program size (>= one hunt per host), floored at MAX_HUNTS, capped for
    safety. The prior flat cap of 40 starved large programs (96% of tiktok's core
    hosts never hunted) — the limiter is now ranked coverage + no-progress, not a
    tiny global count."""
    from math import ceil
    if explicit is not None:
        return explicit
    return max(MAX_HUNTS, live_hosts, min(HUNT_BUDGET_CAP, ceil(live_hosts * HUNT_PER_HOST)))
```

- [ ] **Step 4: Run tests**

Run: `python3 -m pytest agent/tests/test_config_budget.py -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add agent/config.py agent/tests/test_config_budget.py
git commit -m "fix(agent): host-aware hunt budget — flat cap of 40 starved large programs (W4)"
```

---

## Task 9: Honest `session_end` — record unhunted ranked leads (W4)

**Files:**
- Modify: `agent/orchestrator.py` (post-loop `session_end` emit)
- Modify: `agent/telemetry.py` (`compute_health_from` treats `budget_exhausted` as done-but-incomplete)
- Test: `agent/tests/test_session_end_honesty.py` (new)

**Interfaces:**
- Consumes: the hunt loop's `hunts`, `max_hunts`, and a count of ranked suspected leads left unhunted.
- Produces: `session_end` detail `{reason: "done"|"budget_exhausted", unhunted: int}`. `compute_health_from` returns `"done"` for both reasons (the run terminated cleanly) — the `unhunted` count is what the dashboard surfaces; a bare "Done" that hides unhunted leads is the bug being fixed.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_session_end_honesty.py
from amaterasu.agent.telemetry import compute_health_from


def test_budget_exhausted_is_terminal_done():
    recs = [{"type": "session_end", "ts": "2026-07-06T00:00:00Z",
             "detail": {"reason": "budget_exhausted", "unhunted": 651}}]
    assert compute_health_from(recs) == "done"


def test_done_reason_still_done():
    recs = [{"type": "session_end", "ts": "2026-07-06T00:00:00Z",
             "detail": {"reason": "done", "unhunted": 0}}]
    assert compute_health_from(recs) == "done"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_session_end_honesty.py -v`
Expected: FAIL (`budget_exhausted` currently maps to `"idle"`, per telemetry.py:129).

- [ ] **Step 3: Broaden the terminal-done check**

In `agent/telemetry.py` `compute_health_from`, replace the `session_end` branch:

```python
    if last_type == "session_end":
        detail = last.get("detail") or {}
        return "done" if detail.get("reason") in ("done", "budget_exhausted") else "idle"
```

- [ ] **Step 4: Emit the honest `session_end` in the orchestrator**

Track unhunted ranked leads. Before the final `session_end` emit (~756), compute the remainder — count hosts whose worklist still held ranked (`case in {"seed","suspected","cve"}`) leads when the global `hunts >= max_hunts` break fired. Maintain a counter `unhunted = 0` incremented in the outer host loop when `hunts >= max_hunts` and the host had eligible `raw_items` beyond `root`. Then:

```python
    reason = "budget_exhausted" if hunts >= max_hunts and unhunted else "done"
    elog.emit("session_end", detail={"reason": reason, "unhunted": unhunted})
```

Replace the existing `elog.emit("session_end", detail={"reason": "done"})` at the end of `run()`.

- [ ] **Step 5: Run the agent suite**

Run: `python3 -m pytest agent/tests -q`
Expected: PASS. (If an existing test asserts `session_end` equals exactly `{"reason":"done"}`, update it to accept the new `unhunted` field.)

- [ ] **Step 6: Commit**

```bash
git add agent/orchestrator.py agent/telemetry.py agent/tests/test_session_end_honesty.py
git commit -m "feat(agent): honest session_end records unhunted ranked leads (W4)"
```

---

## Task 10: Dashboard run-status shows hunted/unhunted (W4)

**Files:**
- Modify: `dashboard/` (the run-status renderer that reads `compute_health`/`session_end`)
- Test: per the dashboard's existing test setup (`dashboard/**/tests` or `*.test.jsx`)

**Interfaces:**
- Consumes: `session_end.detail.unhunted`; per-host `host_phase` from telemetry.
- Produces: run header renders `Done (H/T hunted, U unhunted)` where `T` = core hosts, `H` = hosts that reached `hunt`+, `U` = `session_end.unhunted` (or `T-H` if absent). Never a bare "Done" while `U > 0`.

- [ ] **Step 1: Locate the status renderer**

Run: `grep -rn "session_end\|compute_health\|Done" dashboard/ --include=*.js --include=*.jsx --include=*.py | head`
Read the file that renders the run header status badge.

- [ ] **Step 2: Write the failing test**

Following the dashboard's existing test style (e.g. `dashboard/frontend/src/components/*.test.jsx`), assert that given a `session_end` with `unhunted: 651` and 27 hosts at `hunt`+ of 692 core, the header text contains `27/692 hunted` and `651 unhunted`. (If the dashboard has no JS test harness for this component, add a small pure helper `formatRunStatus({hunted, total, unhunted})` in the same module and unit-test that helper instead.)

```javascript
// dashboard/frontend/src/components/runStatus.test.js  (or matching location)
import { formatRunStatus } from './runStatus';

test('done with unhunted shows counts, never bare Done', () => {
  expect(formatRunStatus({ done: true, hunted: 27, total: 692, unhunted: 651 }))
    .toBe('Done (27/692 hunted, 651 unhunted)');
  expect(formatRunStatus({ done: true, hunted: 692, total: 692, unhunted: 0 }))
    .toBe('Done');
});
```

- [ ] **Step 3: Run test to verify it fails**

Run the dashboard test command (check `dashboard/package.json` scripts — likely `npm test` from `dashboard/frontend`).
Expected: FAIL (`formatRunStatus` undefined).

- [ ] **Step 4: Implement `formatRunStatus`**

```javascript
// runStatus.js
export function formatRunStatus({ done, hunted, total, unhunted }) {
  if (!done) return 'Running';
  if (!unhunted) return 'Done';
  return `Done (${hunted}/${total} hunted, ${unhunted} unhunted)`;
}
```

Wire it into the run-header component to replace the bare "Done" badge.

- [ ] **Step 5: Run the test**

Run the dashboard test command.
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add dashboard/
git commit -m "feat(dashboard): run status shows hunted/unhunted, never a bare Done that hides unhunted leads (W4)"
```

---

## Self-Review

**Spec coverage:**
- RC1 (guillotine) → Task 6/7 (compaction + progress-gated extension). ✓
- RC2 (silent no_probe) → Task 5 (explicit `killed`, delete found=0 silent path) + Task 1 (`hunt_verdict`). ✓
- RC3 (no machine verification / no Burp client) → Task 3+4 (`proof_check` over attached response). ✓
- RC4 (compaction off / bloat) → Task 6 (`HUNT_COMPACTION=True`, lap-bounded). ✓
- RC5 (665 stuck / dishonest done) → Task 8 (budget) + Task 9 (honest session_end) + Task 10 (dashboard). ✓
- Traceability gaps (verdict/chain/cut-reason) → Task 1 + Task 2. ✓
- W4 drivable-arsenal → intentionally deferred to a separate spec/plan (documented in spec). ✓

**Placeholder scan:** no TBD/TODO; every code step shows code. Task 7 Step 4 and Task 9 Step 4 describe orchestrator wiring in prose because the surrounding loop is large — the exact helper bodies and call shapes are given; the implementer inserts them at the cited line ranges.

**Type consistency:** `parse_verdict`/`proof_check` signatures match across Tasks 3–5; `gate(..., proof_check=)` consistent Tasks 4–5; `run_hunt(..., on_lap, lead_lap_cap)` consistent Tasks 6–7; `hunt_verdict` detail schema identical in Tasks 1, 2, 5, 9; `_persist_inflight`/`_resume_carry` consistent Task 7.

**Known follow-ups (not blockers):** the live cost/coverage validation (mean input/call < 150K; unhunted → 0 on re-run) is a run-time measurement, done after landing W1–W3 on a small tiktok slice — it is a success *criterion*, not a code task.

---

**Plan complete.** Covers W1 (telemetry) → W2 (verdict gate) → W3 (compaction/extension/durability) → W4 (budget/completion/dashboard). W4 drivable-arsenal is split into its own future plan.
