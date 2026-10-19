# Agentic Swarm S1 — Roster Reorg Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development or superpowers:executing-plans. Checkbox steps.

**Goal:** Converge the 14 role docs onto the ~7-persona model (§4) WITHOUT destabilizing dispatch — specialization stays in the skill axis; add a persona only where the TOOLCHAIN genuinely differs. Highest-value concrete win first: a `logic_hunt` persona for business-logic (26% convert, no dedicated persona today).

**Architecture:** Persona = cognitive job + toolchain (expensive, keep lean). Class specialization = the 66 skills + RAG (cheap, already there). This plan does NOT rename existing roles (breaks `assemble.py`/`dispatch`); it (a) documents the 7-persona target map, (b) adds `logic_hunt` as a first-class persona routed from business-logic, reusing the business-logic skill + browser toolchain.

**Spec:** `docs/superpowers/specs/2026-10-18-agentic-swarm-evolution-design.md` §4, §11c Q1/Q2.

## Target persona map (documentation, not a rename)

| persona | consolidates (today's roles) | toolchain |
|---|---|---|
| explorer | recon, explore, triage, triage_batch, recon_strategist | recon arsenal + js-mining + crawl |
| pentester | hunt, payload_smith | HTTP send/replay; class via injected skill |
| auth_hunt | auth_hunt | replay harness (own/cross/unauth) |
| logic_hunt | (NEW) | browser-use flows (business-logic) |
| verifier | validate (+ S4 verify) | replay + adversarial re-test |
| coordinator | strategist, senior | read-only + Claude-on-demand (S4 lever1) |
| report | report | read-only |
| support | cve-analyst, policy_gate | unchanged |

## Global Constraints
- No rename of existing role docs/keys that `assemble.py` or `dispatch` resolve — additive only. (stability)
- A new persona must carry a DISTINCT toolchain, else it belongs in the skill axis. (§4)

## Review Focus
- **business-logic lead routes to logic_hunt, not generic hunt** when the persona exists. → Task 1.
- **No regression to existing role resolution** (`build_context`, `assemble`). → Task 1 tests.

---

### Task 1: Add `logic_hunt` persona + route business-logic to it

**Files:**
- Create: `agent/roles/logic_hunt.md` (persona doc — business-logic cognitive job + browser-flow toolchain; mirror `auth_hunt.md` structure).
- Modify: `agent/personas.py` — map persona for business-logic in `build_context`/`skill_dir_for` consumers; ensure the business-logic skill is inlined for `logic_hunt` (like `auth_hunt` inlines `idor-replay`).
- Modify: `agent/routing_gate.py` — `resolve("business-logic").persona == "logic_hunt"` (extend the persona mapping beyond the current `"hunt"` default for this one class + toolchain).
- Test: `agent/tests/test_logic_hunt_persona.py`

- [ ] Step 1: Write failing test — `routing_gate.resolve("business-logic").persona == "logic_hunt"` and `.specialist is True`; `build_context("logic_hunt", "business-logic")` includes the business-logic skill content.
- [ ] Step 2: Run → FAIL.
- [ ] Step 3: Add the role doc + the persona mapping (a small `_CLASS_PERSONA = {"business-logic": "logic_hunt"}` in routing_gate, default "hunt"); wire `logic_hunt` into `_ROLE_SKILL`/build_context so its skill inlines.
- [ ] Step 4: Run → PASS; run `agent/tests/test_personas*.py` + `test_routing_gate.py` + `test_skill_reachability.py` → green.
- [ ] Step 5: Re-run `plugin/assemble.py` (or its test) to confirm the new role assembles; commit.

### Task 2 (deferred): verifier persona doc + explorer/coordinator consolidation docs
- [ ] Lower priority — mostly documentation + non-breaking aliases. Do only after S1 Task 1 + S2 land, to avoid churn during active multi-session work.

## Notes
- Persona reassignment of idor→auth_hunt etc. is deliberately NOT done here — telemetry shows idor already hunted; moving its toolchain is risk without proven gain. business-logic is the one class with a distinct toolchain AND high convert AND no home today.
