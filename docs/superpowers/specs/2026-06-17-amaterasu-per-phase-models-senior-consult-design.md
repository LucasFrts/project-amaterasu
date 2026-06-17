# Per-Phase Model Selection + Senior Consult — Design

**Date:** 2026-06-17
**Status:** Approved (design)
**Component:** amaterasu engine (`amaterasu/agent/`)

## Problem

Two related gaps in how the amaterasu engine drives `claude -p` agents:

1. **One model for everything.** Every LLM phase (triage, hunt, validate, report) runs on a single
   model — `config.DEFAULT_MODEL = "claude-sonnet-4-6"` — passed uniformly through
   `orchestrator.run(model)` → `run_agent(model=...)` → `provider.complete` → `claude -p --model`.
   The per-role `model:` frontmatter in `roles/*.md` (recon=haiku, others=sonnet) is **dead metadata**:
   `run_agent` overrides it with the run-level `model`. Light phases (report) overpay; there is no way
   to spend more where it matters.

2. **No senior reasoning tier.** A mid model (sonnet) hunting one surface sometimes sees a real signal
   but cannot connect the pieces, find the bypass, or chain weak signals into a confirmed bug. There is
   no path to bring a stronger reasoner (opus) onto a specific hard lead without running opus broadly
   (which would explode cost — a real run is ~1200 hunts: 3 classes × ~396 hosts).

## Goals

- Cut cost/speed: cheap model on mechanical phases, mid model on real hunting/triage/validation, and a
  strong model **only** at key moments.
- Add a **senior consult layer**: opus acts as a senior specialist that the sonnet "mid dev" calls for
  help at key moments — with full context (fingerprint + triage seed + RAG), strong prompt + attached
  skills, and **read-only** access to internal tooling (RAG, Burp MCP traffic, evidence). Opus advises;
  it never drives the flow, sends attack traffic, or confirms a finding on its own.
- Keep opus rare and bounded so it does not undo the cost savings it sits on top of.

## Non-Goals

- Opus taking over the hunt loop / sending its own attack requests (explicitly rejected — advise-only).
- An in-context `consult_advisor` MCP tool that nests `claude -p` (Option A). The state contract is
  designed so it can replace the controller-mediated seam later, but it is **out of scope** here.
- Per-phase CLI override flags (`--model-hunt` etc.). YAGNI for the first cut; the uniform `--model`
  override is retained.
- Changing recon/fingerprint/rank — they are deterministic, no LLM.

---

## Part A — Per-Phase Model Policy

### Default policy (no flags)

| Phase | Model | Rationale |
|---|---|---|
| recon / fingerprint / rank | — (deterministic) | no LLM |
| **triage** | sonnet (MID) | keystone — its confidence scores govern hunt spend; cheap triage would misprice every hunt |
| **hunt** | **sonnet** for real leads; **haiku** for no-signal/very-low-confidence (case-3 root fallback, or case-2 `seed.confidence < HUNT_CONF_CUT`) | sonnet is the "mid dev" executor; haiku only for throwaway exploration |
| **validate** | sonnet (MID) | low volume; guards credibility (false-confirms damage the program) |
| **report** | haiku (CHEAP) | mechanical write-up, once per run |
| **opus (HEAVY)** | never a fixed phase model | only via the senior consult layer (Part B) |

### Config (`config.py`)

```python
MODEL_CHEAP = "claude-haiku-4-5-20251001"
MODEL_MID   = "claude-sonnet-4-6"
MODEL_HEAVY = "claude-opus-4-8"          # senior consult only — never auto-selected as a phase model

PHASE_MODELS  = {"triage": MODEL_MID, "validate": MODEL_MID, "report": MODEL_CHEAP}
HUNT_CONF_CUT = 0.6                        # case-2 seed.confidence >= CUT -> MID, else -> CHEAP
HUNT_MODEL_SEED  = MODEL_MID               # case 1 (external seed_surface, no triage score)
HUNT_MODEL_NOSIG = MODEL_CHEAP             # case 3 (root fallback, no signal)
```

### Model selection helper

A single pure, unit-testable source of truth (in `config.py` or a small `models.py`):

```python
def model_for(phase: str, *, case: str | None = None, seed: dict | None = None) -> str:
    """Return the model id for a phase.

    For hunt, `case` selects the worklist branch ("seed" | "suspected" | "root");
    `seed` is the triage suspected entry, used to confidence-tier the "suspected" case.
    """
    if phase == "hunt":
        if case == "seed":                                 # case 1: external seed_surface
            return HUNT_MODEL_SEED
        if case == "root":                                 # case 3: root fallback, no signal
            return HUNT_MODEL_NOSIG
        conf = (seed or {}).get("confidence", 0)           # case 2: triage suspected
        return MODEL_MID if conf >= HUNT_CONF_CUT else MODEL_CHEAP
    return PHASE_MODELS.get(phase, MODEL_MID)
```

Hunt worklist cases map to models as:
- **case 1** (external `seed_surface`) → `model_for("hunt", case="seed")` → `HUNT_MODEL_SEED` (sonnet — intentional surface).
- **case 2** (triage suspected) → `model_for("hunt", case="suspected", seed=seed)` → conf-tiered (sonnet ≥0.6, else haiku).
- **case 3** (root fallback) → `model_for("hunt", case="root")` → `HUNT_MODEL_NOSIG` (haiku).

The orchestrator already labels each worklist item with its case and seed (Part of the existing
worklist build), so it passes both to `model_for`.

### `--model` override

`--model` default becomes **unset** (`None`):
- unset → per-phase policy above.
- set → forces that one model on **every** phase (back-compat + escape hatch).

`orchestrator.run` gains awareness: when an explicit override model is passed, it bypasses `model_for`
and the senior consult layer uses it too (so `--model opus` makes everything opus, `--model haiku`
makes everything haiku — a blunt but predictable override).

### Honesty fix

Sync the now-accurate `model:` frontmatter in `roles/*.md` to match the policy (documentation only —
the engine reads `config`, not the frontmatter). Removes the misleading dead metadata.

---

## Part B — Senior Consult Layer (opus)

Opus is a senior specialist the sonnet hunt agent consults at key moments. Controller-mediated
(Option B). Opus advises only — it reads, reasons, and returns a plan; sonnet executes; validate
confirms.

### B.1 Triggers (when sonnet asks, + a controller safety net)

Sonnet self-requests a consult with one of these reason codes:

- **`blocked`** — hit a wall: WAF/403, N payloads with no progress, or near max-turns.
- **`strong_candidate`** — saw an exploitable-smelling signal (reflection, timing diff, error leak) but
  the PoC will not land; wants a bypass/chain.
- **`unknown_surface`** — tech/response it does not understand; wants direction.
- **`needs_chaining`** — multiple weak signals that may chain (e.g. open-redirect + token in URL → ATO)
  that it cannot connect alone.

**Controller safety net (deterministic):** an **impact-class** candidate (RCE, SSRF-to-internal,
auth-bypass, account-takeover) that `validate` **rejected** triggers **one** forced consult before the
candidate is discarded — catches the case where the weak model did not know it should have asked.

### B.2 Rules (anti-abuse / budget)

- **Proportional budget:** `OPUS_CONSULT_BUDGET = max(1, ceil(live_hosts / 5))` consults per run.
  Exhausted → no more consults; sonnet proceeds solo. Tunable constant in `config.py`.
- **Per-lead cap:** at most **1** consult per surface item (one stubborn lead cannot drain the run).
- **Cooldown:** after receiving advice, sonnet must make **≥1 real attempt** with that advice before any
  further consult on the same lead (no immediate re-ask; also bounded by the per-lead cap of 1).
- **Dedup/cache:** a consult is keyed by a situation hash `(host, vuln_class, signal)`. An identical
  situation reuses the prior advice from cache instead of spending another opus call.
- **Evidence bar:** a consult request **must** carry concrete evidence (a real request/response summary
  and a concrete `signal`). A request with empty `tried`/`signal` is rejected by the controller, which
  tells sonnet to gather data first. Kills lazy/empty consults.
- **Reason-code whitelist:** only the four reason codes above are valid; others rejected.

### B.3 Communication protocol

The controller sits between the two agents and **enriches** every consult with the host's fingerprint,
the triage seed, and a fresh `rag_search` for the vuln_class (this is where "skills + RAG bem refinado"
lands).

**Consult request — sonnet → controller → opus:**
```json
{
  "reason": "strong_candidate|blocked|unknown_surface|needs_chaining",
  "host": "api.example.com",
  "vuln_class": "ssrf",
  "goal": "what I am trying to prove",
  "tried": ["GET /fetch?url=http://127.0.0.1 -> 200 1.9s vs 0.2s baseline", "..."],
  "signal": "the concrete tell I saw",
  "blockers": "WAF on raw IPs; only https URLs reflected",
  "question": "specific ask for the senior"
}
```

**Advice — opus → controller → sonnet:**
```json
{
  "assessment": "is this real? likely bug?",
  "next_steps": [{"action": "send request X with payload Y", "why": "...", "expect": "..."}],
  "tool": "arsenal tool / Burp technique to use",
  "stop_if": "kill condition — when to give up",
  "confidence": 0.0
}
```

- **Round cap: 2** exchanges per consult — (request → advice), plus **one** optional follow-up where
  opus asks for a single extra data point and returns refined advice. Hard stop after that.

### B.4 Opus capabilities (`roles/senior.md`)

- **Model:** `claude-opus-4-8`. Strong, specific senior-analyst prompt; attached skills.
- **Read-only tooling:** `rag_search`; Burp MCP **read** (inspect already-captured requests/responses);
  evidence files. May investigate before answering — high processing.
- **Forbidden:** sending new/attack requests, mutating state, driving the hunt loop, confirming a
  finding. Advice-only. Stays strictly in scope.

### B.5 Wiring

1. Hunt JSON contract gains a `consult` shape alongside `candidates` — sonnet returns **either**
   candidate findings **or** a consult request (a new status the controller recognizes; tolerated by the
   existing malformed-reply handling).
2. Controller, on seeing a `consult`: validate reason-code + evidence bar → check budget + per-lead cap +
   cooldown + dedup cache. If any gate fails, skip the consult (and tell sonnet why on dedup/bar).
3. If admitted: dispatch `run_agent("senior", enriched_packet, …, model=MODEL_HEAVY)` with read-only
   tooling, decrement the budget, cache the advice by situation hash.
4. Inject the advice into a **continued** hunt dispatch (same sonnet hunt, seeded with the advice), up to
   the round cap.
5. Sonnet executes `next_steps`; resulting candidate flows into the normal `validate` gate.

The consult request/advice contract is deliberately tool-agnostic so a future in-context
`consult_advisor` MCP tool (Option A) can replace the controller-mediated rounds without changing the
agents' message shapes.

### B.6 Who confirms

Sonnet executes the senior's plan; `validate` (sonnet) confirms or kills. **Opus never confirms a
finding on its own.**

---

## Data Flow (end to end)

```
recon/fingerprint/rank  (deterministic)
        │
     triage (sonnet)  → subdomain.suspected (ranked, with confidence)
        │
     hunt worklist per host:
        case1 seed_surface → sonnet
        case2 suspected    → sonnet if conf≥0.6 else haiku
        case3 root         → haiku
        │
        ├─ candidate(s) ──────────────► validate (sonnet) ──► confirmed
        │                                     │ reject + impact-class
        │                                     └─► forced consult (safety net)
        └─ consult request ──► controller gates (budget/bar/dedup/cooldown)
                                     │ admit
                                     └─► senior (opus, read-only RAG+Burp+evidence)
                                              │ advice (≤2 rounds)
                                              └─► continued hunt (sonnet) → validate
        │
     report (haiku)
```

## Testing Strategy

All testable offline with `FakeProvider` + fake `runner_fn` (no container, no real `claude`):

- `model_for` — pure function: each phase, hunt confidence boundary (0.59 vs 0.6), seed=None cases.
- `--model` override — unset → policy; set → uniform.
- Consult gates — budget exhaustion, per-lead cap, cooldown, dedup cache hit, evidence-bar rejection,
  reason-code whitelist. Each as a focused unit test on the gate function.
- Proportional budget — `max(1, ceil(hosts/5))` for host counts {1, 4, 5, 6, 20}.
- Controller safety net — impact-class candidate rejected by validate forces exactly one consult; non-
  impact rejection does not.
- Round cap — consult loop stops after 2 exchanges even if opus keeps asking.
- Senior role — `load_role("senior")` loads; `build_context("senior")` carries the persona; opus model
  id in frontmatter; advice JSON parsed and injected into the continued hunt body.
- Integration — full pipeline with a `FakeProvider` scripted to emit a consult then a candidate, asserts
  the senior was dispatched with the enriched packet and the budget decremented.

## Open / Tunable (defaults chosen, adjustable in review)

- `OPUS_CONSULT_BUDGET = max(1, ceil(live_hosts / 5))`
- per-lead cap = 1
- round cap = 2
- `HUNT_CONF_CUT = 0.6`

## Affected Files (anticipated)

- `amaterasu/agent/config.py` — model constants, `PHASE_MODELS`, hunt cut, consult budget/caps, `model_for`.
- `amaterasu/agent/orchestrator.py` — per-phase model dispatch, consult gates + controller-mediated loop,
  `--model` override semantics, safety-net trigger in the validate path.
- `amaterasu/agent/triage.py` — pass `model_for("triage")`.
- `amaterasu/agent/dispatch.py` — unchanged interface (`run_agent` already takes `model`); may add a
  consult-aware reply parse helper.
- `amaterasu/agent/roles/senior.md` — new opus consult persona (read-only tooling, advise-only).
- `amaterasu/agent/roles/*.md` — sync `model:` frontmatter to the policy (honesty fix).
- Tests across `amaterasu/agent/tests/`.
