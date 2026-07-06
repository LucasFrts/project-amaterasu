# Hunt "Confirm-or-Die" Reform — Design

**Date:** 2026-07-06
**Status:** Draft (approved for planning)
**Author:** amaterasu maintainers

## Problem

The last full run (`tiktok.com`, 2026-07-02→03) completed with **0 confirmed
findings**, `session_end: done`, and a cost of ~$11.3. An unbiased read of
`events.jsonl` (14,836 events) shows the pipeline is not extracting the
project's potential. Four mechanical root causes, each grounded in code/config,
not opinion:

### RC1 — Hunts are guillotined mid-investigation (turn cap)

37 of 41 hunt LLM calls hit their turn cap (18 or 26 turns). The **last recorded
thought of every capped hunt is mid-flow**, often at the moment of progress:

- `safety-enforcement.tiktok.com` — "VERY interesting! `/passport/sso` → 301 …
  this is the **gateway**" ✂️
- `support.tiktok.com` — "Now I have real data! I can see the article content.
  Let me enumerate more fields…" ✂️
- `lp.tiktok.com` — found the exact boundary of an input filter (`{}`→404 vs
  `{ }`→blocked) ✂️
- `scm-us.tiktok.com` — "`/passport/*` returns internal server error … This is
  intere—" ✂️

The agent is not giving up. It is cut off by `max_turns` and the pivot code then
closes the lead as `found=0`.

### RC2 — No verdict is forced at the budget boundary → silent `no_probe`

When cut off, the agent's final reply lacks a structured, evidence-bearing
candidate. `evidence.gate()` (`agent/evidence.py:42`) returns
`("hypothesis", "none", "no_probe")`, the orchestrator files it as a hypothesis
(`orchestrator.py:617-622`), and it **never becomes a candidate, never reaches
validate**. Every one of the run's 40 pivots is `found=0`; every hypothesis and
evidence event carries `verdict=hypothesis, source=none, reason=no_probe`.
Nothing forces the terminal question "did this confirm, or is it dead, and why?"

### RC3 — Machine verification is never wired

`evidence.gate(cand, gate.allows, burp_verify=None)` is called with
`burp_verify=None` at **every** call site (`orchestrator.py:608`, and the
re-hunt path). The gate's `has_probe_evidence()` check already requires a
candidate to carry both `request` and `response` — but the hunt prompt only asks
for `vuln_class, url, poc, proof_note`, so candidates rarely include a captured
request/response pair, and the deterministic `burp_verify` hook is never
supplied. Confirmation depends entirely on LLM self-report.

**Constraint discovered during planning:** there is **no Python-side Burp
client**. The hunt agent reaches Burp only through MCP (`mcp__burp__*`) inside
the `claude`/DeepSeek CLI subprocess; the orchestrator (pure Python) cannot open
a Burp connection. Therefore "machine verification" cannot mean "the orchestrator
replays the request through Burp." It means: the agent — which already sends
every probe via `mcp__burp__send_http1_request` — must **attach the exact
request it sent and the response it got** to any `confirmed` candidate, and the
Python gate then **verifies the claimed proof marker deterministically against
that attached response** (status code / reflected token / error string). No new
Burp client; the verification is a pure function over data the agent already
holds.

### RC4 — Compaction is OFF; single long sessions cause context bloat

`HUNT_COMPACTION = False` (`agent/config.py:70`). Every hunt runs as one long
session with no `carry_forward`. Result: hunt calls reach **1.17M input tokens
at 26 turns**; the lap-chain machinery in `agent/hunt_runner.py` (which bounds
transcript growth to a single lap and preserves progress via `carry_forward`) is
built but disabled. This is *why* the turn cap is kept low, which causes RC1.

### RC5 — Coverage: 665 of 692 core hosts never hunted

Triage produced **446 suspected signals across 692 core hosts**, but the hunt
budget resolved to ~14 hosts. Per-host last-phase (the dashboard's `Phase`
column) confirms: **665 core hosts are stuck at `phase=triage`** — hunt never
began for 96% of the in-scope core surface. The run nonetheless reported `done`.
The completion criterion is host-blind: it declares victory when the *hunt
budget* is exhausted, not when the *ranked surface* is worked. The dashboard's
run-level "Done" is therefore misleading — it coexists with 665 unhunted hosts.

### Traceability status (what we already have)

Good news: we **do** capture the agent's reasoning. 776 of 1,011 `llm_call`
events carry a `thoughts[]` array (per-turn text + the tool calls the agent
made). We also emit `phase_change`, `tool_call`, `tool_run`, `pivot`,
`hypothesis`, `evidence`, `decision`, `consult`, `reasoning`, `finding`. Gaps:
no per-(host,lead) **verdict** record, no causal linkage
`evidence → hypothesis → pivot → outcome`, no **cut-reason** (was the lead
capped, killed, or confirmed?), and thoughts are truncated on some calls.

## Goals / Non-Goals

**North star (success metric):** no lead ends in a silent `no_probe`. Every lead
resolves to exactly one of three outcomes — `confirmed` (with evidence),
`killed` (with a traceable reason), or `continue` (promising; earns more
budget). "The process must not die in the middle of a hunt with potential."

**Goals**

1. A promising, in-progress hunt is never guillotined — it is extended.
2. Every lead produces a durable, auditable verdict.
3. Impact-class candidates are machine-verified, not self-reported.
4. Turn budgets can rise without token bloat (compaction on).
5. Coverage rises past 14 hosts; the run's `done` reflects real surface worked.
6. A crashed process resumes an in-flight hunt from its last lap.

**Non-Goals**

- Not changing the scope gate, recon, rank, or report assembly (all sound).
- Not introducing new LLM phases; judgment stays where it already lives.
- Not touching the egress layer or arsenal container plumbing.
- Not chasing internal-tier (2,534) hosts in this reform — core first.

## Design

Four workstreams, ordered by causal dependency. Each is independently testable
and instruments the next.

### W1 — Chain telemetry (instrument first, so we can measure the rest)

Add the missing traceability *before* changing behavior, so the effect of
W2–W4 is measurable against this run's baseline.

- New event **`hunt_verdict`**, emitted once per (host, lead) at lead close:
  `{outcome: confirmed|killed|continue|capped, reason, cut_reason, turns_used,
  lead_key, vuln_class}`. `cut_reason ∈ {confirmed, killed_by_agent,
  no_progress_cap, budget_exhausted, extended}`.
- **Causal linkage:** `evidence`, `hypothesis`, `pivot`, and `finding` events
  gain a `lead_key` (and keep `parent`) so a single lead's chain
  `evidence → hypothesis → pivot → hunt_verdict` is reconstructable.
- `agent/cost_report.py` gains two sections: **"leads without a verdict"** (must
  be 0 after W2) and **"capped mid-investigation"** (leads that hit the cap
  while progressing — the RC1 signal).
- Ensure `thoughts[]` is persisted untruncated for the final turn of each hunt
  (the verdict turn).

**Test:** replay the tiktok `events.jsonl` fixture; assert every hunted lead has
exactly one `hunt_verdict`, and that the baseline shows 40 `capped` /
0 `confirmed` (reproducing today's failure before we fix it).

### W2 — Three-state verdict gate + hybrid machine verification (the core)

Replace the binary hypothesis/candidate split with a **three-outcome** terminal
gate. At the end of a lead's budget the agent MUST emit a structured verdict;
the orchestrator refuses to close a lead on a shapeless reply.

Verdict schema (agent reply, last turn):

```json
{ "status": "confirmed" | "killed" | "continue",
  "vuln_class": "...",
  "poc": "<request/response proof>",        // required iff confirmed
  "kill_reason": "<why this is dead>",       // required iff killed
  "carry_forward": "<what's confirmed/ruled out + exact next step>" } // iff continue
```

- **`confirmed`** → runs the evidence gate. **Hybrid verification (no Burp
  client — see RC3 constraint):**
  - The verdict schema requires `request` + `response` on a `confirmed` reply.
    The gate's existing `has_probe_evidence()` + in-scope-host check apply as
    today.
  - impact-class (a `PROOF_REQUIRED` set derived from `PIVOT_PRIORITY_CLASSES`:
    rce, ssrf, auth-bypass, mfa-bypass, account-takeover, ato, idor, sqli, ssti,
    xxe) → a **`proof_check` callable** is wired into `evidence.gate` that
    deterministically checks the candidate's declared `proof_note` marker
    against the **attached response** (e.g. reflected token present, expected
    status, error-string match). Disagreement → demoted to hypothesis with
    `reason: unverified_vs_proof`. This is a pure function over the agent's own
    captured data — it needs no Burp connection.
  - non-impact class → self-reported `poc` accepted (as today) but tagged
    `evidence_source: self_report` so it is auditable and down-weighted.
- **`killed`** → emits `hunt_verdict{outcome: killed, reason: kill_reason}`. The
  silent `no_probe → found=0` path is deleted; a dead lead is now explicit.
- **`continue`** → does NOT close the lead. Feeds W3 (budget extension). Bounded
  by the hard per-lead ceiling so it cannot loop forever.

Gate change: `evidence.gate()` gains a `proof_check` parameter (a
`Callable[[dict], Optional[bool]]` over the candidate) supplied for
`PROOF_REQUIRED`-class candidates; `None` (default) preserves today's behavior
for tests/mock and non-impact classes. This replaces the never-usable
`burp_verify` hook, which assumed a Python Burp client that does not exist.

**Test:** a fake provider returns each of the three statuses; assert
(a) confirmed-impact with a replayable request → candidate + validate,
(b) confirmed-impact whose replay disagrees → killed (false positive caught),
(c) killed → `hunt_verdict{killed}` and no candidate,
(d) continue → lead re-enqueued with carry, not closed.

### W3 — Compaction on + promising-lead budget extension + durability

- **`HUNT_COMPACTION = True`.** Hunts run as lap-chains; each lap is bounded to
  `HUNT_LAP_MAX_TURNS`, and `carry_forward` bridges laps so transcript growth is
  per-lap, not per-budget. Target: mean hunt input/call falls from ~530K to
  <150K tokens.
- **Budget extension for progress:** a `continue` verdict (W2) grants additional
  laps **only while the lead is demonstrably progressing** — reuse the existing
  progress signal (`made_progress`: a new candidate or newly accepted in-scope
  surface). A `continue` with no progress counts toward `NO_PROGRESS_CAP` and is
  then force-verdicted (killed with `reason: no_progress`). A hard per-lead lap
  ceiling (`HUNT_LEAD_LAP_CAP`, new) bounds total work so extension can't run
  away. This is the concrete guarantee that a **promising hunt is extended, not
  guillotined**, while a stalled one still dies fast.
- **Durability:** persist the current lead's `carry_forward` + lap index into
  `state.json` at each lap boundary (atomic write, as state already is). On
  resume, an in-flight hunt restarts from its last lap's carry instead of from
  scratch. This closes the "process dies mid-hunt" gap at the crash level, on
  top of the turn-cap level closed by extension.

**Test:** (a) compaction on, a 3-lap hunt that emits `continue` twice then
`confirmed` runs to completion with bounded per-lap context;
(b) kill the run between laps (simulate crash) → resume reads carry from
state.json and continues the same lead;
(c) a `continue` that never progresses hits `NO_PROGRESS_CAP` → force-killed.

### W4 — Coverage + honest completion + drivable arsenal

- **Selection:** raise host coverage past 14 by consuming the ranked suspected
  signals. Keep `compute_hunt_budget` but re-tune `HUNT_PER_HOST` /
  `HUNT_BUDGET_CAP` so a program the size of tiktok works its high-confidence
  suspected leads, not an arbitrary 14. (Ties to the known `max-hunts` gap:
  budget must be ranked-aware, not a flat global.)
- **Honest completion:** the run is `done` only when **no ranked suspected lead
  above the confidence cut remains unhunted**, OR the budget is explicitly
  exhausted *and that is recorded* (`session_end{reason: budget_exhausted,
  unhunted: N}`). The dashboard run-status shows `Done (H/T hunted, U unhunted)`
  — never a bare "Done" while ranked leads are untouched. This directly fixes
  the 665-stuck-at-triage misreport.
- **Drivable arsenal — DEFERRED to a separate plan.** Exposing the arsenal
  (`arsenal/runner.py`, which runs tools via `docker exec`, NOT via MCP) to the
  hunt agent requires an MCP wrapper around the runner — a distinct subsystem
  from the confirm-or-die core. It does not fix the reported 0-findings /
  no_probe / 665-stuck failures, so it is split into its own spec→plan
  (`2026-07-??-hunt-drivable-arsenal`). This spec's implementation plan covers
  W1 + W2 + W3 + coverage/completion only.

**Test:** (a) with N ranked suspected leads above cut, assert the loop dispatches
all of them (or records `budget_exhausted` with the exact remainder);
(b) `session_end` carries `unhunted` count; (c) an arsenal tool invoked from a
hunt agent is scope-gated exactly as a direct runner call (out-of-scope target
refused).

## Data Flow (after reform)

```
lead ─▶ hunt (lap-chain, compaction on)
          │  each lap: agent probes; may call Burp OR curated arsenal tool
          │  persists carry_forward → state.json  (durable)
          ▼
    verdict (forced, 3-state)
     ├─ confirmed ─▶ evidence.gate (needs attached request+response)
     │                 ├─ PROOF_REQUIRED ─▶ proof_check vs response ─▶ candidate ─▶ validate ─▶ confirm/consult
     │                 │                     └ disagree ─▶ hypothesis{unverified_vs_proof}
     │                 └─ non-impact     ─▶ self_report candidate ─▶ validate
     ├─ killed ──────▶ hunt_verdict{killed, reason}          (explicit, no silent no_probe)
     └─ continue ────▶ progress? ─ yes ─▶ +laps (≤ HUNT_LEAD_LAP_CAP)
                                  └ no ──▶ NO_PROGRESS_CAP ─▶ force-kill{no_progress}
```

Every terminal edge emits exactly one `hunt_verdict`. `report`/`done` gate on
ranked coverage, not raw budget.

## Config changes (summary)

| Key | Now | After |
|---|---|---|
| `HUNT_COMPACTION` | `False` | `True` |
| `HUNT_LEAD_LAP_CAP` | — (new) | hard per-lead lap ceiling for `continue` extension |
| `HUNT_PER_HOST` / `HUNT_BUDGET_CAP` | flat, resolved to ~14 | ranked-aware, works suspected leads above cut |
| `evidence.gate` verify hook | unused `burp_verify=None` | `proof_check` fn for `PROOF_REQUIRED` classes (pure fn over attached response) |
| `PROOF_REQUIRED` | — (new) | classes whose `confirmed` verdict must pass a deterministic proof-marker check |
| `evidence.gate` outcomes | hypothesis / candidate | confirmed / killed / continue |
| `session_end` detail | `{reason: done}` | `{reason: done\|budget_exhausted, unhunted: N}` |

## Risks & Mitigations

- **Budget extension runaway** → hard `HUNT_LEAD_LAP_CAP` + progress-gated
  extension + `NO_PROGRESS_CAP` fallback. Extension is earned per-lap, not
  granted upfront.
- **Missing/garbled attached response** → `proof_check` returning `None` means
  "can't determine → don't fail the hunt"; fall back to self-report with
  `evidence_source: self_report` (never lose the candidate). Only an explicit
  `False` (marker provably absent from the response) demotes to hypothesis.
- **Coverage rise inflates cost** → compaction (W3) must land before/with W4 so
  per-hunt cost drops enough to absorb more hosts. W1's cost_report gates this:
  don't widen coverage until mean input/call is under target.
- **Crash-resume replays work** → carry_forward persists *decisions/next-step*,
  not raw transcript; a resumed lap re-derives cheaply and is idempotent on the
  scope gate.

## Rollout / Ordering

W1 → W2 → W3 → W4. Land W1 first and re-baseline against the tiktok fixture.
Each subsequent workstream is validated by re-running `--mock` end-to-end plus
its unit tests, and (for W3/W4) a live re-run of a small slice of tiktok core to
confirm the mean-cost and coverage targets before widening.

## Success Criteria (measurable)

1. `hunt_verdict` present for 100% of hunted leads; **0 leads without a verdict**.
2. **0 silent `no_probe → found=0`** closures; every dead lead has a
   `kill_reason`.
3. `PROOF_REQUIRED`-class `confirmed` candidates carry an attached
   request+response and pass `proof_check` (or are demoted with
   `unverified_vs_proof`) — never promoted on bare self-report.
4. Mean hunt input/call **< 150K tokens** (from ~530K).
5. A promising lead (emits `continue` with progress) runs to a terminal verdict
   instead of being cut at the turn cap — demonstrated on the
   `safety-enforcement` / `support.tiktok.com` style leads that were guillotined.
6. Run `done` reports `unhunted: N`; on a re-run, **N core suspected-above-cut
   leads → 0** (or an explicit, recorded `budget_exhausted`).
7. A simulated crash mid-hunt resumes the same lead from its last lap.
