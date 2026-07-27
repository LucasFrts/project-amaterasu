# Recon Checklist / Hackbot Pivot — Design

Date: 2026-07-27
Status: approved for planning

## Problem

A user-supplied recon checklist ("Ebb & Flow" methodology, 8 sections: apex
discovery, subdomain enum, validation/filtering, port/service scan, content
discovery, JS/secrets, param mapping, vuln baseline) was compared against the
live pipeline. Findings:

1. **Telemetry gap (corrected diagnosis).** There are two independent
   tool-invocation telemetry paths: `agent/deepseek/tools.py` emits
   `"tool_call"` for LLM-driven MCP tool calls (rag_search, replay, memory —
   this path is already on `main` and already counted correctly), and
   `agent/orchestrator.py:492` emits `"tool_run"` for deterministic arsenal
   CLI tool dispatch (subfinder, httpx-fp, nuclei, katana, gau, ffuf, fetch,
   leaklens). `agent/cost_report.py:30` only matches `"tool_call"` — so
   `tool_frequency` silently omits every arsenal CLI tool run in every cost
   report, while MCP tool calls are counted fine. The fix is additive
   (aggregate both event types), not a rename — renaming would break the
   already-working MCP metric.

2. **Coverage gap (the real "pilar faltando").** The deterministic recon/
   fingerprint pipeline only ever invokes 8 tools via `runner_fn`: `subfinder,
   httpx-fp, nuclei, katana, gau, ffuf, leaklens, fetch`. Everything else in
   `dependencies/recon_engine.sh` and the wider arsenal (amass, assetfinder,
   findomain, shuffledns, dnsx, naabu, gowitness, waybackurls, gobuster/
   dirsearch, trufflehog, arjun, gf-patterns, favicon hashing, reverse whois,
   ASN lookup) is never called by the agent. `arsenal/candidates.py` — the
   module that would bridge to `recon_engine.sh` — is not imported anywhere in
   `agent/`. This confirms the pre-existing memory note "arsenal's 35 tools
   unreachable from hunt loop" is still true, and extends it to recon.

The checklist is not a new feature request — it is an audit of coverage the
pipeline should already have.

## Goals

- Fix the telemetry reader so tool-usage stats are visible again (prerequisite
  — needed to measure whether the rest of this design actually helps).
- Make every tool in the checklist reachable by the agent through the existing
  `runner_fn(tool, target)` interface, under the existing scope-gate/egress
  guarantees — no new safety layer, reuse what's there.
- Move amaterasu from "runs a fixed short tool list" toward a **hackbot**:
  recon depth and tool selection become an LLM decision, grounded in the RAG
  KB + hunt skills + hunt-memory, instead of a hardcoded 8-tool sequence.
- Absorb wall-clock cost of slow tools (naabu full range, dirsearch/gobuster
  brute, gowitness sweeps) via parallel sub-agent dispatch, reusing the
  existing `HUNT_WAVE_WIDTH` parallel-hunt mechanism, instead of skipping them
  for time/cost reasons.
- Keep the Ebb & Flow recon↔hunt loop bounded by a **signal-based** stop
  condition (not a token/time budget) since cost/time is no longer the gate.

## Non-goals

- No new safety/scope layer — the existing pre-dispatch scope gate, ROE
  header injection, and post-PoC scope audit are unchanged and still
  fail-closed.
- No change to the hunt/validate/report phases themselves.
- Not replacing the existing Strategist/pivots/memory reasoning overlay —
  extending it to also direct recon.

## Design

### Part 1 — Telemetry fix (prerequisite, standalone)

`agent/cost_report.py` aggregates BOTH `"tool_call"` (MCP tool dispatch,
already correct) and `"tool_run"` (arsenal CLI dispatch, currently missing)
into `tool_frequency`. No emitter change needed on either side — both detail
payloads are already correct; only the reader was incomplete. Small,
isolated, low risk; lands first so the rest of this work is measurable.

### Part 2 — Register missing tools + wire callers

Correction from initial investigation: there is no bridge module to build.
`agent/orchestrator.py`'s `runner_fn(tool, target)` is already fully generic
— it forwards to `arsenal.runner.run_tool`, which looks up `tool` by name in
`arsenal/tools.yaml` (the scope-safe 35-tool registry) and applies scope-gate
+ egress the same way regardless of which tool is named. `recon.py`/
`fingerprint.py` are the only reason just 8 tools ever run: they simply never
call the others by name.

Two independent sub-steps:

1. **Already-registered, never called.** `amass`, `dnsx`, `naabu`, `arjun`
   are already valid entries in `arsenal/tools.yaml` — callable today via
   `runner_fn("amass", target)` etc. with zero registry work. Wiring these in
   is pure caller-side work (new stage functions in Part 3's catalog).
2. **Not registered at all.** `assetfinder`, `findomain`, `shuffledns`,
   `gowitness`, `waybackurls`, `gobuster`, `dirsearch`, `trufflehog`, `gf`,
   plus the apex-discovery helpers (ASN lookup, reverse whois, favicon
   hashing) have no `tools.yaml` entry. Each needs a new registry entry
   following the existing schema (`name, category, engine, invoke, safety,
   output, when_to_use, what_for, avoid_when` — enforced by
   `arsenal/registry.py:validate_registry`), same shape as the existing
   `subfinder`/`httpx-fp`/`naabu` entries.

Scope-gate and egress enforcement are unchanged either way — every tool call
still goes through the same `gate.allows(...)` + egress tier resolution
already in `arsenal/runner.py`, whether the tool has existed in the registry
for months or was added this week.

### Part 3 — Recon-Strategist (LLM-driven dynamic depth)

**Superseded by the "Resolved" notes under Open Questions below and by the
Part 3A build notes** — kept here for the original rationale, but the
MODEL_CHEAP/folded-into-triage-call description in this paragraph is NOT
what was built. What actually shipped (Part 3A, `agent/recon_strategist.py`):
a genuinely separate `ReconStrategist` class reusing `StrategistLedger` /
`state_digest` from `agent/strategist.py` as-is (not `pivots.py`), called at
`MODEL_HEAVY` tier (not `MODEL_CHEAP`), budget-gated separately from the hunt
Strategist's own budget. It is invoked by TIMING during the orchestrator's
`triage` phase block (no new `config.py:PHASES` token) but is NOT folded
into `triage.py`'s existing cheap per-host call — seeing both a real quality
tradeoff (heavier, better-reasoned decision) accepted explicitly over cost.

Per host, it is given:
- the partial per-host signal (tech stack, WAF/CDN presence, headers, surface
  found so far) via `state_digest`
- hunt-memory recall (past findings/dead-ends for this host/sector)
- (grounding via the `recon-playbook` skill was intended but is NOT yet
  wired — see "Part 3A build notes" below; the shipped persona reasons from
  methodology written directly into its own prompt instead)

Output is a structured `{"stages": [{"tool", "host", "reason"}]}` object
(`ReconTheory`), not a `pivots.py`-shaped lead list — the orchestrator
dispatches each named stage through the same scope-gated `runner_fn` every
deterministic recon stage already uses. This dispatch wiring itself is Part
3B, not yet built.

### Part 4 — Parallel multi-agent dispatch for slow stages

Reuses `dispatch.py` (`run_agent`) and the `HUNT_WAVE_WIDTH` parallel-hunt
mechanism (already shipped for hunt waves) instead of adding a new
concurrency primitive. Slow stages — `naabu` full-range, `gobuster`/
`dirsearch` brute-force, `gowitness` screenshot sweeps, deep JS-mining — are
dispatched as parallel recon sub-agents. The rest of the pipeline (other
hosts, triage, hunt on already-ready hosts) keeps moving; results join back
into the blackboard before that host enters `triage`. Concurrency ceiling
reuses the same config knob pattern as `HUNT_WAVE_WIDTH` (opt-in, bounded, not
unlimited).

### Checklist → stage catalog mapping

| Checklist section | Stage(s) (Part 2) | Trigger (Part 3) | Execution (Part 4) |
|---|---|---|---|
| 1. Apex discovery (ASN/whois/favicon/dork) | `asn_lookup`, `reverse_whois`, `favicon_hash`, `dork_seed` | only when scope is wide-open (org-wide/`*`) | parallel |
| 2. Subdomain enum | `subfinder` (existing) + `amass`, `assetfinder`, `findomain`, `shuffledns`, vhost `ffuf` | Strategist scales active/brute depth by WAF/rate-limit signal | parallel |
| 3. Validation/filter (tech-detect, WAF id, screenshots) | `httpx-fp` (existing) + `dnsx`, `gowitness` | always runs (cheap, already core) | serial |
| 4. Port/service scan | `naabu` | only if host shows no WAF/CDN (signal from §3) | parallel (slow) |
| 5. Content discovery | `gau`, `katana` (existing) + `gobuster`/`dirsearch` | brute-force only if crawl/JS-mining surface is thin | parallel (slow) |
| 6. JS/secrets | `leaklens` (existing, partial) + dedicated `trufflehog` | always runs when JS files are found | serial |
| 7. Param mapping | `arjun`, `gf` | when an endpoint with parameters lacks a clear vuln-class signal | serial |
| 8. Vuln baseline | `nuclei` (existing) | always runs | serial |

### Part 3A build notes (for Part 3B to inherit correctly)

Part 3A (the standalone `ReconStrategist` mechanism, `agent/recon_strategist.py`)
is built and merged; its final review surfaced two gaps Part 3B must close,
not assume already solved:

- **Grounding is not actually wired.** `ReconStrategist.suggest()` calls
  `run_agent(..., tools_on=False)`, and `agent/personas.py`'s `_ROLE_SKILL`
  has no `"recon_strategist"` entry (`recon-playbook` is currently
  `_REFERENCE_ONLY`, exempted from auto-injection). The Part 3A persona was
  corrected to stop claiming a live `rag_search` call / auto-loaded skill it
  doesn't have — it now reasons from the methodology already written into
  its own prompt. Part 3B must either add `"recon_strategist": "recon-playbook"`
  to `_ROLE_SKILL` (and remove `recon-playbook` from `_REFERENCE_ONLY`,
  checking whatever reachability test currently asserts that exemption) or
  deliberately keep it reference-only and rely on the in-persona methodology
  as the real grounding — pick one and update the persona wording to match.
- **The recon-strategist budget is orphaned.** `agent/config.py`'s
  `recon_strategist_budget()` is defined but not consumed anywhere yet, and
  `StrategistLedger.__init__` has no budget-override hook (only
  `floor_seconds` is overridable) — a caller currently has no way to hand it
  a `recon_strategist_budget(live_hosts)` value without either changing
  `StrategistLedger`'s constructor or mutating `.remaining` post-construction.
  Part 3B needs to resolve this before instantiating the ledger for real.

### Loop safety (Ebb & Flow bound)

Since cost/time is intentionally not the gate here, the stop condition is
**signal-based**: a host can be sent back from hunt to recon for another
expansion round, but stops when **two consecutive expansion rounds add zero
new surface** (no new host/endpoint/param) — the host is marked
`recon-exhausted`. A hard backstop ceiling of **max 3 recon↔hunt round-trips
per host** guards against a pathological case where the LLM keeps claiming
signal that isn't real. This mirrors the existing `cut_reason: no_progress`
pattern in `cost_report.py` and the project's "5-minute rule" — not a new
concept, an extension of the no-progress abort already used elsewhere.

## Open questions for the implementation plan

- Resolved: Part 2 needs no new bridge module — `runner_fn` already forwards
  generically to `arsenal.runner.run_tool` against `arsenal/tools.yaml`. Work
  is (a) new registry entries for unregistered tools, (b) new caller code.
- Resolved: Part 3's recon-strategist folds into the existing `triage` phase
  by TIMING (invoked from the orchestrator's `triage` phase block, no new
  `config.py:PHASES` token, no new CLI `--phases` value) but NOT by
  mechanism — it is a genuinely separate `MODEL_HEAVY`-tier call, reusing the
  real `StrategistLedger` gating pattern (proportional budget, floor between
  calls, one-per-lead ceiling, state-hash dedup — mirrors `strategist.py`),
  not folded into `triage.py`'s existing `MODEL_CHEAP` call. New module:
  `agent/recon_strategist.py`, structurally parallel to `strategist.py`
  (a `RECON_THEORY`-shaped reply: which checklist stages to deepen + why,
  gated the same way `StrategistLedger` gates hunt reflections). This costs
  one extra bounded LLM call class per triage phase (budget-capped, not
  per-host unconditionally) — accepted explicitly over the cheaper
  "extend triage.py's existing call" alternative, to keep the real
  Strategist/pivots reasoning quality for this decision.
- Resolved: the checklist merges into the `recon-playbook` skill
  (`arsenal/skills/recon-playbook/SKILL.md`) — name matches the content
  directly and existing overlap (it already has a 4-phase pipeline with a
  Phase 0 asset-generation + Phase 1 live-filter section) needs reconciling
  with the checklist's 8-section structure during the merge, not a blind
  append.
