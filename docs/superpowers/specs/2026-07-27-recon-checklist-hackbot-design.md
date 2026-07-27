# Recon Checklist / Hackbot Pivot — Design

Date: 2026-07-27
Status: approved for planning

## Problem

A user-supplied recon checklist ("Ebb & Flow" methodology, 8 sections: apex
discovery, subdomain enum, validation/filtering, port/service scan, content
discovery, JS/secrets, param mapping, vuln baseline) was compared against the
live pipeline. Findings:

1. **Telemetry bug.** `agent/cost_report.py:30` reads event type `"tool_call"`.
   `agent/orchestrator.py:492` emits `"tool_run"`. The name mismatch means
   `tool_frequency` in every cost report is silently empty for every run — the
   per-tool-call detail payload itself (`tool`, `target`, `exit`, `duration_ms`,
   `stdout_bytes`, `summary`, `result_ref`) is written correctly to
   `events.jsonl`; only this one reader misses it.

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

`agent/cost_report.py` reads `"tool_run"` (the real emitted type) instead of
`"tool_call"`. No emitter change needed — the detail payload was always
correct. Small, isolated, low risk; lands first so the rest of this work is
measurable.

### Part 2 — Generic arsenal → `runner_fn` bridge

Today `recon.py`/`fingerprint.py` only know 8 hardcoded tool names. Expose the
full `dependencies/recon_engine.sh` / arsenal catalog (amass, assetfinder,
findomain, shuffledns, dnsx, naabu, gowitness, waybackurls, gobuster,
dirsearch, trufflehog, arjun, gf, plus apex-discovery helpers: ASN lookup,
reverse whois, favicon hashing) behind the same `runner_fn(tool, target)`
interface already used for `subfinder`/`httpx-fp`. Each new tool is a catalog
entry, not a pipeline change. Scope-gate and egress enforcement are unchanged
— every new tool call still goes through `gate.allows(...)` before dispatch,
same as today.

### Part 3 — Recon-Strategist (LLM-driven dynamic depth)

Reuses the existing `Strategist` / `StrategistLedger` / `pivots.py` machinery
instead of building a parallel reasoning path. After each cheap deterministic
wave (`subfinder`, `httpx-fp`, `nuclei`, `katana`, `gau`, `ffuf` — today's
baseline, unchanged), a recon-strategist call runs at `MODEL_CHEAP` tier (same
cost class as `triage`) with:

- the partial per-host signal (tech stack, WAF/CDN presence, headers, surface
  found so far)
- RAG retrieval over the `recon-playbook`, `sector-recon-methodology`,
  `web-recon-pipeline` skills and the KB (bugbountydaily/watchstack-cve) —
  the checklist itself is merged into one of these skills so it becomes the
  literal grounding document the Strategist retrieves
- hunt-memory recall (past findings/dead-ends for this host/sector)

Output is a structured, ordered list of next stages (tool + target + reason)
written to the blackboard exactly like existing pivots — never free-form
chat, never a direct dispatch decision made by prose alone.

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

- Exact module boundaries for Part 2 (new `agent/arsenal_bridge.py` vs
  extending `arsenal/candidates.py` in place).
- Whether Part 3's recon-strategist is a new phase token or folds into the
  existing `triage` phase.
- Whether the checklist doc gets merged into `recon-playbook` or
  `web-recon-pipeline` skill (content overlap check needed before merge).
