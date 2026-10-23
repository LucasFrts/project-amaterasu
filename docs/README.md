# amaterasu docs

Design specs, plans, and operational notes. Specs and their implementation plans
live under `superpowers/`:

- `superpowers/specs/*-design.md` — the design/spec for a subsystem or slice.
- `superpowers/plans/*.md` — the ordered implementation plan produced from a spec.

Operational notes live directly under `docs/` (egress bring-up, bounded-hunt
context, browser spike).
Operator guides: `login-descriptor.md` (pointing amaterasu at a target's login
flow, with `credentials.example.json` as a worked template). This index groups the designs by subsystem so the newer
overlays are discoverable from one place.

## Subsystem map

### Reasoning layer (Strategist + two-tier memory + impact validation)
The overlay that briefs the hunter and hardens the 7-Q gate. Code: `agent/strategist.py`,
`agent/strategist_effects.py`, `agent/pivots.py`, `agent/mcp/memory_mcp_server.py`,
`agent/impact_validation.py`.
- `specs/2026-07-08-amaterasu-reasoning-layer-design.md` — umbrella design (4 slices).
- `plans/2026-07-09-reasoning-layer-slice-1-memory.md` — two-tier memory (S1).
- `plans/2026-07-09-reasoning-layer-slice-2-hunter.md` — retrieval-first hunter (S2).
- `plans/2026-07-09-reasoning-layer-slice-3a-strategist.md` — Strategist (S3a).
- `plans/2026-07-09-reasoning-layer-slice-3b-effects-distill.md` — effects/distill (S3b).
- `plans/2026-07-09-reasoning-layer-slice-4-impact-validation.md` — impact validation (S4).

### SP2 — Deep crawl (authenticated endpoint harvest)
Feeds the hunt worklist. Code: `agent/crawl.py`.
- `specs/2026-07-07-sp2-deep-crawl-endpoint-harvest-design.md` — design.
- `plans/2026-07-07-sp2-slice1-harvest-core.md` … `slice5-live-wiring.md` — slices 1–5.

### SP3 — Stateful replay harness (authz + race)
Capture a live instance and replay it. Code: `agent/replay.py`,
`agent/mcp/replay_mcp_server.py`, `agent/auth_hunt.py`.
- `specs/2026-07-07-sp3-stateful-replay-harness-design.md` — design.
- `plans/2026-07-07-sp3-slice{1,2,3,4a}-*.md`,
  `plans/2026-07-08-sp3-slice4{b,c}-*.md` — instance capture, replay/diff, race
  primitives, sweep core, egress MCP tool, auth-hunt phase.

### SP4 — Copilot (interactive control channel)
Shared-drive control over a live run. Code: `agent/copilot.py`, `agent/copilot_control.py`.
- `specs/2026-07-08-sp4-copilot-design.md` — design.
- `plans/2026-07-08-sp4-slice{1,2}-*.md`, `plans/2026-07-09-sp4-slice3-burp-traffic-channel.md`.

### SP1 — Session substrate + assisted hunting
Auth context, cred store, browser bring-up/capture.
- `specs/2026-07-07-sp1-session-substrate-design.md`,
  `specs/2026-07-07-deep-app-assisted-hunting-macro-design.md` — designs.
- `plans/2026-07-07-sp1-slice{1,2,3}-*.md`.

### Browser driver
Swap to the chrome-devtools driver. Code: `agent/browser.py`, `agent/browser_backend.py`,
`agent/agent_browser.py`.
- `specs/2026-07-08-agent-browser-driver-swap-design.md`,
  `specs/2026-07-08-agent-browser-open-decisions.md`.
- `plans/2026-07-08-agent-browser-driver-swap.md`.

### Egress mesh (VPNGate pool + ProtonVPN)
The only IP cover — host runs no VPN. Config: `arsenal/egress/`.
- `specs/2026-06-26-rotating-egress-layer-design.md`,
  `specs/2026-06-29-egress-coherence-hardening-design.md`.
- Operational: `egress-bringup.md`, `egress-poc-evidence.md`.

### TUI cockpit + telemetry
Live Textual terminal cockpit (tails `events.jsonl`, no server/database) + cost
report. Code: `agent/graph.py`, `agent/cost_report.py`, `agent/tui/`. Superseded
the earlier web dashboard (FastAPI + frontend, retired 2026-10-23); the specs
below predate that move and describe the dashboard-era design this cockpit
replaced.
- `specs/2026-06-18-telemetry-dashboard-design.md`,
  `specs/2026-06-30-dashboard-flow-storyline-redesign-design.md`,
  `specs/2026-06-30-map-flow-redesign-design.md`,
  `specs/2026-07-02-flow-map-hierarchical-clustering-design.md`,
  `specs/2026-07-02-triage-cost-and-reasoning-visibility-design.md`,
  `.superpowers/sdd/2026-10-23-tui-cockpit-redesign/` — the cockpit's own design.
- See also `agent/tui/README.md`.

### Provider, models, senior consult
- `specs/2026-06-26-amaterasu-deepseek-provider-design.md` — DeepSeek default provider.
- `specs/2026-06-17-amaterasu-per-phase-models-senior-consult-design.md` — per-phase tiers.
- `specs/2026-07-07-fable-shadow-senior-design.md` — shadow senior.

### Hunt loop reforms
- `specs/2026-06-30-hunt-act-loop-design.md`,
  `specs/2026-07-06-hunt-confirm-or-die-reform-design.md`,
  `specs/2026-07-06-hunt-drivable-arsenal-design.md`,
  `specs/2026-07-06-hunt-destructive-approval-design.md`,
  `specs/2026-07-07-hunt-watchdog-and-capgap-close.md` (plan).

### Foundations (B → A3)
Knowledge base, RAG, arsenal, tool runner, orchestrator spine.
- `specs/2026-06-16-amaterasu-*-design.md` — bbd/watchstack scrapers, RAG layer,
  arsenal audit/skills, tool runner, agent orchestrator, MCP hands.
- `specs/2026-06-17-amaterasu-fingerprint-triage-specialized-hunt-design.md`,
  `specs/2026-06-18-*` — fingerprint parallelism, resume/status, triage cap.
- `specs/2026-06-27..28-*` — CVE matcher, CVE-lead intel, sector-intel RAG,
  recon-skills extraction, arsenal value extraction.
- `specs/2026-06-29-*`, `specs/2026-07-02-batch-triage-design.md` — post-integration
  coherence fixes, observability map, batch triage.

### Doc maintenance
- `specs/2026-07-10-doc-drift-audit-design.md` — this doc-drift audit (the map that
  produced these updates).
