# Group D — amaterasu as a hackbot toolkit (no mandatory pipeline) — Design Spec

**Date:** 2026-08-29
**Roadmap parent:** `docs/superpowers/specs/2026-08-29-ecosystem-evolution-roadmap.md` (Group D)
**Status:** approved-for-planning (pending final user sign-off on this file)

## Context

Group D asked three things: evaluate the DeepSeek Harness (`dsh`), survey other
frameworks, and decide amaterasu's strategic direction. Two concrete decisions
came out of discussion:

1. **dsh should be able to use amaterasu** — dsh (`deepseek-ai/deepseek-harness`)
   is an open-source, widely-adopted agent harness built on Cordis
   ("everything-is-a-plugin": model adapter, tool registry, session log, and
   the agent loop itself are all replaceable plugins composed from config).
   It has a large user base. Rather than amaterasu building its own
   distribution/UI, expose amaterasu's capabilities so dsh (or any other
   agent/harness) can drive them.
2. **amaterasu's pipeline stops being mandatory.** Today `orchestrator.py`
   runs a fixed phase sequence (`recon → fingerprint → triage → cve_analyst →
   hunt → auth_hunt → validate → report`). The target shape is: **toolkit +
   agents + pipeline**, none mandatory — agents (internal or external) should
   be able to fire individual pipeline phases/steps on demand, alongside the
   rest of the arsenal, instead of being forced through the full sequence.

This spec is the design for those two decisions combined — they turn out to
be one architectural change: decompose the pipeline into independently
invokable units, and expose them on enough surfaces (MCP, CLI, an internal
directive channel) that both dsh and amaterasu's own reasoning-overlay agents
(Strategist, copilot) can use them.

## Goals

- A caller (dsh, another MCP client, or a human via CLI) can invoke ONE
  amaterasu phase (e.g. just `hunt`) without running the rest of the pipeline.
- amaterasu's own internal agents (Strategist, copilot) can trigger a phase
  or a directed re-run mid-session, not just inject a seed lead (today's only
  directive type).
- The full auto-pipeline (today's default `orchestrator.py` behavior) keeps
  working byte-identically — it becomes one convenience entry point among
  several, not the only one.
- dsh has two working integration paths: MCP (mount amaterasu's `phases`
  server) and CLI (shell out via `--phases`), matching how dsh already treats
  subprocess execution and subagent delegation as swappable seams.

## Non-goals

- No rewrite of amaterasu into a Cordis-style plugin tree (that was Approach
  2, explicitly rejected in favor of the lower-risk hybrid — see Alternatives
  Considered).
- No change to `scope_gate.py` semantics, the ROE prefix, or the post-PoC
  scope audit — every new entry point reuses the existing fail-closed gate
  unchanged.
- No change to phase semantics or output shape — a phase run via MCP produces
  the same `state.json` mutation as the same phase run via `--phases` today.
- No new LLM phase and no change to the per-phase model map (`config.py`).
- dsh's own internals are out of scope — this spec only designs amaterasu's
  side of the integration surface.

## Architecture

### Component 1 — Phase extraction (behavior-preserving refactor)

`orchestrator.py`'s `run()` currently inlines each phase as a block guarded by
`_set_phase("recon")` / `_set_phase("fingerprint")` / etc. This is extracted
into top-level functions, one per canonical phase token in
`config.py:PHASES` (`recon, fingerprint, triage, cve_analyst, hunt, auth_hunt,
validate, report`):

```
def run_recon(state, sub, *, deps) -> PhaseResult: ...
def run_fingerprint(state, sub, *, deps) -> PhaseResult: ...
... (one per phase)
```

Each function keeps the exact contract its inline block already has: read
`targets/<apex>/<subdomain>/state.json`, do the phase's work, write
`state.json`, return/record an outcome. `run()` becomes a thin loop calling
these in `PHASES` order for the full-auto path — **identical behavior**,
proven by characterization tests captured before the refactor and re-run
after (golden `state.json` / `events.jsonl` diffs on a `--mock` run).

This is the only genuinely risky piece of the spec (touches the core loop).
Everything else composes on top of it without further orchestrator.py risk.

### Component 2 — `phases` MCP server (`agent/mcp/phase_mcp_server.py`)

A new MCP server, registered in `agent/mcp/amaterasu-mcp.json` alongside the
existing `rag`, `memory`, `replay`, `burp`, `hackerone`, `arsenal`, `chrome`
entries. Each tool wraps one `run_<phase>` function from Component 1. Scope
enforcement is unchanged: every tool call still goes through `scope_gate.py`
fail-closed before touching a host, exactly as the CLI path does today — this
server adds no new safety logic, it only adds a new caller of the existing
gate.

Tools return a compact JSON summary (counts, new candidates, phase outcome),
not the raw `state.json` — keeps MCP results small and matches the
context-mode-style discipline already used elsewhere in this codebase's
tooling.

### Component 3 — `directives.jsonl` gains a `type` field

`agent/directives.py` today has exactly one record shape: inject a seed lead
(`seed_host, vuln_class, hint, source_node`), consumed by the orchestrator's
existing drain-at-phase-boundary loop. This is extended with a `type` field:

- `type: "seed"` — today's behavior, unchanged, default when `type` is absent
  (back-compat for anything already writing directives).
- `type: "run_phase"` — new: `{type: "run_phase", phase: "hunt", target: <host>}`.
  The orchestrator's existing drain point dispatches on `type`; a `run_phase`
  record calls the matching `run_<phase>` function from Component 1 inline,
  in the current process, against the current `state.json`.

This is the channel that lets amaterasu's OWN agents (Strategist deciding a
re-hunt is warranted, copilot acting on an operator's steer) trigger a phase
mid-run without going through CLI or MCP — same file, same fail-closed scope
check already enforced at the drain point, just a second record shape next to
the one that already exists.

### Component 4 — CLI passthrough (no change)

`--phases <comma-list>` already supports partial-phase runs. This spec adds
no CLI change — it's documented here as the third valid entry point, so the
three surfaces (MCP, directive, CLI) are all covered by name in one place.

### Component 5 — `run_pipeline` convenience tool

One more MCP tool, `run_pipeline(apex, scope_dir, phases: list[str])`, thin
wrapper over today's full `orchestrator.py run()`. For a caller (dsh or
otherwise) that wants "just hunt this domain end-to-end" in one call without
losing the other tools' per-phase granularity.

## Data flow

**External call** (dsh via MCP, or via CLI subprocess):
```
dsh / MCP client -> phase_mcp_server tool call (or CLI --phases)
                 -> run_<phase>(state.json)
                 -> scope_gate check (fail-closed, unchanged)
                 -> phase executes
                 -> state.json updated atomically
                 -> compact JSON result returned to caller
```

**Internal call** (Strategist / copilot mid-run):
```
Strategist/copilot -> directives.append({type: "run_phase", ...})
                   -> orchestrator's existing drain-at-boundary point
                   -> run_<phase>(state.json) inline, same process/state
```

## MCP tool list

New server `phases`, registered alongside the existing 7 in
`agent/mcp/amaterasu-mcp.json`:

| Tool | Inputs | Notes |
|---|---|---|
| `phase_recon` | `apex, scope_dir, target_base?` | seeds subdomain/host discovery |
| `phase_fingerprint` | `apex, host` | tech-stack signals for one host |
| `phase_triage` | `apex, host` | deterministic signals + fast analyst |
| `phase_cve_analyst` | `apex, host` | CVE matching pass |
| `phase_hunt` | `apex, host, vuln_class?, max_hunts?` | the hunt loop, optionally scoped to one class |
| `phase_auth_hunt` | `apex, host, session?` | authenticated hunt phase |
| `phase_validate` | `apex, candidate_id` | 7-Question Gate re-check on one candidate |
| `phase_report` | `apex` | assembles the submission report from confirmed findings |
| `run_pipeline` | `apex, scope_dir, phases: list[str]` | convenience: full (or listed-subset) run in one call, same as CLI `--phases` today |

## dsh usage

Two supported integration paths, matching how dsh already treats these seams
as swappable:

- **MCP path** — dsh mounts amaterasu's `phases` server into its own plugin
  tree (a bundle/patch row, per dsh's profile-composition model). A dsh agent
  turn calls `phase_hunt` etc. directly. Best when dsh wants per-call control
  over which phase runs when.
- **CLI path** — dsh's subprocess/subagent-provider seam (the same interface
  it already uses to delegate a turn to "a fresh child agent... [or] a
  delegated turn in another product") shells out to
  `python3 -m amaterasu.agent.orchestrator <host> --scope <dir> --phases hunt`.
  Best for a dsh user who wants "run amaterasu's hunt on this" as one
  delegated turn, no MCP wiring needed.

Both paths hit the same `run_<phase>` functions and the same scope gate —
there is exactly one implementation of each phase's safety behavior,
regardless of which door the caller used.

## Alternatives considered

- **Cordis-style full plugin rewrite** (rejected): restructuring amaterasu so
  every capability is a mountable/patchable plugin, mirroring dsh's own
  architecture. Rejected for now as disproportionate — it would touch every
  package (`agent/`, `arsenal/`, `rag/`, `plugin/`), and the goals above (dsh
  interop + non-mandatory pipeline) are fully achievable with the narrower
  phase-extraction + MCP + directive-type approach. Revisit only if the
  narrower approach turns out to be a dead end in practice.
- **Agent-directed dynamic phase graph** (rejected): let the Strategist decide
  the next phase at runtime instead of a fixed `PHASES` sequence. Rejected as
  a second, independent, larger change — Component 3 (directive-triggered
  phase runs) already gives the Strategist a way to insert an out-of-order
  phase call without discarding the proven fixed-sequence auto mode.

## Open verification item (found 2026-08-29, post-approval)

dsh's own MCP-client support is **unconfirmed** — `docs/architecture.md` documents
`ctx.tools` as dsh's own model-facing tool registry, with no explicit mention of
MCP-as-a-protocol anywhere in the architecture doc. If dsh turns out not to speak
MCP, the "MCP path" in the dsh usage section above doesn't exist yet on dsh's side
— only the CLI path (`ctx.shell`/`ctx.subprocess`, which dsh clearly supports) is
confirmed to work today. This does not change Component 1-5's design (the `phases`
MCP server is still built for Claude Code and any confirmed MCP client regardless
of dsh), but verify dsh's actual MCP support before advertising the MCP path as
dsh-ready in Components 2-5's follow-up plan.

## Risks

- **Component 1 (phase extraction) is the only real risk** — a refactor of
  the orchestrator's core loop. Mitigated by characterization tests
  (before/after `--mock` run diffing `state.json`/`events.jsonl`) captured
  BEFORE any extraction begins, and by doing one phase's extraction at a time
  (8 independent, reviewable steps) rather than one big rewrite.
- MCP server proliferation (8th registry entry) — no new risk category, same
  shape as the existing 7.
- `directives.py` schema change — back-compat handled by defaulting absent
  `type` to `"seed"`; existing dashboard writers need no change.

## Self-review

- **Placeholder scan:** no TBD/"handle edge cases" — every component names
  its file, its function shape, and its caller. ✅
- **Internal consistency:** Components 2-5 all depend on Component 1 existing
  first; the architecture section states this ordering, Risks repeats it. ✅
- **Scope check:** single spec, one coherent architectural change (pipeline
  decomposition + multi-surface exposure) — not decomposed further; the
  refactor risk is called out but stays inside this spec since it's the
  prerequisite for everything else here, not a separable goal. ✅
- **Ambiguity check:** "toolkit + agents + pipeline, nothing mandatory" is
  operationalized concretely as three named entry points (MCP tool, CLI
  `--phases`, directive `run_phase`) — no vaguer restatement left in Goals. ✅

## Next step

User review of this file, then `superpowers:writing-plans` to turn Component
1 (phase extraction) into an implementation plan — it is the prerequisite for
Components 2-5, so it is Task 1 of that plan regardless of how the rest is
sequenced.
