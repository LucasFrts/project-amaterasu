# amaterasu ↔ DeepSeek Harness (DSH) integration

Brings the **amaterasu** bug-bounty engine into the **DeepSeek Harness** so a
DSH agent can (1) actively hunt with the RAG/skills/arsenal, (2) run the hunt
pipeline in the background and monitor/steer it, and (3) fan out parallel
hunts with DSH's `subagent`/`workflow` primitives — while preserving
amaterasu's deterministic scope/RoE/post-PoC safety layers unchanged.

This is the **CLI path** of amaterasu's own Group D roadmap
(`docs/superpowers/specs/2026-08-29-hackbot-toolkit-direction-design.md`) —
the MCP path is NOT used because dsh has no MCP client (verified against its
Host Services; the roadmap spec already flagged this as an open item).

## Components

| Piece | Where | What |
|---|---|---|
| CLI facade | `agent/dsh_bridge.py` (+ `agent/tests/test_dsh_bridge.py`) | Thin JSON router over **existing** code: `list_capabilities`/`load_skill`/RAG query/the railed `arsenal_mcp_server._run`/`compute_status`/`analyze_run`/`append_directive`/the orchestrator. Adds no safety logic of its own. |
| Durable tool package | `dsh-integration/package/dsh-tool-amaterasu/` + `dsh-integration/install.sh` | A Cordis plugin (`apply(ctx)` → `ctx.tools.register(defineTool(...))`) registering the 9 `amaterasu_*` tools; installed into `$DSH_HOME/profiles/node_modules` and wired by the preset row `tool-amaterasu`. |
| Agent preset | `~/.dsh/.agent-presets/amaterasu/` | Copy of `standard` with a bug-bounty persona (scope/ROE/one-apex rules) + the `tool-amaterasu` row — durable. |
| Operator skills | `.dsh/skills/amaterasu-{operator,pipeline,active-hunt}/SKILL.md` | Discovered by `@deepseek-ai/dsh-skill-filesystem` from the project root (`.dsh/skills`). |
| (Prototype) dynamic plugin | `amtrs-1` (process-local Cordis plugin) | Same 9 tools via `harness.registerTool` — the live-in-this-session prototype the durable package replaces. |

## Key decisions (aligned with the repo's own roadmap)

- **Reuse the capability registry, do not rebuild it.** `agent/capabilities.py`
  (already merged) is the seam; the bridge is a thin CLI facade over it.
- **Pipeline = one opaque `full_hunt` capability.** Per the superseding
  `capability-registry` spec, the phase-extraction refactor was aborted
  (branch `fix/phase-extraction-part1`); the pipeline is NOT decomposed into
  per-phase MCP tools. Subsets still work via the existing `--phases` CLI flag.
- **Railed arsenal only.** `amaterasu_arsenal` uses `arsenal_mcp_server._run`
  (14 curated tools + justification + flag allowlist + audit). It does NOT
  expose `invoke_capability`'s raw arsenal branch, which the code itself flags
  as operator-only.
- **Retrieval-first skills.** The 74 hunt skills stay served by
  `amaterasu_skill`/`amaterasu_rag`; only 3 operator skills are DSH skills.

## Tools

- `amaterasu_capabilities(kind?, vuln_class?)` — enumerate arsenal/skills/personas/pipeline.
- `amaterasu_skill(name)` — load one hunt skill (read-only).
- `amaterasu_rag(text, k?, source?)` — RAG retrieval (writeups + CVEs).
- `amaterasu_arsenal(tool, target, scope[], args?, justification?)` — railed, fail-closed on scope.
- `amaterasu_status(apex?)` — live `compute_status` snapshot (read-only).
- `amaterasu_report(apex)` — bounded `report.md`.
- `amaterasu_cost(apex)` — cost/tool/loop telemetry from `events.jsonl` (read-only).
- `amaterasu_directive(apex, seed_host, vuln_class, hint?)` — steer: promote a capped class.
- `amaterasu_run(apex, scope[], phases?, provider?, model?, egress?, mock?, background?)` — full pipeline / `--phases` subset; `background=true` spawns detached, `mock=true` is offline.

## Usage patterns

**Pipeline mode (run + monitor):**
```
amaterasu_run(apex, scope, background=true)      # launch detached, get pid+log
amaterasu_status(apex)                            # poll (5-key snapshot)
amaterasu_cost(apex)                              # cost/tool/loop telemetry
amaterasu_report(apex)                            # final report
```
Steer between runs with `amaterasu_directive` (appends `targets/<apex>/directives.jsonl`).

**Active mode (hunt a lead in parallel):**
```
amaterasu_capabilities(kind="skill", vuln_class="sqli")
amaterasu_skill("sqli-hunting")
amaterasu_rag("tech + vuln_class")
amaterasu_arsenal(tool="sqlmap", target, scope, justification="...")
# fan out independent leads: subagent / workflow
```

**Dry-run (offline wiring check):**
```
amaterasu_run(apex="x.local", scope=["x.local"], mock=true)
```

## Installing the durable package

```bash
./dsh-integration/install.sh     # copies dsh-tool-amaterasu into $DSH_HOME/profiles/node_modules
```
The preset row is already in `~/.dsh/.agent-presets/amaterasu/agent.cordis.yml`:
`- id: tool-amaterasu / name: 'dsh-tool-amaterasu'`. Start a new session on the
`amaterasu` preset to get the 9 tools without the dynamic plugin.

## Package rooting

`python3 -m amaterasu.…` runs from the **parent** dir of the checkout
(the import root). The `amaterasu_*` tools do this automatically; raw `bash`
must `cd` to the parent first.

## Safety

Unchanged from amaterasu, single-sourced in Python:
1. Pre-dispatch scope gate (fail-closed) — enforced by the railed arsenal and
   the orchestrator; `scope[]` is required in every mutating tool.
2. Rules of engagement (no writes/deletes/spam/DoS) — persona + operator skill.
3. Post-PoC scope audit — unchanged in `orchestrator.py`.
Aggressive tools need `justification` + `--confirm`; `--egress off` refuses a
real target (loopback/`--mock` only); `AMATERASU_ARSENAL_SAFE_MODE=1` reverts
to human-in-the-loop.

## Assumptions / limitations

- Real-target hunting requires the arsenal container + the egress layer
  (`arsenal/docker/egress-up.sh`); `--mock`/loopback need neither.
- `.env` must carry `DEEPSEEK_API_KEY` (present); `rag query` works without a
  prebuilt index (embedding model loads lazily), `rag.build ingest` builds the
  persistent index.
- The durable package lives in `$DSH_HOME/profiles/node_modules` (a symlink
  farm over the DSH checkout). Re-run `install.sh` after any DSH checkout
  refresh. It is not an npm publish — `dsh plugin add` is the alternative if
  the package were published.

## Verification

- `python3 -m pytest agent/tests/test_dsh_bridge.py` — 20 offline tests (list,
  skill, rag, arsenal fail-closed rails, status, report, cost, directive, run,
  stdin-json dispatch).
- Tool smoke: `amaterasu_capabilities` / `amaterasu_rag` /
  `amaterasu_arsenal` (destructive-flag refusal) / `amaterasu_status` /
  `amaterasu_cost` / `amaterasu_run --mock` (full pipeline → `report.md`).
- Preset: `agentPresets.standingKeyFor('amaterasu')` mounts clean **with** the
  durable `dsh-tool-amaterasu` row resolving and activating.
