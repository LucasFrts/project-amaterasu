# Doc-Drift Audit — bring docs in line with the current system

**Date:** 2026-07-10
**Type:** Documentation truth-up (audit map → later, an edit plan)
**Scope:** `CLAUDE.md`, `README.md`, plugin manifests, agent prompts, `skills/` index,
`commands/*.md`, a new `docs/` specs index, `dashboard/README.md`.

## Why

Docs were last trued-up around the DeepSeek/egress era. Since then five whole
subsystems landed and merged to `main`, and **none appear in `CLAUDE.md` or
`README.md`** (grep for `strategist|memory|copilot|crawl|replay|impact|reasoning`
returns zero hits in both):

- **Reasoning layer** — `agent/strategist.py`, `agent/strategist_effects.py`,
  `agent/pivots.py`, two-tier memory (`agent/mcp/memory_mcp_server.py` +
  `MemoryWriter`/recall). Reasoning-layer spec = 4 slices, ALL merged (S1 memory,
  S2 retrieval-first hunter, S3a/3b Strategist, S4 impact validation).
- **Impact validation** — `agent/impact_validation.py` (deterministic own/cross/unauth
  authz replay → injected as EVIDENCE into the 7-Q gate).
- **Stateful replay harness (SP3)** — `agent/replay.py`, `agent/mcp/replay_mcp_server.py`.
- **Deep crawl (SP2)** — `agent/crawl.py`.
- **Copilot (SP4)** — `agent/copilot.py`, `agent/copilot_control.py`.
- **Browser driver swap** — `agent/browser.py`, `agent/browser_backend.py`,
  `agent/agent_browser.py`.
- Plus `agent/auth_hunt.py`, `agent/sector.py`, `agent/telemetry.py`,
  `agent/cost_report.py`, `agent/egress_guard.py`, `agent/session.py`,
  `agent/credentials.py`, `agent/preflight.py`, `agent/vpn_check.py`,
  `agent/verdict.py`, `agent/diff.py`, `agent/cve_match.py`.

This spec is the **drift map**: per file, exactly what is stale and the corrective
direction. It is the input to a later `writing-plans` pass that produces the edit plan.

## Ground-truth numbers (verified 2026-07-10)

| Fact | Doc claims | Reality |
|---|---|---|
| Hunt skills | "55" (CLAUDE.md, plugin.json, marketplace.json) / "60+" (README) | **66 symlinks** in `skills/` → `arsenal/skills/` (67 dirs) |
| Tools in runner | "35" (CLAUDE.md) / "34" (README) | **34** (README correct) |
| Tests | "570+" (README) | **≈1164 `def test_`** (agent 879, arsenal 148, rag 46, plugin 5, dashboard 36, tools 50); memory: 824 agent / 1021 cross-pkg green |
| Assets / clusters | "232 assets / 61 clusters" (both) | **re-verify against `arsenal/manifest.yaml`** before quoting |
| Agent roles (source) | — | `agent/roles/` = **11** (adds `strategist.md`, `auth_hunt.md`); checked-in `agents/` = **9** (stale copy) |
| config tier ids | — | `DS_FLASH="deepseek-v4-flash"`, `DS_PRO="deepseek-v4-pro"`; `MODEL_CHEAP/MID/HEAVY` map onto these; default provider `deepseek` |

## Per-file drift map

### 1. `CLAUDE.md` — HIGH (most stale)
- **Architecture table**: "55 materialized hunt skills" → 66; "35 tools" → 34;
  "232 assets → 61 clusters" → re-verify.
- **Pipeline diagram** `scope→recon→fingerprint→rank→triage→hunt→validate→report`:
  omits `cve_analyst`, and the whole reasoning/memory/impact/replay/crawl overlay.
  Add a second line or note for the reasoning layer (strategist + memory recall
  feeding the hunter) and impact-validation evidence into the 7-Q gate.
- **`agent/` architecture prose**: missing ~20 modules (see "Why" list). Rewrite the
  A4a/A4b rows to name the reasoning layer, memory + replay MCP servers, impact
  validation, crawl, copilot, browser, auth_hunt, telemetry/cost_report.
- **Senior-consult section**: describes the pre-reasoning flow. Add that the
  Strategist reasoning loop and two-tier memory recall now brief the hunter, and
  that an impact-class candidate the validator rejects earns a forced consult.
- **Layout notes**: "55 hunt skills" → 66; note `agent/roles/` is the assemble
  source (11 roles) and `agents/` is a regenerated copy.
- **MCP registry line**: currently `rag, hackerone, burp, caido` — add `memory`
  and `replay` MCP servers (present in `agent/mcp/`).

### 2. `README.md` — MEDIUM
- Counts: "60+ skills" → state 66; "570+ tests" → ≈1164 (or cite the green
  suite number); "232 assets / 61 clusters" → re-verify.
- Pipeline diagram + prose omit reasoning/memory/impact/replay/crawl/copilot.
  Add a short "Reasoning layer" subsection mirroring the CLAUDE.md rewrite.
- MCP list "Burp + HackerOne + rag_search" → add `memory` + `replay`.
- Architecture table A2/A3 rows: same skill/tool count fixes as CLAUDE.md.

### 3. Plugin manifests — HIGH (user-facing, wrong number)
- `.claude-plugin/plugin.json` and `.claude-plugin/marketplace.json` both hardcode
  **"55 curated skills"** → 66. `plugin/assemble.py` counts dynamically — no change
  there; consider making the manifest wording count-agnostic ("60+ curated skills")
  so it doesn't rot again.

### 4. Agent prompts (`agents/*.md` + `agent/roles/*.md`) — MEDIUM
- **Stale committed copy**: `agents/` is missing `strategist.md` and `auth_hunt.md`
  that exist in `agent/roles/`. Regenerate via `install.sh` (or `python3 -m
  amaterasu.plugin.assemble`) so the committed `agents/` matches the source, OR add
  the two files. Prefer regeneration to keep one source of truth.
- **`model:` frontmatter**: pins old Claude ids. **Decision: update to current
  Claude ids** (plugin subagents run under Claude Code — the orchestrator's DeepSeek
  provider does NOT apply here, so DeepSeek ids must NOT go in these files). Only
  real change: `claude-sonnet-4-6` → `claude-sonnet-5`. `claude-opus-4-8` and
  `claude-haiku-4-5-20251001` are already current — leave them. Edit the source
  `agent/roles/*.md`, then regenerate `agents/`.

### 5. `skills/` index — LOW
- 66 symlinks healthy; only the *numbers cited elsewhere* are wrong (covered above).
  Optional: a one-line note wherever the count appears that the count is dynamic —
  don't hardcode.

### 6. `commands/*.md` — LOW / VERIFY
- Prompts are mostly clean (no stale model/count refs).
- **`commands/amaterasu-recon.md`** cites `--phases recon,rank,analyst`. Validate
  those phase names against the current orchestrator (README uses
  `recon,fingerprint,triage`). If `rank`/`analyst` are no longer real phase tokens,
  fix the command example. **Verify in the edit plan — do not assume.**

### 7. New `docs/` specs index — NEW ARTIFACT (in scope)
- No index/README exists under `docs/` (47 files in `docs/superpowers/specs/`).
  Add a `docs/README.md` (or `docs/superpowers/specs/INDEX.md`) grouping the specs
  by subsystem — at minimum pointing to the reasoning layer, copilot (SP4), deep
  crawl (SP2), stateful replay (SP3), impact validation, egress, and dashboard
  designs — so the new subsystems are discoverable from one place.

### 8. `dashboard/README.md` — LOW
- Fairly current (graph route, `events.jsonl`, scope-gated directives, tests).
  Light pass only: confirm the graph node taxonomy (`host → reasoning → tool_run`)
  still matches `agent/graph.py`, and that the test-run commands are correct.

## Out of scope
- No code changes beyond regenerating `agents/` and the one-line `model:` id bump.
- No rewrite of the specs themselves — only a new index that points at them.
- Bulky generated corpora (`knowledge-base/`, `rag/index`, `arsenal/manifest`) —
  gitignored/rebuildable, not doc targets.

## Success criteria
- `grep -riE 'strategist|memory|copilot|crawl|replay|impact' CLAUDE.md README.md`
  returns hits (the new subsystems are documented).
- No doc, manifest, or prompt cites a stale count (55 skills, 35 tools, 570 tests).
- Committed `agents/` matches `agent/roles/` (11 roles) after regeneration.
- A single `docs/` index lists every subsystem spec.
- `commands/amaterasu-recon.md` phase tokens are validated against the orchestrator.

## Next step
Hand this map to `writing-plans` to produce the ordered edit plan (one task per
file group, verification commands per task).
