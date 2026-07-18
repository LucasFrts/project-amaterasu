# Spec B — Claude Interactive Hunt Skill Set (~/.claude/skills)

**Date:** 2026-07-18
**Status:** Design — approved for planning
**Sibling spec:** `2026-07-18-playbook-flow-enrichment-design.md` (Spec A)

## Goal

A full standalone offensive skill set in `~/.claude/skills/`, self-contained and
driven by hand by Claude Code, plus one orchestration skill that runs amaterasu and
Claude in parallel — Claude reading amaterasu's run data to potentiate the hunt.

## Scope boundary

**B owns every file under `~/.claude/skills/`.** Amaterasu-internal changes (promoting
new vuln classes into the pipeline) belong to Spec A. B is content-heavy: skill
authoring + one methodology/orchestration skill + install. No amaterasu repo code.

## Target location

`~/.claude/skills/bb-hunt/<name>/SKILL.md` — a **namespaced** directory so the set does
not collide with the existing `~/.claude/skills/claude-red/Skills/` offensive-* set.
Global personal skills, repo-independent, loaded in every Claude Code session.

## Source skills (~33, from `/home/lucas/projects/bug-bounty/recon-skills/`)

- `recon/`: `api-noauth-hunt`, `cache-attack`, `deep-invade`,
  `firebase-supabase-attack`, `jwt-attack`, `llm-prompt-injection`, `phpinfo-to-rce`,
  `web-enumeration`
- `chains/`: `cross-attack-chains`
- `redteam/`: `bug-bounty`, `bb-methodology`, `hunt-api-misconfig`, `hunt-ato`,
  `hunt-auth-bypass`, `hunt-business-logic`, `hunt-cache-poison`, `hunt-csrf`,
  `hunt-deserialization`, `hunt-dom`, `hunt-firebase`, `hunt-file-upload`, `hunt-idor`,
  `hunt-laravel`, `hunt-nodejs`, `hunt-nextjs`, `hunt-llm-ai`, `hunt-open-redirect`,
  `hunt-rce`, `hunt-sqli`, `hunt-nosqli`, `hunt-springboot`, `hunt-subdomain`,
  `hunt-supabase`, `hunt-websocket`, `hunt-xss`, `hunt-xxe`, `hunt-source-leak`,
  `enterprise-vpn-attack`

## Content strategy — full standalone hunt set

Each skill is **self-contained**: Claude never needs an amaterasu or claude-red skill
open to use it. Port the full source body, normalize frontmatter, and generalize
away environment-specific assumptions.

## Components

### B1 — Skill port + normalize
For each source skill:
1. Copy to `~/.claude/skills/bb-hunt/<name>/SKILL.md` (+ any referenced assets).
2. Rewrite frontmatter to Claude-Code skill format: `name` (kebab), `description`
   with **trigger phrases** ("Use when hunting <class> on <signals>…") so Claude
   auto-loads it at the right moment.
3. Strip environment-specific assumptions: agentiko-worker paths
   (`/root/output/...`), PT-BR-only report templates (keep as an option, not a
   hardcode), hard references to a specific worker container.
4. Framework skills stay **dedicated** (`hunt-laravel`/`nodejs`/`nextjs`/`springboot`
   remain separate) — matches Spec A's dedicated-per-framework decision.

### B2 — Chaining (two distinct things)
1. **`cross-attack-chains` = the vuln-chaining skill.** Its purpose is composing
   *confirmed findings* into higher-impact chains (finding inventory → chain viability
   → severity-upgrade matrix → chain reporting). It is a technique skill, NOT a router
   hub. Keep its chain catalog and deliverable format.
2. **Contextual cross-references.** When skill A's body covers a topic that skill B
   exploits, add a "see also" reference link (e.g. `hunt-idor`'s GraphQL node
   traversal → link `hunt-graphql`/`hunt-api-misconfig`; `phpinfo-to-rce` → link
   `hunt-rce`). Bidirectional where the overlap is mutual. May also reference the
   matching `amaterasu:*` or `claude-red` skill. These are lightweight links, not a
   routing layer.

### B3 — Orchestration skill (`bb-parallel-hunt`)
The flow/direction skill. Teaches Claude to:
- Launch amaterasu autonomously
  (`python3 -m amaterasu.agent.orchestrator <apex> --scope <dir>`).
- Read amaterasu's run artifacts **read-only**: `events.jsonl`, per-host
  `targets/<apex>/<sub>/state.json`, blackboard, findings, cost/telemetry — to see
  what amaterasu found, what surface it mapped, and where it stalled.
- Drive Claude's own manual hunt in parallel on the same scope: dedup against
  amaterasu's covered surface, and aim Claude at the judgment-heavy leads amaterasu
  punts (business logic, multi-step chains, anything needing human-like reasoning).
- Feed findings back into the report without racing amaterasu (no writes to
  amaterasu state; Claude keeps its own notes).

It references the `bb-hunt/*` skills for technique detail and the `amaterasu:*`
skills where amaterasu already covers a class.

### B4 — Install + load verification
- An install/sync step (symlink or copy from a tracked source into
  `~/.claude/skills/bb-hunt/`), so the set is reproducible and versionable.
- A manifest/index listing the set.
- A verification test: every `SKILL.md` has valid frontmatter (`name` +
  `description`) and loads without error.

## Data flow (orchestration)

```
amaterasu run ──writes──▶ events.jsonl / state.json / findings
                              │ (read-only)
                              ▼
bb-parallel-hunt ──reads──▶ Claude manual hunt (bb-hunt/* skills)
                              │
                              ▼
                         Claude's own findings/notes ──▶ report
```

## Testing strategy
- Frontmatter/load test over `~/.claude/skills/bb-hunt/*/SKILL.md` (valid YAML,
  required keys, description has a trigger clause).
- Cross-reference integrity: every "see also" link resolves to an existing skill.
- Manual smoke: `bb-parallel-hunt` reads a sample amaterasu `events.jsonl` fixture and
  produces a correct dedup/lead summary.

## Non-goals
- No amaterasu repo code changes (Spec A owns promotion of new classes).
- No modification of the existing `claude-red` set (only reference it).
- No writes to amaterasu run state from the orchestration skill (read-only).

## Open questions (resolve in planning)
- Tracked source of truth for the `bb-hunt/` set: keep a copy in the amaterasu repo
  (e.g. `plugin/interactive-skills/`) that installs to `~/.claude/skills/`, or author
  directly in `~/.claude/skills/` and track separately? (Lean: track a source copy in
  repo → install step syncs, so the set is versioned and reproducible.)
- Naming: `bb-hunt` vs another namespace prefix (must avoid `claude-red` collision).
