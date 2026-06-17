# amaterasu — Plugin Packaging + Browser-use + Polish (sub-project A4c)

**Date:** 2026-06-17
**Status:** Design approved, ready for implementation plan
**Project:** amaterasu (umbrella) → sub-project **A: Arsenal** → slice **A4c** (final)

---

## 1. Context

amaterasu fuses the workspace's hacking capabilities into one impact-first
bug-bounty agent. Build order **B → B2 → C → A**, A as **A1 → A2/A3 → A4**, A4 as
**A4a → A4b → A4c (this spec, the closer)**.

- **A1/A2/A3** — capability manifest, 55 materialized skills (`amaterasu/arsenal/
  skills/`) indexed into C, scope-safe tool runner + tool cards. DONE.
- **A4a/A4b** — agent orchestrator spine (`amaterasu/agent/`) + MCP hands
  (Burp/HackerOne/rag_search) with a Burp decision gate. DONE.
- **A4c (this spec)** — close the fusion: package amaterasu as an installable
  **Claude Code plugin** (so the skills/agents/commands are usable interactively,
  sharing the same assets the autonomous engine uses), wire **browser-use** as a
  thin optional visual-exploration tool, and **polish** the role prompts.

**North star — IMPACT-first.** A4c is distribution + a visual capability, not new
hunting logic. The two run modes share one asset set: autonomous (`amaterasu
hunt`, skills via `rag_search`, token-efficient) and interactive (Claude Code
plugin, skills auto-load by topic + slash commands).

---

## 2. Deliverables

| # | Deliverable | What |
|---|---|---|
| 1 | **Plugin manifest** | `amaterasu/.claude-plugin/plugin.json` + `marketplace.json` (PortSwigger/BugHunter pattern) |
| 2 | **`assemble.py`** | builds the plugin layout (`skills/` symlinks, `agents/`, generated `commands/`) from the real assets; idempotent |
| 3 | **Slash commands** | `commands/amaterasu-hunt.md`, `amaterasu-recon.md`, `amaterasu-validate.md` (generated) — prompts that drive the engine CLI |
| 4 | **Role agents** | `agent/roles/*.md` gain Claude Code agent frontmatter (name/description/tools/model) + sharper bodies; a new `explore.md` |
| 5 | **browser-use wiring** | `Bash(tooling/browser-use/run.sh:*)` added to the agent's `allowed_tools`; `explore` role; graceful (capability, not a gate) |
| 6 | **`install.sh`** | runs `assemble` + registers the plugin (symlink into `~/.claude/plugins/`) |
| 7 | **Prompt polish** | sharpen the 5 role prompts to reference the real skills, tool cards, MCP, and the runner |

---

## 3. Two modes, one asset set

```
amaterasu/
├── arsenal/skills/<id>/SKILL.md     # 55 A2 skills (already name/description frontmatter)
├── agent/roles/<role>.md            # role prompts -> Claude Code agents (A4c adds frontmatter)
├── .claude-plugin/
│   ├── plugin.json                  # manifest
│   └── marketplace.json
├── plugin/assemble.py               # assembles the layout below
├── skills/   -> symlinks to arsenal/skills/*     (assembled)
├── agents/   <- copies of agent/roles/*.md       (assembled)
└── commands/ <- generated slash-command .md      (assembled)
```

- **Autonomous** (`amaterasu hunt`) — the A4a/A4b engine; skills reached via
  `rag_search` (no auto-load; token-efficient). Unchanged by A4c.
- **Interactive** (Claude Code plugin) — `install.sh` registers the assembled
  plugin; Claude Code auto-loads the 55 skills by topic, exposes the role agents,
  and the slash commands drive the engine.

A4c does not duplicate the skills — `skills/` are symlinks to the canonical
`arsenal/skills/`.

---

## 4. Plugin manifest

`amaterasu/.claude-plugin/plugin.json`:
```json
{
  "name": "amaterasu",
  "owner": {"name": "lucas"},
  "metadata": {
    "description": "Impact-first bug-bounty agent — 55 curated skills, scope-safe tool runner, RAG-grounded hunt/validate/report.",
    "version": "1.0.0"
  },
  "plugins": [
    {
      "name": "amaterasu",
      "source": "./",
      "version": "1.0.0",
      "description": "Autonomous + interactive bug-bounty: skills auto-load by topic, /amaterasu-hunt|recon|validate slash commands, MCP hands (Burp/HackerOne/rag_search), scope-safe tool runner."
    }
  ]
}
```
`amaterasu/.claude-plugin/marketplace.json` mirrors the BugHunter marketplace
shape (name/owner/plugins) so the plugin is discoverable.

---

## 5. `assemble.py`

```python
def render_command(name: str, description: str, body: str) -> str   # pure
def assemble(root: Path) -> dict                                    # idempotent
```

- **`render_command`** — returns a Claude Code command `.md`: a `---\ndescription:
  ...\n---` frontmatter + a prompt body. Pure/testable.
- **`assemble(root)`** —
  - `skills/` → a symlink per `arsenal/skills/<id>` (55). The A2 SKILL.md already
    carries `name`/`description`; Claude Code auto-loads by topic.
  - `agents/` → copy each `agent/roles/<role>.md` (post-polish, with frontmatter).
  - `commands/` → write generated `amaterasu-hunt.md`, `amaterasu-recon.md`,
    `amaterasu-validate.md`. Each body instructs the operator/Claude to run the
    engine, e.g. `python3 -m amaterasu.agent.orchestrator <apex> --scope <dir>`.
  - returns `{"skills": N, "agents": N, "commands": N}`. Re-running clears +
    rebuilds the assembled dirs (idempotent; safe after a skills/roles change).

The three generated command bodies (exact text in the plan):
- `/amaterasu-hunt <apex> <scope-dir>` → full autonomous hunt.
- `/amaterasu-recon <apex> <scope-dir>` → recon+rank+analyst map (cheap).
- `/amaterasu-validate <apex>` → re-run validate on existing candidates.

---

## 6. Role agents + prompt polish

Each `agent/roles/<role>.md` becomes a Claude Code agent: add frontmatter
```yaml
---
name: amaterasu-hunt
description: <when this agent is used>
tools: Bash, Read, Write, Grep, Glob
model: claude-sonnet-4-6
---
```
then a sharpened body that references the real arsenal: the relevant A2 skill, the
tool cards / `rag_search`, the A3 runner, the MCP hands (Burp proxy, HackerOne).
The five roles: `recon`, `hunt`, `validate`, `report`, and the new `explore`.

The autonomous engine keeps its inline prompt builders (`_hunt_body` etc in
`orchestrator.py`); A4c keeps the inline builders and the role-`.md` bodies
consistent (both reference the same arsenal). No engine refactor.

---

## 7. browser-use wiring (thin, optional)

- New role `agent/roles/explore.md` — a visual-exploration agent: when a target
  is a JS-heavy SPA with unknown layout, or evidence needs a screenshot, drive
  `tooling/browser-use/run.sh "<task>"`.
- `provider.DEFAULT_ALLOWED` gains `"Bash(tooling/browser-use/run.sh:*)"` so the
  hunt agent may invoke it.
- **Graceful, not gated** (it is a capability, not a security control like Burp):
  if the browser-use venv / vision-LLM key is not set up, the `run.sh` call simply
  fails and the agent moves on. The `explore` role says "use only if available;
  prefer deterministic tools otherwise." A `doctor`-style note may report whether
  browser-use is set up, but there is no abort gate.
- Not a new phase — `explore` is a tool the `hunt` agent chooses for visual
  targets; the deterministic recon/rank/analyst/validate flow is unchanged.

---

## 8. Project skeleton

```
amaterasu/
├── .claude-plugin/
│   ├── plugin.json
│   └── marketplace.json
├── plugin/
│   ├── __init__.py
│   ├── assemble.py
│   └── tests/
│       ├── test_assemble.py
│       └── test_manifest.py
├── agent/roles/
│   ├── recon.md  hunt.md  validate.md  report.md   # + frontmatter (polished)
│   └── explore.md                                   # new
├── install.sh
└── (assembled at install: skills/  agents/  commands/)
```

`skills/`, `agents/`, `commands/` are generated by `assemble`/`install.sh` and are
gitignored (rebuildable); `plugin.json`/`marketplace.json`/`install.sh`/the role
`.md` are committed.

---

## 9. Testing (TDD)

- **`test_render_command`** — `render_command` produces valid `---\ndescription:
  ...\n---` frontmatter + a body containing the engine invocation.
- **`test_assemble`** — on a fake `root` (with `arsenal/skills/x/SKILL.md` and
  `agent/roles/hunt.md`): `assemble` creates a `skills/x` symlink (or copy), an
  `agents/hunt.md`, and `commands/amaterasu-hunt.md`; the returned counts match;
  a second run is idempotent (no duplication, no error).
- **`test_manifest`** — `.claude-plugin/plugin.json` parses, has `name ==
  "amaterasu"` and a non-empty `plugins` list.
- **`test_allowed_includes_browser`** — `provider.DEFAULT_ALLOWED` includes the
  browser-use Bash tool; the A4b MCP/argv tests still pass (the added entry does
  not change the no-mcp path).
- **One opt-in live check** — `bash install.sh --dry-run` (or `python3 -m
  amaterasu.plugin.assemble`) on the real tree → 55 skills, 5 agents, 3 commands
  assembled; `plugin.json` valid.

---

## 10. Non-goals (YAGNI)

- No rebuild of browser-use — only a Bash wiring + the `explore` role.
- No engine refactor to load role bodies from the `.md` files — inline builders
  stay; role `.md` double as the plugin agents.
- No new LLM provider.
- No auto-install of browser-use's venv / vision-LLM key (the wiring is graceful;
  setup is the user's, documented in the README).
- No marketplace publish / external distribution — local install only.
- No change to the autonomous engine's token-efficient skills-off behavior.

---

## 11. Open considerations

- **symlink vs copy for `skills/`.** Symlinks keep one source of truth
  (`arsenal/skills/`) and are instant; if a target filesystem/harness dislikes
  symlinks, `assemble` falls back to copy. The plan covers both via a `link=True`
  flag (default symlink, copy fallback on `OSError`).
- **Claude Code agent discovery.** Agents live in `agents/` at the plugin root
  (the BugHunter/cbb convention); the role `.md` frontmatter (`name`,
  `description`) is what Claude Code reads. Extra A2 frontmatter keys on skills
  are ignored by Claude Code.
- **Command bodies are prompts, not shells.** A Claude Code slash command is a
  markdown prompt; `/amaterasu-hunt` instructs Claude to run the engine via Bash
  (with the user's args), it does not itself execute. That keeps the command
  inside Claude Code's permission model.
- **browser-use cost.** Each browser-use step spends a vision-LLM call; the
  `explore` role is explicit that it is a last resort for unknown UI / evidence,
  not a default — consistent with the impact-first, token-efficient north star.
- **Closing the fusion.** After A4c, amaterasu is complete: B/B2 corpora → C RAG →
  A1 manifest → A2 skills → A3 tool runner → A4 agent (spine + MCP hands +
  plugin/browser). Both autonomous and interactive, scope-safe, impact-first.
