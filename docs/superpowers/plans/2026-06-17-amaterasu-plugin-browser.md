# amaterasu Plugin + browser-use + Polish (A4c) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Package amaterasu as an installable Claude Code plugin (manifest + an `assemble` build that links the 55 A2 skills, role agents, and generated slash commands), wire browser-use as a thin optional visual tool, and polish the role prompts.

**Architecture:** A `.claude-plugin/plugin.json` manifest + `amaterasu/plugin/assemble.py` that builds `skills/`/`agents/`/`commands/` at the plugin root from the canonical assets (skills symlinked, role `.md` copied as agents, commands generated). browser-use is added to the agent's `allowed_tools` + an `explore` role; it is graceful (capability, not a gate). The autonomous engine is unchanged.

**Tech Stack:** Python 3.10 (stdlib `shutil`/`pathlib`), bash (`install.sh`), `pytest`.

**Conventions:**
- `from __future__ import annotations` atop new modules.
- `python3`; pytest via `python3 -m pytest`. Run from repo root.
- Branch `amaterasu/plugin-browser` (has A4a/A4b + all prior). Do NOT branch.
- Tests use `link=False` (copy) for portability; live install uses symlinks.

---

### Task 1: Plugin package + manifest

**Files:**
- Create: `amaterasu/plugin/__init__.py`, `amaterasu/plugin/tests/__init__.py`
- Create: `amaterasu/.claude-plugin/plugin.json`
- Create: `amaterasu/.claude-plugin/marketplace.json`
- Test: `amaterasu/plugin/tests/test_manifest.py`
- Modify: `.gitignore`

- [ ] **Step 1: Package inits + gitignore**

`amaterasu/plugin/__init__.py`:
```python
"""amaterasu Claude Code plugin packaging (sub-project A4c)."""
```
`amaterasu/plugin/tests/__init__.py`: empty.

Append to `.gitignore`:
```
# amaterasu assembled plugin layout (rebuilt by amaterasu/plugin/assemble.py)
amaterasu/skills/
amaterasu/agents/
amaterasu/commands/
```

- [ ] **Step 2: Write the manifest files**

Create `amaterasu/.claude-plugin/plugin.json`:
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

Create `amaterasu/.claude-plugin/marketplace.json`:
```json
{
  "name": "amaterasu",
  "owner": {"name": "lucas"},
  "plugins": [
    {
      "name": "amaterasu",
      "source": "./",
      "description": "Impact-first bug-bounty agent (skills + tool runner + autonomous agent)."
    }
  ]
}
```

- [ ] **Step 3: Write the failing test**

Create `amaterasu/plugin/tests/test_manifest.py`:
```python
import json
from pathlib import Path


def test_plugin_manifest_valid():
    data = json.loads(Path("amaterasu/.claude-plugin/plugin.json").read_text())
    assert data["name"] == "amaterasu"
    assert isinstance(data["plugins"], list) and data["plugins"]
    assert data["plugins"][0]["name"] == "amaterasu"


def test_marketplace_manifest_valid():
    data = json.loads(Path("amaterasu/.claude-plugin/marketplace.json").read_text())
    assert data["name"] == "amaterasu"
    assert data["plugins"]
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest amaterasu/plugin/tests/test_manifest.py -v`
Expected: PASS (2 passed) — the manifest files exist and parse.

- [ ] **Step 5: Commit**

```bash
cd /home/lucas/projects/bug-bounty
git add amaterasu/plugin/__init__.py amaterasu/plugin/tests/__init__.py \
        amaterasu/.claude-plugin/plugin.json amaterasu/.claude-plugin/marketplace.json \
        amaterasu/plugin/tests/test_manifest.py .gitignore
git commit -m "feat(plugin): Claude Code plugin manifest + marketplace"
```

---

### Task 2: `assemble.py` — build the plugin layout

**Files:**
- Create: `amaterasu/plugin/assemble.py`
- Test: `amaterasu/plugin/tests/test_assemble.py`

- [ ] **Step 1: Write the failing tests**

Create `amaterasu/plugin/tests/test_assemble.py`:
```python
from amaterasu.plugin.assemble import render_command, assemble


def test_render_command_frontmatter_and_body():
    out = render_command("amaterasu-hunt", "Run the hunt.", "do X then run the engine")
    assert out.startswith("---\n")
    assert "description: Run the hunt." in out
    assert "# /amaterasu-hunt" in out
    assert "do X then run the engine" in out


def _fake_root(tmp_path):
    (tmp_path / "arsenal" / "skills" / "ssrf-hunting").mkdir(parents=True)
    (tmp_path / "arsenal" / "skills" / "ssrf-hunting" / "SKILL.md").write_text(
        "---\nname: ssrf-hunting\ndescription: d\n---\nbody", encoding="utf-8")
    (tmp_path / "arsenal" / "skills" / "not-a-skill").mkdir(parents=True)  # no SKILL.md
    (tmp_path / "agent" / "roles").mkdir(parents=True)
    (tmp_path / "agent" / "roles" / "hunt.md").write_text(
        "---\nname: amaterasu-hunt\n---\nhunt", encoding="utf-8")
    return tmp_path


def test_assemble_builds_layout(tmp_path):
    root = _fake_root(tmp_path)
    counts = assemble(root, link=False)
    assert counts["skills"] == 1          # only the dir with a SKILL.md
    assert counts["agents"] == 1
    assert counts["commands"] == 3
    assert (root / "skills" / "ssrf-hunting" / "SKILL.md").exists()
    assert not (root / "skills" / "not-a-skill").exists()
    assert (root / "agents" / "hunt.md").exists()
    for name in ("amaterasu-hunt", "amaterasu-recon", "amaterasu-validate"):
        assert (root / "commands" / f"{name}.md").exists()


def test_assemble_is_idempotent(tmp_path):
    root = _fake_root(tmp_path)
    assemble(root, link=False)
    counts = assemble(root, link=False)   # second run must not error or duplicate
    assert counts["skills"] == 1
    assert len(list((root / "skills").iterdir())) == 1
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest amaterasu/plugin/tests/test_assemble.py -v`
Expected: FAIL `ModuleNotFoundError: No module named 'amaterasu.plugin.assemble'`

- [ ] **Step 3: Write `assemble.py`**

Create `amaterasu/plugin/assemble.py`:
```python
"""Assemble the Claude Code plugin layout from amaterasu's canonical assets."""
from __future__ import annotations

import shutil
from pathlib import Path

# (name, description, body) for the generated slash commands. Bodies are PROMPTS
# (Claude runs the engine via Bash with the user's args), not shell scripts.
_COMMANDS = [
    ("amaterasu-hunt",
     "Run the autonomous impact-first hunt over a target.",
     "Run the amaterasu hunt engine for the target the user names.\n\n"
     "Via Bash, run:\n\n"
     "    python3 -m amaterasu.agent.orchestrator <apex> --scope <program-dir>\n\n"
     "Fill <apex> (the target apex domain) and <program-dir> (the folder with the\n"
     "program's `program.txt` scope) from the user's request. Report the confirmed\n"
     "findings and the path to the generated report.md."),
    ("amaterasu-recon",
     "Map a target's attack surface (recon + rank + RAG analyst) — cheap, no LLM hunt.",
     "Map the surface only. Via Bash, run:\n\n"
     "    python3 -m amaterasu.agent.orchestrator <apex> --scope <program-dir> "
     "--phases recon,rank,analyst\n\n"
     "Summarize the discovered subdomains, ranked surface, and intel."),
    ("amaterasu-validate",
     "Re-validate existing candidates + write the report.",
     "Validate + report only. Via Bash, run:\n\n"
     "    python3 -m amaterasu.agent.orchestrator <apex> --scope <program-dir> "
     "--phases validate,report\n\n"
     "Report which candidates were confirmed and which were killed."),
]


def render_command(name: str, description: str, body: str) -> str:
    return f"---\ndescription: {description}\n---\n\n# /{name}\n\n{body}\n"


def _link_or_copy(dst: Path, src: Path, link: bool) -> None:
    if link:
        try:
            dst.symlink_to(src.resolve(), target_is_directory=True)
            return
        except OSError:
            pass
    shutil.copytree(src, dst)


def assemble(root: Path, *, link: bool = True) -> dict:
    """Build skills/ + agents/ + commands/ under `root`. Idempotent."""
    root = Path(root)
    skills_src, roles_src = root / "arsenal" / "skills", root / "agent" / "roles"
    skills_dst, agents_dst, cmds_dst = root / "skills", root / "agents", root / "commands"

    for d in (skills_dst, agents_dst, cmds_dst):
        if d.is_symlink() or d.is_file():
            d.unlink()
        elif d.exists():
            shutil.rmtree(d)
        d.mkdir(parents=True)

    n_skills = 0
    if skills_src.exists():
        for sk in sorted(skills_src.iterdir()):
            if (sk / "SKILL.md").exists():
                _link_or_copy(skills_dst / sk.name, sk, link)
                n_skills += 1

    n_agents = 0
    if roles_src.exists():
        for role in sorted(roles_src.glob("*.md")):
            shutil.copy(role, agents_dst / role.name)
            n_agents += 1

    for name, desc, body in _COMMANDS:
        (cmds_dst / f"{name}.md").write_text(render_command(name, desc, body), encoding="utf-8")

    return {"skills": n_skills, "agents": n_agents, "commands": len(_COMMANDS)}


def main() -> None:
    counts = assemble(Path("amaterasu"))
    print(f"Assembled plugin: {counts['skills']} skills, {counts['agents']} agents, "
          f"{counts['commands']} commands -> amaterasu/{{skills,agents,commands}}/")


if __name__ == "__main__":
    main()
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest amaterasu/plugin/tests/test_assemble.py -v`
Expected: PASS (4 passed)

- [ ] **Step 5: Commit**

```bash
git add amaterasu/plugin/assemble.py amaterasu/plugin/tests/test_assemble.py
git commit -m "feat(plugin): assemble skills/agents/commands plugin layout"
```

---

### Task 3: browser-use wiring + `explore` role

**Files:**
- Modify: `amaterasu/agent/provider.py` (add browser tool to `DEFAULT_ALLOWED`)
- Create: `amaterasu/agent/roles/explore.md`
- Test: `amaterasu/agent/tests/test_browser_wiring.py`

- [ ] **Step 1: Write the failing test**

Create `amaterasu/agent/tests/test_browser_wiring.py`:
```python
from amaterasu.agent.provider import DEFAULT_ALLOWED


def test_default_allowed_includes_browser_use():
    assert any("tooling/browser-use/run.sh" in t for t in DEFAULT_ALLOWED)


def test_default_allowed_keeps_core_hands():
    # the A4b hands must still be present (no regression)
    assert "mcp__rag__rag_search" in DEFAULT_ALLOWED
    assert "mcp__burp__*" in DEFAULT_ALLOWED
    assert any(t.startswith("Bash(curl") for t in DEFAULT_ALLOWED)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest amaterasu/agent/tests/test_browser_wiring.py -v`
Expected: FAIL (browser tool not in `DEFAULT_ALLOWED`)

- [ ] **Step 3: Add the browser tool to `DEFAULT_ALLOWED`**

In `amaterasu/agent/provider.py`, replace the `DEFAULT_ALLOWED` definition:
```python
DEFAULT_ALLOWED = ["Bash(curl:*)", "Bash(python3:*)", "Bash(jq:*)",
                   "mcp__rag__rag_search", "mcp__hackerone__*", "mcp__burp__*"]
```
with:
```python
DEFAULT_ALLOWED = ["Bash(curl:*)", "Bash(python3:*)", "Bash(jq:*)",
                   "Bash(tooling/browser-use/run.sh:*)",
                   "mcp__rag__rag_search", "mcp__hackerone__*", "mcp__burp__*"]
```

- [ ] **Step 4: Write the `explore` role**

Create `amaterasu/agent/roles/explore.md`:
```markdown
---
name: amaterasu-explore
description: Visual exploration of JS-heavy / SPA targets and evidence capture, using the vision browser. Use only when the layout is unknown and deterministic tools can't find the surface, or to capture a screenshot for a finding.
tools: Bash, Read
model: claude-sonnet-4-6
---

# Explore agent (visual)

You drive the vision browser for targets whose surface a deterministic crawler
can't map (single-page apps, dynamic UIs) or to capture screenshot evidence.

- Invoke (via Bash): `tooling/browser-use/run.sh "<natural-language task>"`.
- This is a LAST RESORT: it spends a vision-LLM call per step. Prefer the A3
  runner (katana/httpx) and rag_search first.
- If browser-use is not set up (no venv / no vision-LLM key), the call fails —
  report that and continue without it; do not block the hunt.
- Stay strictly in scope. Capture only what proves the finding.
- End with a fenced ```json``` summary: `{"observations": "...", "evidence": "..."}`.
```

- [ ] **Step 5: Run tests to verify they pass (+ A4b provider tests unchanged)**

Run: `python3 -m pytest amaterasu/agent/tests/test_browser_wiring.py amaterasu/agent/tests/test_provider_mcp.py -v`
Expected: PASS (the new browser tests + the A4b MCP argv tests — the `mcp__burp__*`/`mcp__rag__rag_search` assertions still hold).

- [ ] **Step 6: Commit**

```bash
git add amaterasu/agent/provider.py amaterasu/agent/roles/explore.md \
        amaterasu/agent/tests/test_browser_wiring.py
git commit -m "feat(agent): browser-use explore role + allowed-tools wiring"
```

---

### Task 4: Role-prompt polish + install.sh + live smoke + docs

**Files:**
- Modify: `amaterasu/agent/roles/recon.md`, `hunt.md`, `validate.md`, `report.md`
- Create: `amaterasu/install.sh`
- Modify: `amaterasu/agent/AGENT.md`
- Test: full suites + live assemble

- [ ] **Step 1: Add Claude Code agent frontmatter + sharpen the 4 role prompts**

Rewrite `amaterasu/agent/roles/recon.md`:
```markdown
---
name: amaterasu-recon
description: Map a target's attack surface — subdomains, live hosts, tech stack, URLs — scope-filtered. Use at the start of a hunt or when switching targets.
tools: Bash, Read, Write, Grep, Glob
model: claude-haiku-4-5-20251001
---

# Recon agent

Map the surface of an in-scope target. Use the A3 runner (subfinder, httpx,
naabu, katana, gau via `python3 -m amaterasu.arsenal.runner run <tool> --target
<t> --scope <dir>`). When you see a 403/401, suggest `byp4xx`; when you see a
versioned product, flag it for the RAG analyst (it drives a `rag_search` to a
context CVE + the matching skill). Scope-filter every discovery.

- End with a fenced ```json``` array of surface items:
  `[{"url": "...", "param": "...", "vuln_class": "...", "impact_tier": 0-3}]`
```

Rewrite `amaterasu/agent/roles/hunt.md`:
```markdown
---
name: amaterasu-hunt
description: Hunt one surface item for a confirmed, exploitable vulnerability — using the matching skill, the right tool, and the proxy. Use when a ranked surface item + intel are ready.
tools: Bash, Read, Write, Grep, Glob
model: claude-sonnet-4-6
---

# Hunt agent

You are a focused bug-bounty hunter given ONE surface item + intel (the context
CVE, the matching A2 skill, the tool to use) + the rules of engagement. Confirm
whether the vuln is exploitable RIGHT NOW.

- Pull the technique with `rag_search` (the named skill / writeup); use the named
  tool via the A3 runner. Send requests through Burp (mcp__burp) so they are
  auditable. For unknown SPA UIs, the `explore` agent (vision browser) is
  available — last resort.
- Do not spray unrelated payloads. Stay strictly in scope. Read-only proof.
- End with a fenced ```json``` array of candidates:
  `[{"vuln_class": "...", "url": "...", "poc": "...", "proof_note": "..."}]`
```

Rewrite `amaterasu/agent/roles/validate.md`:
```markdown
---
name: amaterasu-validate
description: Validate one candidate against the 7-Question Gate, re-testing flaky signals to kill false positives. Use after hunt produces a candidate.
tools: Bash, Read, Write
model: claude-sonnet-4-6
---

# Validate agent

You receive ONE candidate. Apply the 7-Question Gate (the `triage-validation`
skill). Re-test flaky signals (e.g. a time-based SQLi twice to rule out network
jitter). Kill false positives — a finding without a demonstrable, in-scope PoC is
NOT confirmed.

- End with a fenced ```json``` object:
  `{"confirmed": true|false, "severity": "...", "poc": "..."}`
```

Rewrite `amaterasu/agent/roles/report.md`:
```markdown
---
name: amaterasu-report
description: Write a submission-ready report from the confirmed findings. Use at the end of a hunt.
tools: Read, Write
model: claude-sonnet-4-6
---

# Report agent

You receive the list of CONFIRMED findings. Use the `report-writing` skill. Write
a clean, submission-ready report (per finding: title, severity, impact, steps to
reproduce, PoC, fix). Human tone, no AI slop. Only confirmed, demonstrable
findings — never theoretical ones.
```

- [ ] **Step 2: Verify the engine still works with the polished roles**

Run: `python3 -m pytest amaterasu/agent/tests/ -q`
Expected: PASS (all agent tests — the engine uses inline prompt builders, so the
role-`.md` frontmatter does not affect it; nothing breaks).

- [ ] **Step 3: Write `install.sh`**

Create `amaterasu/install.sh`:
```bash
#!/usr/bin/env bash
# Install amaterasu as a Claude Code plugin: assemble the layout, then symlink
# the plugin dir into ~/.claude/plugins/. Usage: ./amaterasu/install.sh [--dry-run]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO_ROOT"

python3 -m amaterasu.plugin.assemble

DEST="${HOME}/.claude/plugins/amaterasu"
if [ "${1:-}" = "--dry-run" ]; then
    echo "[dry-run] would link ${REPO_ROOT}/amaterasu -> ${DEST}"
    exit 0
fi
mkdir -p "$(dirname "$DEST")"
ln -sfn "${REPO_ROOT}/amaterasu" "$DEST"
echo "amaterasu plugin installed -> ${DEST}"
echo "Restart Claude Code; skills auto-load by topic, /amaterasu-hunt is available."
```
Make it executable:
```bash
chmod +x amaterasu/install.sh
```

- [ ] **Step 4: Live assemble smoke + dry-run install**

Run:
```bash
python3 -m amaterasu.plugin.assemble
bash amaterasu/install.sh --dry-run
```
Expected: assemble prints `Assembled plugin: 55 skills, 5 agents, 3 commands -> ...`
(5 agents = recon/hunt/validate/report/explore); dry-run prints the link target.
Confirm `amaterasu/skills/`, `amaterasu/agents/`, `amaterasu/commands/` exist and
are gitignored (`git status --short` does not list them).

- [ ] **Step 5: Add the plugin/browser section to `AGENT.md`**

Append to `amaterasu/agent/AGENT.md`:
```markdown

## Install as a Claude Code plugin (A4c)

    ./amaterasu/install.sh            # assemble + symlink into ~/.claude/plugins/
    ./amaterasu/install.sh --dry-run  # show what it would do

This assembles the plugin layout (55 skills symlinked from `arsenal/skills/`, the
5 role agents, 3 slash commands) and registers it. In Claude Code the skills
auto-load by topic and `/amaterasu-hunt <apex> <scope>` / `/amaterasu-recon` /
`/amaterasu-validate` drive the engine. The autonomous CLI is unchanged.

## Visual exploration (browser-use)

The `explore` agent drives `tooling/browser-use/run.sh` (vision browser) for
JS-heavy/SPA targets and evidence screenshots. It is optional and graceful: if
the browser-use venv / vision-LLM key isn't set up, the agent reports it and
continues. It is a last resort (a vision-LLM call per step) — prefer the A3
runner + rag_search first.
```

- [ ] **Step 6: Commit**

```bash
git add amaterasu/agent/roles amaterasu/install.sh amaterasu/agent/AGENT.md
git commit -m "feat(plugin): role-agent frontmatter + install.sh + docs"
```

---

## Final note for the executor

After all tasks: dispatch a final whole-implementation review (focus: `assemble`
is idempotent and never deletes source assets, only the assembled dirs;
`install.sh` links the right dir and `--dry-run` is side-effect-free; the polished
roles are valid Claude Code agent defs; the browser tool addition didn't regress
the A4b MCP argv tests). Then use superpowers:finishing-a-development-branch. The
assembled `skills/`/`agents/`/`commands/` are gitignored; the manifest, roles,
`assemble.py`, and `install.sh` are committed. **This closes the amaterasu
fusion.**
