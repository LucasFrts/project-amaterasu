"""Assemble the Claude Code plugin layout from amaterasu's canonical assets."""
from __future__ import annotations

import shutil
from pathlib import Path

# (name, description, body) for the generated slash commands. Bodies are PROMPTS
# (Claude runs the engine via Bash with the user's args), not shell scripts.
_COMMANDS = [
    ("amaterasu-hunt",
     "Run the autonomous impact-first hunt over a target.",
     "Run the amaterasu hunt engine for the target the user names — or, if no\n"
     "target is named, default to resuming whichever apex still has pending work.\n\n"
     "All commands below run from the PARENT directory of this repo (the\n"
     "`amaterasu` package's import root), per this repo's CLAUDE.md.\n\n"
     "## Step 0: Prerequisite — AMATERASU_IMPORT_ROOT must be exported\n\n"
     "This session's MCP servers (rag/arsenal/replay/memory/capabilities/cve/\n"
     "hackerone) are spawned straight from this repo's tracked `.mcp.json` at\n"
     "session start — before this command, or any amaterasu code, ever runs.\n"
     "If `AMATERASU_IMPORT_ROOT` was not exported in the shell that launched\n"
     "`claude` to the PARENT directory of this checkout (the import root —\n"
     "find it with `python3 -c \"from amaterasu.agent.mcp.rooting import "
     "import_root; print(import_root())\"` run from inside this checkout, "
     "then `export AMATERASU_IMPORT_ROOT=\"<that printed path>\"` before "
     "launching), every one of those servers is CONNECTION_CLOSED with no "
     "further warning, and the hunt silently loses its whole arsenal "
     "(including the race-condition/authz-replay primitive). If MCP tool "
     "calls are failing or missing, tell the user to check `claude mcp list`,\n"
     "export the var to EXACTLY that printed path (not a guess, and not the\n"
     "checkout itself — one level too shallow silently breaks every server\n"
     "the same way), and relaunch Claude Code — don't try to work around it\n"
     "by skipping MCP-backed phases.\n\n"
     "**This export alone does not unlock `mcp__arsenal__*` / `mcp__replay__*`\n"
     "tool calls.** Those two servers additionally fail-closed on\n"
     "`AMATERASU_SCOPE_FILE` (every call denied, scope_ok=False, when unset)\n"
     "and `AMATERASU_APEX_DIR` (replay falls back to an empty, deny-all scope\n"
     "gate) — both are set today only by the autonomous orchestrator/CLI\n"
     "paths, never by an interactive session. In this interactive flow, drive\n"
     "the arsenal via `arsenal/runner.py run <tool> ...` over Bash instead of\n"
     "the `mcp__arsenal__*`/`mcp__replay__*` tools, which will otherwise stay\n"
     "scope-denied for every call.\n\n"
     "## Step 1: Resolve the target\n\n"
     "**If the user named an apex**, use it directly — skip to Step 2.\n\n"
     "**If the user did not name an apex** (e.g. \"continue the hunt\", \"keep\n"
     "going\"), find the default target:\n\n"
     "    python3 -c \"from amaterasu.agent.orchestrator import find_last_active_apex; "
     "print(find_last_active_apex() or '')\"\n\n"
     "- If it prints an apex name: that apex still has pending work (per\n"
     "  `compute_status`) and was touched most recently. Tell the user which one\n"
     "  and why (e.g. \"continuing snapchat.com — last touched <date>, still has\n"
     "  N internal-tier hosts unmapped\") and ask whether to continue it or pick a\n"
     "  different target instead, before dispatching. Default to continuing it\n"
     "  if the user doesn't object.\n"
     "- If it prints nothing (empty): every known apex is done, or none exist.\n"
     "  Ask the user which apex to start.\n\n"
     "**Never run the orchestrator for more than one apex in the same session.**\n"
     "Hunt one target fully (or until the user redirects) before moving to\n"
     "another — don't dispatch multiple apexes \"in parallel\" to cover more\n"
     "ground faster.\n\n"
     "## Step 2: Run the orchestrator\n\n"
     "    python3 -m amaterasu.agent.orchestrator <apex> --scope <program-dir>\n\n"
     "Fill `<apex>` (the target apex domain, from Step 1) and `<program-dir>`\n"
     "(the folder with the program's `program.txt` scope) from the user's\n"
     "request. This re-run is always safe to repeat on an apex already in\n"
     "progress — fingerprinting and hunting both skip work already recorded in\n"
     "state, so nothing gets re-fingerprinted or re-hunted from scratch.\n\n"
     "## Step 3: Read the STATUS line and ask what's next\n\n"
     "The orchestrator's last line of output is `STATUS: {json}` — a snapshot\n"
     "with five keys: `core_done`, `core_hosts`, `cap_gaps`, `internal_pending`,\n"
     "`unvalidated_candidates`. Parse it and act, in this order:\n\n"
     "1. **`unvalidated_candidates > 0`** — flag this before anything else: there\n"
     "   are candidates that never got a validate pass (e.g. a prior run excluded\n"
     "   `validate` from `--phases`). Surface this regardless of the other keys.\n"
     "2. **`cap_gaps` is non-empty** — each entry is `{\"host\", \"missed\"}`: a\n"
     "   suspected vuln class that lost the per-host `SPECIALIZED_PER_HOST` slice.\n"
     "   To hunt one, enqueue a directive for it (it is promoted into the top-N\n"
     "   slice), then re-run `--phases hunt,validate,report`:\n"
     "\n"
     "       python3 -c \"from pathlib import Path; from amaterasu.agent import directives as D; D.append_directive(Path('targets/<apex>'), {'seed_host':'<host>','vuln_class':'<class>'})\"\n"
     "\n"
     "   `--max-hunts` alone does NOT close a cap_gap (the class is sliced off\n"
     "   before the budget check).\n"
     "3. **`core_done` is true and `internal_pending > 0`** — ask whether to\n"
     "   triage the internal tier next (`--tier internal` or `--tier all`) or\n"
     "   stop here. This only makes sense once the core hosts are fully done —\n"
     "   don't offer it while `core_done` is false.\n"
     "4. **Otherwise** (`core_done` true, no `cap_gaps`, `internal_pending == 0`,\n"
     "   `unvalidated_candidates == 0`) — this apex is fully worked. Report that\n"
     "   and ask which apex to hunt next (or stop).\n\n"
     "Report the confirmed findings and the path to the generated `report.md` in\n"
     "every case, regardless of which of the above applies."),
    ("amaterasu-recon",
     "Map a target's attack surface (recon + fingerprint + triage) — cheap, no LLM hunt.",
     "Map the surface only. Via Bash, run:\n\n"
     "    python3 -m amaterasu.agent.orchestrator <apex> --scope <program-dir> "
     "--phases recon,fingerprint,triage\n\n"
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
    """Build skills/ + agents/ + commands/ under `root`. Idempotent.

    Does NOT touch `.mcp.json` (Task 7, controller ruling, supersedes Tasks
    4/5): that file stays TRACKED, token-rooted source at the repo/plugin
    root, identical to `agent/mcp/amaterasu-mcp.json` -- Claude Code (or the
    DeepSeek bridge) expands `${AMATERASU_IMPORT_ROOT}` itself from its own
    environment. Generating an absolute-path copy here was tried (Tasks 4-5)
    and reverted: it risked baking a machine-specific absolute path into
    source via a stray `git add -A`, raced a fixed-name temp file across
    concurrent assemble() runs, and a freshness test for it went red on
    every clean checkout. See docs/superpowers/plans/2026-10-24-mcp-import-rooting.md
    Task 7.
    """
    root = Path(root).resolve()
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
    # repo root (the amaterasu/ package dir): plugin/assemble.py -> plugin -> amaterasu
    counts = assemble(Path(__file__).resolve().parent.parent)
    print(f"Assembled plugin: {counts['skills']} skills, {counts['agents']} agents, "
          f"{counts['commands']} commands -> amaterasu/{{skills,agents,commands}} "
          f"(.mcp.json is tracked source, untouched by assemble())")


if __name__ == "__main__":
    main()
