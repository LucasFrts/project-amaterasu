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
