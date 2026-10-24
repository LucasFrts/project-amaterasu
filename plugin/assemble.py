"""Assemble the Claude Code plugin layout from amaterasu's canonical assets."""
from __future__ import annotations

import json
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
    """Build skills/ + agents/ + commands/ under `root`. Idempotent."""
    # Resolve eagerly: `root.parent` below is baked verbatim into the
    # generated .mcp.json's PYTHONPATH, so a relative `root` (e.g. a caller
    # that passes a cwd-relative path) must not leak a cwd-relative "."
    # into that env var -- the exact bug this branch exists to close.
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

    # Claude Code's plugin loader discovers MCP servers from a `.mcp.json` at
    # the plugin root — write the canonical bundle there so the interactive
    # plugin gets the same MCP hands (rag/memory/replay/arsenal/capabilities/
    # burp/hackerone/chrome) the autonomous CLI already wires via
    # --mcp-config. Previously never copied, so the interactive plugin had
    # zero MCP servers regardless of amaterasu-mcp.json's content.
    #
    # The generated copy is NOT a byte-identical copy of the tracked
    # registry: the tracked file references ${AMATERASU_IMPORT_ROOT}
    # relatively (CLAUDE.md package rooting), but an installed plugin is
    # launched by Claude Code from an arbitrary cwd with nobody to export
    # that var first — so this is the one place an absolute path belongs.
    # Substitute only that one placeholder; ${BURP_MCP_PROXY_JAR} and
    # friends are left for the runtime to resolve.
    #
    # The substituted value is `root.parent` — the import root of THE
    # CHECKOUT BEING ASSEMBLED (`root` is the `amaterasu` package dir) —
    # never the module-global `import_root()`, which resolves relative to
    # THIS file's own location and would silently bake in the wrong root
    # for any `root` other than the checkout running this code (e.g. a
    # fixture in a test, or a future multi-checkout install).
    #
    # The written `.mcp.json` is a GENERATED, gitignored artifact (Task 5)
    # — never tracked source — exactly like `skills/`, `agents/` and
    # `commands/` above.
    n_mcp_servers = 0
    mcp_src = root / "agent" / "mcp" / "amaterasu-mcp.json"
    if mcp_src.exists():
        # Round-2 review: a raw text.replace() splices `str(root.parent)`
        # into the JSON *unescaped* -- a checkout path with a backslash
        # (e.g. "...\back...") is then misread by json.loads as a JSON
        # escape (`\b` -> backspace), silently baking a PYTHONPATH that
        # does not exist (every python MCP server then dies with
        # ModuleNotFoundError -- the exact bug this branch exists to
        # close) while assemble() still reports success. A `"` or newline
        # in the path corrupts the JSON outright, and the old code wrote
        # that corrupt text to disk BEFORE validating it, leaving a broken
        # `.mcp.json` behind on failure.
        #
        # Fix: parse the registry as JSON first, substitute the token only
        # inside string VALUES of the parsed structure (so the replacement
        # goes through json.dumps' own escaping, never raw text splicing),
        # then serialize and validate by parsing again before the file is
        # ever touched. Write via a temp file + atomic rename so a failure
        # between "build the text" and "write it" can never leave a
        # half-written or corrupt `.mcp.json` on disk.
        data = json.loads(mcp_src.read_text(encoding="utf-8"))
        root_parent = str(root.parent)

        def _substitute(obj):
            if isinstance(obj, str):
                return obj.replace("${AMATERASU_IMPORT_ROOT}", root_parent)
            if isinstance(obj, dict):
                return {k: _substitute(v) for k, v in obj.items()}
            if isinstance(obj, list):
                return [_substitute(v) for v in obj]
            return obj

        substituted = _substitute(data)
        text = json.dumps(substituted, indent=2)
        json.loads(text)  # validate before any write touches disk
        tmp_path = root / ".mcp.json.tmp"
        tmp_path.write_text(text, encoding="utf-8")
        tmp_path.replace(root / ".mcp.json")  # atomic on the same filesystem
        n_mcp_servers = len(substituted["mcpServers"])

    return {"skills": n_skills, "agents": n_agents, "commands": len(_COMMANDS),
            "mcp_servers": n_mcp_servers}


def main() -> None:
    # repo root (the amaterasu/ package dir): plugin/assemble.py -> plugin -> amaterasu
    counts = assemble(Path(__file__).resolve().parent.parent)
    print(f"Assembled plugin: {counts['skills']} skills, {counts['agents']} agents, "
          f"{counts['commands']} commands, {counts['mcp_servers']} MCP servers -> "
          f"amaterasu/{{skills,agents,commands,.mcp.json}}")


if __name__ == "__main__":
    main()
