"""Single registry of everything amaterasu can do — arsenal tools, skills,
hunt personas, and the full pipeline — as uniform Capability objects any
caller (an interactive Claude Code session today, an autonomous agent loop
later) can list and invoke without knowing each backend's own shape."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Capability:
    id: str
    kind: str                    # "arsenal_tool" | "skill" | "persona" | "pipeline"
    category: str
    vuln_class: str | None
    description: str
    required_args: list[str]


def _load_arsenal_capabilities() -> list[Capability]:
    from amaterasu.arsenal.registry import load_registry
    caps = []
    for tool in load_registry():
        required = ["target"]
        if tool.get("requires_confirmation"):
            required.append("confirm")
        caps.append(Capability(
            id=tool["name"], kind="arsenal_tool", category=tool.get("category", ""),
            vuln_class=None, description=tool.get("when_to_use", ""),
            required_args=required))
    return caps


def _load_skill_capabilities() -> list[Capability]:
    from pathlib import Path
    from amaterasu.rag.ingest import parse_md
    from amaterasu.agent.config import SKILLS_DIR
    caps = []
    for skill_dir in sorted(SKILLS_DIR.iterdir()):
        md = skill_dir / "SKILL.md"
        if not md.exists():
            continue
        fm, _body = parse_md(md.read_text(encoding="utf-8"))
        caps.append(Capability(
            id=fm.get("capability_id", skill_dir.name), kind="skill",
            category=fm.get("category", ""), vuln_class=fm.get("vuln_class"),
            description=fm.get("description", ""), required_args=[]))
    return caps


def _load_persona_capabilities() -> list[Capability]:
    from amaterasu.agent.config import ROLES_DIR
    caps = []
    for role_file in sorted(ROLES_DIR.glob("*.md")):
        caps.append(Capability(
            id=role_file.stem, kind="persona", category="hunt",
            vuln_class=None, description=f"amaterasu hunt persona: {role_file.stem}",
            required_args=["target", "in_scope"]))
    return caps


def _load_pipeline_capability() -> list[Capability]:
    return [Capability(
        id="full_hunt", kind="pipeline", category="pipeline", vuln_class=None,
        description="Run the full amaterasu hunt pipeline (recon through "
                    "report) unchanged, via the existing orchestrator CLI.",
        required_args=["target", "in_scope"])]


def list_capabilities(*, kind: str | None = None,
                      vuln_class: str | None = None) -> list[Capability]:
    all_caps = (_load_arsenal_capabilities() + _load_skill_capabilities()
               + _load_persona_capabilities() + _load_pipeline_capability())
    if kind is not None:
        all_caps = [c for c in all_caps if c.kind == kind]
    if vuln_class is not None:
        all_caps = [c for c in all_caps if c.vuln_class == vuln_class]
    return all_caps


def _scope_file(in_scope: list[str]):
    import tempfile
    f = tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False)
    f.write("\n".join(in_scope) + "\n")
    f.close()
    return f.name


def invoke_capability(cap_id: str, *, target: str, in_scope: list[str],
                      args: dict | None = None, provider=None) -> dict:
    args = args or {}
    caps = {c.id: c for c in list_capabilities()}
    if cap_id not in caps:
        raise ValueError(f"unknown capability {cap_id!r}")
    cap = caps[cap_id]

    if cap.kind == "arsenal_tool":
        from amaterasu.arsenal.runner import run_tool
        res = run_tool(cap_id, target, scope_file=_scope_file(in_scope),
                       confirm=bool(args.get("confirm", False)))
        return {"ok": res.ran and res.scope_ok and res.exit_code == 0,
                "output": res.stdout or res.stderr}

    if cap.kind == "skill":
        from amaterasu.agent.personas import load_skill
        return {"content": load_skill(cap_id)}

    if cap.kind == "persona":
        from amaterasu.agent.dispatch import run_agent
        res = run_agent(cap_id, args.get("body", f"Hunt {target}."), in_scope,
                        provider=provider)
        return res

    if cap.kind == "pipeline":
        import subprocess
        import tempfile
        from pathlib import Path
        scope_dir = tempfile.mkdtemp()
        (Path(scope_dir) / "program.txt").write_text("\n".join(in_scope) + "\n")
        cmd = ["python3", "-m", "amaterasu.agent.orchestrator", target,
              "--scope", scope_dir]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        return {"returncode": proc.returncode, "stdout": proc.stdout,
                "stderr": proc.stderr}

    raise ValueError(f"unhandled capability kind {cap.kind!r}")  # pragma: no cover
