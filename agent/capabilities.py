"""Single registry of everything amaterasu can do — arsenal tools, skills,
hunt personas, and the full pipeline — as uniform Capability objects any
caller (an interactive Claude Code session today, an autonomous agent loop
later) can list and invoke without knowing each backend's own shape."""
from __future__ import annotations

import functools
from dataclasses import dataclass

# Default wall-clock cap for the `full_hunt` pipeline subprocess (seconds). A
# full hunt legitimately takes a while; this exists only to stop an orphaned
# subprocess outliving a caller whose own timeout fired first (see the known
# "orphaned browser MCP on kill" failure class in docs/superpowers/plans).
_PIPELINE_TIMEOUT_S_DEFAULT = 3600
# Cap on returned stdout/stderr text so a huge pipeline run can't dump an
# unbounded blob into an LLM's context. Mirrors arsenal_mcp_server.py's
# _summarize()/cap_observation() bounding pattern.
_PIPELINE_OUTPUT_CAP_CHARS = 6000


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


@functools.cache
def _load_all_capabilities() -> tuple[Capability, ...]:
    """The concatenation of all four capability sources, cached per process —
    none of arsenal/tools.yaml, arsenal/skills/*/SKILL.md, or agent/roles/*.md
    change mid-process, so re-parsing them on every invoke_capability call (as
    happened before this cache) is pure waste. Returns a tuple (hashable/cache-
    stable); list_capabilities() filters this cached tuple per call rather than
    caching per filter combination."""
    return tuple(_load_arsenal_capabilities() + _load_skill_capabilities()
                + _load_persona_capabilities() + _load_pipeline_capability())


def list_capabilities(*, kind: str | None = None,
                      vuln_class: str | None = None) -> list[Capability]:
    all_caps = list(_load_all_capabilities())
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
        # NOTE (final-review, 2026-08-29): unlike arsenal_mcp_server.py's curated
        # 14-tool surface, this branch reaches ALL 42 arsenal.tools.yaml entries
        # and takes `confirm` straight from caller-supplied args with no arg
        # policy, no required justification, and no audit record. Currently
        # unreachable from the autonomous hunt loop (not in provider.py's
        # DEFAULT_ALLOWED) — do not add it there without first building
        # equivalent rails. See capabilities_mcp_server.py's module docstring.
        from amaterasu.arsenal.runner import run_tool
        scope_file = _scope_file(in_scope)
        try:
            res = run_tool(cap_id, target, scope_file=scope_file,
                           confirm=bool(args.get("confirm", False)))
        finally:
            import os
            try:
                os.unlink(scope_file)
            except OSError:
                pass
        return {"ok": res.ran and res.scope_ok and res.exit_code == 0,
                "output": res.stdout or res.stderr}

    if cap.kind == "skill":
        from amaterasu.agent.personas import load_skill
        return {"content": load_skill(cap_id)}

    if cap.kind == "persona":
        if provider is None:
            raise ValueError(
                "persona invocation requires a provider — not available via "
                "MCP; use the CLI or Claude Code's own agent dispatch instead")
        from amaterasu.agent.dispatch import run_agent
        res = run_agent(cap_id, args.get("body", f"Hunt {target}."), in_scope,
                        provider=provider)
        return res

    if cap.kind == "pipeline":
        import shutil
        import subprocess
        import tempfile
        from pathlib import Path

        from amaterasu.agent.config import _PKG
        scope_dir = tempfile.mkdtemp()
        try:
            (Path(scope_dir) / "program.txt").write_text("\n".join(in_scope) + "\n")
            cmd = ["python3", "-m", "amaterasu.agent.orchestrator", target,
                  "--scope", scope_dir]
            timeout_s = args.get("timeout_s", _PIPELINE_TIMEOUT_S_DEFAULT)
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True,
                                      cwd=_PKG.parent, timeout=timeout_s)
            except subprocess.TimeoutExpired:
                return {"returncode": None,
                       "error": f"timed out after {timeout_s}s",
                       "stdout": "", "stderr": ""}
            return {"returncode": proc.returncode,
                    "stdout": _cap_pipeline_output(proc.stdout),
                    "stderr": _cap_pipeline_output(proc.stderr)}
        finally:
            shutil.rmtree(scope_dir, ignore_errors=True)

    raise ValueError(f"unhandled capability kind {cap.kind!r}")  # pragma: no cover


def _cap_pipeline_output(text: str, *, cap_chars: int = _PIPELINE_OUTPUT_CAP_CHARS) -> str:
    """Bound pipeline subprocess output before it enters an MCP result — a full
    hunt's stdout can be huge. Mirrors arsenal_mcp_server.py's cap_observation()
    truncation pattern (head + note, not head+tail, since pipeline stdout is a
    log stream where the tail rarely carries the interesting part alone)."""
    if not text or len(text) <= cap_chars:
        return text
    return (text[:cap_chars]
           + f"\n…[{len(text) - cap_chars} chars truncated]…")
