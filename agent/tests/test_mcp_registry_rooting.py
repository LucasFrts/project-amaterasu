"""Task 3 — the tracked MCP registry expresses import rooting via
`${AMATERASU_IMPORT_ROOT}` (never a hardcoded absolute path), and
ClaudeCodeProvider actually exports that root to the `claude` child it
spawns (the child is what launches the python MCP servers; it can only
inherit what its own env carries)."""
import json
import subprocess
from pathlib import Path

import pytest

from amaterasu.agent import provider as prov
from amaterasu.agent.deepseek.mcp_bridge import McpBridge
from amaterasu.agent.mcp.rooting import import_root
from amaterasu.agent.provider import ClaudeCodeProvider

_BUNDLE = Path(__file__).resolve().parents[1] / "mcp" / "amaterasu-mcp.json"


def _registry() -> dict:
    return json.loads(_BUNDLE.read_text())


def test_every_python3_server_has_pythonpath_rooted_via_the_env_var():
    data = _registry()
    python_servers = {name: cfg for name, cfg in data["mcpServers"].items()
                       if cfg.get("command") == "python3"}
    assert python_servers, "expected at least one python3 server in the registry"
    for name, cfg in python_servers.items():
        env = cfg.get("env") or {}
        assert env.get("PYTHONPATH") == "${AMATERASU_IMPORT_ROOT}", (
            f"server {name!r} must set env.PYTHONPATH to ${{AMATERASU_IMPORT_ROOT}}, got {env!r}"
        )


def test_hackerone_script_path_is_cwd_independent_and_resolves():
    data = _registry()
    args = data["mcpServers"]["hackerone"]["args"]
    assert any("${AMATERASU_IMPORT_ROOT}" in a for a in args), (
        "hackerone's script path must route through ${AMATERASU_IMPORT_ROOT}, "
        f"not a cwd-relative path: {args!r}"
    )
    resolved = [a.replace("${AMATERASU_IMPORT_ROOT}", str(import_root())) for a in args]
    script = next(a for a in resolved if a.endswith("server.py"))
    assert Path(script).exists(), f"resolved hackerone script does not exist: {script}"


def test_registry_file_contains_no_absolute_filesystem_path():
    text = _BUNDLE.read_text()
    # CLAUDE.md: the import root is resolved relatively, never hardcoded.
    # An absolute posix path inside a JSON string value starts with a quote
    # then a slash; this repo's own checkout path must not leak into the
    # tracked file.
    root = str(import_root())
    assert root not in text
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith('"') and ('": "/' in stripped or stripped.count('"/') > 0):
            # allow values that are themselves just "/" paths with no drive
            # markers other than the legitimate "${...}"-only forms already
            # checked above; flag anything that looks like a real rooted path.
            for token in stripped.split('"'):
                if token.startswith("/") and len(token) > 1:
                    pytest.fail(f"absolute path literal found in registry: {token!r} (line: {line!r})")


def _mcp_server_absolute_path_offenders(servers: dict) -> list:
    """Walk EVERY string value under an `mcpServers` dict -- `command`, each
    `args` member, and every `env` value, not just `env.PYTHONPATH` -- and
    return a list of (server_name, field, value) for anything that looks
    like a baked-in absolute filesystem path (starts with `/`).

    Round 2 review finding: the prior version of this check only looked at
    `env.PYTHONPATH`, so a second tracked registry whose hackerone entry
    hardcoded an absolute `args` script path (the exact drift Task 5 exists
    to fix -- a tracked file pointing at a cwd-dependent checkout path, no
    `env` block at all) passed silently. See
    `test_offenders_catch_an_absolute_args_path_with_no_env_block` below for
    the regression this closes."""
    offenders = []
    for name, cfg in (servers or {}).items():
        if not isinstance(cfg, dict):
            continue
        command = cfg.get("command")
        if isinstance(command, str) and command.startswith("/"):
            offenders.append((name, "command", command))
        for i, arg in enumerate(cfg.get("args") or []):
            if isinstance(arg, str) and arg.startswith("/"):
                offenders.append((name, f"args[{i}]", arg))
        env = cfg.get("env") or {}
        for key, value in env.items():
            if isinstance(value, str) and value.startswith("/"):
                offenders.append((name, f"env.{key}", value))
    return offenders


def test_offenders_catch_an_absolute_args_path_with_no_env_block():
    """Proves the walk actually covers `args`, not just `env.PYTHONPATH` --
    the shape of the real drift (a second tracked registry's hackerone
    entry: absolute script path in `args`, no `env` block at all). Without
    walking `args`, this hostile fixture produces zero offenders."""
    hostile = {
        "hackerone": {
            "command": "python3",
            "args": ["/home/lucas/projects/bug-bounty/amaterasu/dependencies/"
                     "mcp/hackerone-mcp/server.py"],
        }
    }
    offenders = _mcp_server_absolute_path_offenders(hostile)
    assert offenders, "absolute args[] path must be flagged, not just env.PYTHONPATH"
    assert offenders[0][0] == "hackerone" and offenders[0][1] == "args[0]"


def test_mcp_json_registries_do_not_bake_an_absolute_pythonpath():
    """Task 5 acceptance criterion, repo-wide, but SCOPED to the thing that
    actually matters: round 1 of this fix replaced a repo-wide raw-path-
    substring sweep (`needle = str(import_root())`, i.e. the checkout's
    PARENT dir) that was green only by accident of this worktree's unusually
    deep path. Run the identical substring sweep from the REAL checkout
    (`/home/lucas/projects/bug-bounty/amaterasu`, import_root() ==
    `/home/lucas/projects/bug-bounty`) and 46 tracked files legitimately
    contain that prefix -- `agent/tests/test_reference_skills.py` (hardcodes
    `cwd="/home/lucas/projects/bug-bounty"`), `.dsh/skills/amaterasu-pipeline/
    SKILL.md`, 17+ `docs/superpowers/plans/*.md` -- none of which are MCP
    registries. Worse, the needle flips with wherever an operator happened to
    clone, so the assertion is machine-dependent. This version instead walks
    every tracked `*.json` file, parses the ones shaped like an MCP registry
    (top-level `mcpServers` dict), and asserts no server's `command`, `args`
    members or `env` values is an absolute path -- the literal condition
    Task 4's regression (the repo-root `.mcp.json` getting the real import
    root baked in by install.sh/assemble()) would trip, AND the round-2
    regression (a second tracked registry's hackerone `args` carrying a
    hardcoded checkout path with no `env` block). It also pins the
    complementary half of that acceptance criterion: `.mcp.json` itself must
    be untracked AND gitignored (assemble()'s generated artifact, never
    committed source)."""
    repo_root = Path(__file__).resolve().parents[2]

    out = subprocess.run(
        ["git", "ls-files", "-z", "*.json"], cwd=repo_root, capture_output=True, check=True,
    ).stdout
    paths = [p for p in out.decode().split("\0") if p]
    assert paths, "git ls-files returned nothing -- is this actually a git checkout?"

    offenders = []
    for rel in paths:
        path = repo_root / rel
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            continue
        servers = data.get("mcpServers") if isinstance(data, dict) else None
        if not isinstance(servers, dict):
            continue
        for name, field, value in _mcp_server_absolute_path_offenders(servers):
            offenders.append((rel, name, field, value))

    assert not offenders, (
        f"tracked MCP registry file(s) bake an absolute path -- these "
        f"must stay ${{AMATERASU_IMPORT_ROOT}}-relative, never a committed "
        f"absolute path: {offenders!r}"
    )

    tracked = subprocess.run(
        ["git", "ls-files", "--error-unmatch", ".mcp.json"],
        cwd=repo_root, capture_output=True, text=True,
    )
    assert tracked.returncode != 0, (
        ".mcp.json must not be tracked source -- it is assemble()'s "
        "generated artifact (Task 5)"
    )
    ignored = subprocess.run(
        ["git", "check-ignore", "-v", str(repo_root / ".mcp.json")],
        cwd=repo_root, capture_output=True, text=True,
    )
    assert ignored.returncode == 0, (
        f".mcp.json is not gitignored: check-ignore exited "
        f"{ignored.returncode}, stdout={ignored.stdout!r} stderr={ignored.stderr!r}"
    )


class _CP:
    def __init__(self, out):
        self.returncode, self.stdout, self.stderr = 0, out, ""


def test_claude_provider_passes_import_root_env_to_child_when_mcp_config_set(monkeypatch, tmp_path):
    captured = {}

    def fake_run(cmd, capture_output, text, timeout, **kwargs):
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return _CP(json.dumps({"result": "OUT"}))

    monkeypatch.setattr(prov.subprocess, "run", fake_run)
    cfg = tmp_path / "b.json"
    cfg.write_text("{}")

    ClaudeCodeProvider(mcp_config=cfg).complete_ex(
        "p", model="m", max_turns=1, timeout=1, tools_on=False)

    env = captured["kwargs"].get("env")
    assert env is not None, "complete_ex must pass env= to the claude child when mcp_config is set"
    assert env.get("AMATERASU_IMPORT_ROOT") == str(import_root())
    assert env.get("PYTHONPATH", "").split(__import__("os").pathsep)[0] == str(import_root())


def test_claude_provider_without_mcp_config_does_not_require_env(monkeypatch, tmp_path):
    """No MCP hands dispatched -> no python MCP server is being launched by
    this child, so rooting is a no-op here; this just pins that the
    no-mcp path keeps working unchanged."""
    captured = {}

    def fake_run(cmd, capture_output, text, timeout, **kwargs):
        captured["cmd"] = cmd
        captured["kwargs"] = kwargs
        return _CP(json.dumps({"result": "OUT"}))

    monkeypatch.setattr(prov.subprocess, "run", fake_run)
    out = ClaudeCodeProvider().complete("p", model="m", max_turns=1, timeout=1, tools_on=False)
    assert out == "OUT"


class _FakeSession:
    """Spawn-seam stand-in: records the argv + env it was constructed with
    (keyed into `_SPAWNED` by argv) and answers list_tools() so McpBridge can
    index it into _schemas without touching a real subprocess."""
    def __init__(self, argv, *, timeout, env=None):
        self.argv = argv
        self.timeout = timeout
        self.env = env or {}
        _FakeSession.SPAWNED.append(self)

    def list_tools(self):
        return [{"name": "noop", "description": "", "inputSchema": {}}]

    def call_tool(self, tool, args):  # pragma: no cover - not exercised here
        return "ok"

    def close(self):
        pass


def test_real_registry_through_bridge_with_import_root_absent_from_env():
    """Reproduces the registration-vs-reachability regression this task's
    reviewers flagged: McpBridge built over the REAL tracked registry, with
    AMATERASU_IMPORT_ROOT absent from the env it's given (the actual runtime
    condition -- nothing exports that var into os.environ anywhere in the
    tree). Every python3 server in the registry must still spawn, because
    McpBridge.__init__ must root its OWN resolution env before _build()
    resolves ${AMATERASU_IMPORT_ROOT} tokens against it -- not only root each
    child's spawn env afterwards. Fails red if McpBridge.__init__ reverts to
    `self._env = env if env is not None else dict(os.environ)` (the
    pre-fix shape), because then every ${AMATERASU_IMPORT_ROOT} in the
    registry's argv/env blocks resolves to None and _build skips the server
    fail-closed."""
    registry = _registry()
    python_server_names = {name for name, cfg in registry["mcpServers"].items()
                            if cfg.get("command") == "python3"}
    assert python_server_names, "expected at least one python3 server in the registry"

    bare_env = {k: v for k, v in dict(__import__("os").environ).items()
                if k != "AMATERASU_IMPORT_ROOT"}

    _FakeSession.SPAWNED = []
    bridge = McpBridge(registry, env=bare_env, spawn=_FakeSession)

    missing = python_server_names - set(bridge._sessions)
    assert not missing, (
        f"these python3 servers never spawned with AMATERASU_IMPORT_ROOT absent "
        f"from the inherited env: {missing!r} -- the registry's "
        f"${{AMATERASU_IMPORT_ROOT}} tokens were unresolvable, meaning "
        f"McpBridge.__init__ is not rooting its own resolution env before "
        f"_build()"
    )

    # hackerone's argv is resolved (not a leftover literal placeholder) --
    # this is the one server whose script path itself (not just its `env`
    # block) carries the token.
    hackerone_spawns = [s for s in _FakeSession.SPAWNED
                         if any("hackerone-mcp" in a for a in s.argv)]
    assert hackerone_spawns, "hackerone server was never spawned"
    assert not any("${" in a for a in hackerone_spawns[0].argv), (
        f"hackerone argv still contains an unresolved ${{...}} token: "
        f"{hackerone_spawns[0].argv!r}"
    )

    # every spawned python3 server's env carries PYTHONPATH rooted at the
    # real import root (not the unresolved literal).
    for name in python_server_names:
        argv = ["python3"] + list(registry["mcpServers"][name]["args"])
        matches = [s for s in _FakeSession.SPAWNED
                   if s.argv[0] == "python3" and s.argv[-1] == argv[-1].replace(
                       "${AMATERASU_IMPORT_ROOT}", str(import_root()))]
        assert matches, f"could not find the spawn recorded for server {name!r}"
        env = matches[0].env
        assert env.get("PYTHONPATH", "").split(__import__("os").pathsep)[0] == str(import_root()), (
            f"server {name!r} spawned without a rooted PYTHONPATH: {env.get('PYTHONPATH')!r}"
        )
