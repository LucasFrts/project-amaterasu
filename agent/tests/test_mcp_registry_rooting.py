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


def _imports_amaterasu_package(cfg: dict) -> bool:
    """True iff this server's own invocation actually imports the `amaterasu`
    package (needs its parent dir on `sys.path`), not merely "is a python3
    command". Round 2 review finding 1: the prior predicate (`command ==
    "python3"`) forced `env.PYTHONPATH` onto EVERY python3 server regardless
    of what it imports, which broke `cve` -- a site-packages `-m cve_mcp.server`
    form needing no rooting at all -- by giving it an unresolvable env var and
    making Claude Code refuse to spawn it on a fresh clone. Keyed instead on
    the args actually referencing the amaterasu import (an `-m amaterasu.`
    module form, or an `${AMATERASU_IMPORT_ROOT}` path element)."""
    if cfg.get("command") != "python3":
        return False
    args = cfg.get("args") or []
    for arg in args:
        if not isinstance(arg, str):
            continue
        if arg.startswith("amaterasu.") or "${AMATERASU_IMPORT_ROOT}" in arg:
            return True
    return False


def test_every_python3_server_routes_through_launch_py_with_no_env_var():
    """Stage 5 D9/F15 superseded the `env.PYTHONPATH=${AMATERASU_IMPORT_ROOT}`
    shape this test used to pin -- see `test_mcp_registry_launch_wiring.py`
    for the full rationale. Every amaterasu-importing python3 server now
    routes through `agent/mcp/launch.py` (self-rooting from its own
    `__file__`, no env var read at all), so the invariant this test still
    owns is simply: no such server may carry a PYTHONPATH env entry any
    more (that would be the stale shape reappearing)."""
    data = _registry()
    python_servers = {name: cfg for name, cfg in data["mcpServers"].items()
                       if _imports_amaterasu_package(cfg)}
    assert python_servers, "expected at least one amaterasu-importing python3 server in the registry"
    for name, cfg in python_servers.items():
        env = cfg.get("env") or {}
        assert "PYTHONPATH" not in env, (
            f"server {name!r} must not carry env.PYTHONPATH any more -- "
            f"rooting goes through agent/mcp/launch.py now: {env!r}"
        )
        assert cfg["args"][0] == "agent/mcp/launch.py", (
            f"server {name!r} must route through agent/mcp/launch.py: {cfg['args']!r}"
        )


def test_cve_server_does_not_carry_an_unresolvable_pythonpath():
    """Round 2 review finding 1, proven live: giving `cve` an
    `env.PYTHONPATH=${AMATERASU_IMPORT_ROOT}` makes Claude Code refuse to
    spawn it at all when that var is unset (`Missing environment variables`),
    regressing a server that needs no rooting (`-m cve_mcp.server` resolves
    from site-packages) and was connected pre-branch. Fails red if `cve`
    regains a PYTHONPATH env entry."""
    data = _registry()
    cve_env = data["mcpServers"]["cve"].get("env") or {}
    assert "PYTHONPATH" not in cve_env, (
        f"cve must not carry env.PYTHONPATH -- it does not import amaterasu "
        f"and the var has no default, so Claude Code refuses to spawn it "
        f"when unset: {cve_env!r}"
    )


def test_cve_carries_no_env_block_in_the_registry_file():
    """Task 9, Ruling 10 (controller ruling): round 2 restored
    `"env": {"NVD_API_KEY": "${NVD_API_KEY:-}"}` on the `cve` entry, reverting
    Task 6's explicit ruling to drop it. Probed live by the reviewer: with
    `NVD_API_KEY` absent from the bridge env the child is spawned with
    `NVD_API_KEY=''`, and `cve_mcp`'s own config calls `load_dotenv()` (no
    override) then `os.getenv("NVD_API_KEY", "")`, so a key supplied via
    `.env` is shadowed by the empty export and the rate limit drops from
    50/30 to the key-free 5/30 for the whole session. Fails red if `cve`
    regains an `env` block here."""
    data = _registry()
    assert "env" not in data["mcpServers"]["cve"], (
        f"cve must not carry an env block: {data['mcpServers']['cve'].get('env')!r}"
    )


def test_hackerone_script_path_is_repo_root_relative_and_resolves():
    """Stage 5 D9/F15: `hackerone-mcp/server.py` imports no amaterasu code
    at all (verified: no `import amaterasu`/`from amaterasu...` anywhere in
    it), so it never needed `${AMATERASU_IMPORT_ROOT}` for PYTHONPATH -- the
    token only ever existed here to build an absolute path, which the
    McpBridge/Claude Code cwd fix (repo root) makes unnecessary. Supersedes
    the old `${AMATERASU_IMPORT_ROOT}`-token assertion."""
    data = _registry()
    args = data["mcpServers"]["hackerone"]["args"]
    assert not any("${" in a for a in args), (
        f"hackerone must carry no ${{...}} token any more: {args!r}"
    )
    script = next(a for a in args if a.endswith("server.py"))
    resolved = import_root() / "amaterasu" / script
    assert resolved.exists(), f"resolved hackerone script does not exist: {resolved}"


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


def _git_available(repo_root: Path) -> bool:
    try:
        probe = subprocess.run(
            ["git", "rev-parse", "--is-inside-work-tree"],
            cwd=repo_root, capture_output=True, text=True,
        )
    except OSError:
        return False
    return probe.returncode == 0 and probe.stdout.strip() == "true"


def test_mcp_json_registries_do_not_bake_an_absolute_pythonpath():
    """Task 7 (controller ruling, supersedes Task 5): `.mcp.json` stays
    TRACKED source now, so this content-keyed guard is the real acceptance
    criterion for "no absolute path ever lands in a tracked registry" -- it
    is no longer backed by a gitignore check.

    Round 1 of this fix used a repo-wide raw-path-substring sweep
    (`needle = str(import_root())`) that was green only by accident of this
    worktree's unusually deep path -- run from the REAL checkout 46 tracked
    files legitimately contain that prefix, none of them MCP registries, and
    the needle flips with wherever an operator happened to clone. This
    version instead enumerates EVERY tracked file (`git ls-files -z`, no
    `*.json` pathspec -- Task 7's content-keyed guard, not a filename-suffix
    one), attempts `json.loads` on each, and for every one shaped like an
    MCP registry (top-level `mcpServers` dict) asserts no server's
    `command`, `args` members or `env` values is an absolute path. Skips
    cleanly (never fails) when git is unavailable or this isn't a real
    checkout."""
    repo_root = Path(__file__).resolve().parents[2]
    if not _git_available(repo_root):
        pytest.skip("not a git checkout -- no tracked-file sweep possible")

    out = subprocess.run(
        ["git", "ls-files", "-z"], cwd=repo_root, capture_output=True, check=True,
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


def test_root_mcp_json_is_tracked_source_not_gitignored():
    """Task 7 reverses Task 5's ruling: `.mcp.json` must be tracked, present
    in every clone with no install step between a pull and a working
    interactive session -- the opposite of the old "generated, gitignored
    artifact" assertion this test replaces."""
    repo_root = Path(__file__).resolve().parents[2]
    if not _git_available(repo_root):
        pytest.skip("not a git checkout")

    tracked = subprocess.run(
        ["git", "ls-files", "--error-unmatch", ".mcp.json"],
        cwd=repo_root, capture_output=True, text=True,
    )
    assert tracked.returncode == 0, (
        ".mcp.json must be tracked source (Task 7) -- every clone needs it "
        "present with no install step in between"
    )
    ignored = subprocess.run(
        ["git", "check-ignore", "-v", str(repo_root / ".mcp.json")],
        cwd=repo_root, capture_output=True, text=True,
    )
    assert ignored.returncode != 0, (
        f".mcp.json must NOT be gitignored any more (Task 7): check-ignore "
        f"reported it ignored -- stdout={ignored.stdout!r}"
    )


def test_root_mcp_json_matches_tracked_registry_with_no_substitution():
    """Drift guard (Task 7): the repo-root `.mcp.json` and
    `agent/mcp/amaterasu-mcp.json` must carry the SAME `mcpServers` content,
    token-for-token -- no substitution at all. Pure file reads, no git
    needed; green on a bare export.

    Stage 5 D9/F15 dropped this test's old extra assertion that
    `${AMATERASU_IMPORT_ROOT}` must still appear in the file -- the whole
    point of the launch.py wiring is that that token no longer appears
    anywhere in either registry (see `test_mcp_registry_launch_wiring.py`).
    The equality check below (the real drift guard) still applies
    unchanged."""
    repo_root = Path(__file__).resolve().parents[2]
    root_mcp_json = repo_root / ".mcp.json"
    assert root_mcp_json.exists(), f"missing {root_mcp_json}"

    root_data = json.loads(root_mcp_json.read_text(encoding="utf-8"))
    registry_data = _registry()
    assert root_data["mcpServers"] == registry_data["mcpServers"], (
        ".mcp.json has drifted from agent/mcp/amaterasu-mcp.json -- they "
        "must stay identical, token included"
    )


def test_root_mcp_json_every_python_server_routes_through_launch_py():
    """Every amaterasu-importing python3 server entry in the repo-root
    `.mcp.json` must route through `agent/mcp/launch.py` and carry no
    PYTHONPATH env entry, and none may carry a committed absolute path --
    same invariant as `test_every_python3_server_routes_through_launch_py_
    with_no_env_var` above, pinned for the file Claude Code actually reads
    for an interactive session. Supersedes the old
    `${AMATERASU_IMPORT_ROOT}`-token assertion (Stage 5 D9/F15)."""
    repo_root = Path(__file__).resolve().parents[2]
    data = json.loads((repo_root / ".mcp.json").read_text(encoding="utf-8"))
    python_servers = {name: cfg for name, cfg in data["mcpServers"].items()
                       if _imports_amaterasu_package(cfg)}
    assert python_servers, "expected at least one amaterasu-importing python3 server in .mcp.json"
    for name, cfg in python_servers.items():
        env = cfg.get("env") or {}
        assert "PYTHONPATH" not in env, (
            f"server {name!r} must not carry env.PYTHONPATH any more: {env!r}"
        )
        assert cfg["args"][0] == "agent/mcp/launch.py", (
            f"server {name!r} must route through agent/mcp/launch.py: {cfg['args']!r}"
        )
    offenders = _mcp_server_absolute_path_offenders(data["mcpServers"])
    assert not offenders, f".mcp.json bakes an absolute path: {offenders!r}"


def test_root_mcp_json_cve_does_not_carry_an_unresolvable_pythonpath():
    """Same regression guard as the registry-file test above, pinned on the
    file Claude Code actually reads for an interactive session."""
    repo_root = Path(__file__).resolve().parents[2]
    data = json.loads((repo_root / ".mcp.json").read_text(encoding="utf-8"))
    cve_env = data["mcpServers"]["cve"].get("env") or {}
    assert "PYTHONPATH" not in cve_env, (
        f".mcp.json's cve entry must not carry env.PYTHONPATH: {cve_env!r}"
    )


def test_root_mcp_json_cve_carries_no_env_block():
    """Same regression guard as `test_cve_carries_no_env_block_in_the_registry_file`,
    pinned on the file Claude Code actually reads for an interactive session."""
    repo_root = Path(__file__).resolve().parents[2]
    data = json.loads((repo_root / ".mcp.json").read_text(encoding="utf-8"))
    assert "env" not in data["mcpServers"]["cve"], (
        f".mcp.json's cve entry must not carry an env block: "
        f"{data['mcpServers']['cve'].get('env')!r}"
    )


def test_root_mcp_json_keeps_cve_and_chrome_with_its_leak_protection_flags():
    """Regression test for the finding that caused Task 7: `cve` (the
    CVE-context lookup behind the `cve_analyst` phase) and `chrome` (the
    only DOM/XSS-confirmation and auth-capture oracle, carrying the
    `--proxyServer`/WebRTC-off flags that exist because of a CRITICAL IP-leak
    fix) must still be present in the tracked `.mcp.json` -- Task 5's
    `git rm --cached` would have dropped both from every merge target with
    nothing regenerating them."""
    repo_root = Path(__file__).resolve().parents[2]
    data = json.loads((repo_root / ".mcp.json").read_text(encoding="utf-8"))
    servers = data["mcpServers"]

    assert "cve" in servers, "cve server missing from .mcp.json"
    assert servers["cve"]["command"] == "python3"
    assert servers["cve"]["args"] == ["-m", "cve_mcp.server"]

    assert "chrome" in servers, "chrome server missing from .mcp.json"
    chrome_args = servers["chrome"]["args"]
    assert any(a.startswith("--proxyServer=") for a in chrome_args), (
        "chrome lost its --proxyServer flag -- IP-leak protection regression"
    )
    assert any("disable_non_proxied_udp" in a for a in chrome_args), (
        "chrome lost its WebRTC-off flag -- IP-leak protection regression"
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
    def __init__(self, argv, *, timeout, env=None, cwd=None):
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
