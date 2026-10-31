from pathlib import Path

import pytest

from amaterasu.plugin.assemble import render_command, assemble, _COMMANDS

_REPO_ROOT = Path(__file__).resolve().parents[2]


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
    (tmp_path / "agent" / "mcp").mkdir(parents=True)
    (tmp_path / "agent" / "mcp" / "amaterasu-mcp.json").write_text(
        '{"mcpServers": {"rag": {"command": "python3", "args": ["-m", "x"],'
        ' "env": {"PYTHONPATH": "${AMATERASU_IMPORT_ROOT}"}}}}',
        encoding="utf-8")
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


def test_assemble_does_not_touch_mcp_json(tmp_path):
    # Task 7 (controller ruling, supersedes Tasks 4/5): assemble() must not
    # write the repo/plugin root's .mcp.json at all any more. `.mcp.json`
    # stays TRACKED, token-rooted source, identical to
    # agent/mcp/amaterasu-mcp.json — Claude Code (or the DeepSeek bridge)
    # expands ${AMATERASU_IMPORT_ROOT} itself; assemble() has no business
    # materializing an absolute path into it. This replaces
    # test_assemble_writes_root_level_mcp_json, which pinned the opposite,
    # now-reverted behavior.
    root = _fake_root(tmp_path)
    counts = assemble(root, link=False)
    assert "mcp_servers" not in counts
    assert not (root / ".mcp.json").exists(), (
        "assemble() must not create a .mcp.json -- that behavior was removed"
    )
    assert not (root / ".mcp.json.tmp").exists()


def test_assemble_leaves_an_existing_mcp_json_untouched(tmp_path):
    """If a tracked `.mcp.json` already sits at `root` (the real-world case:
    it's checked in), assemble() must not rewrite or delete it."""
    root = _fake_root(tmp_path)
    existing = root / ".mcp.json"
    existing.write_text('{"mcpServers": {"rag": {"command": "python3"}}}', encoding="utf-8")
    before = existing.read_text()

    assemble(root, link=False)

    assert existing.read_text() == before


def test_amaterasu_hunt_command_documents_the_import_root_export():
    """Finding 5 (Task 7 round 1): an interactive session's MCP servers spawn
    straight from the tracked .mcp.json before any amaterasu code runs, so
    the only reachable mitigation is documentation at the point of use.
    Fails red if the export prerequisite is ever dropped from the command
    body again."""
    body = next(body for name, _desc, body in _COMMANDS if name == "amaterasu-hunt")
    assert "AMATERASU_IMPORT_ROOT" in body
    assert "export AMATERASU_IMPORT_ROOT" in body
    assert "CONNECTION_CLOSED" in body


def test_amaterasu_hunt_command_does_not_print_the_wrong_cwd_relative_recipe():
    """Round 2 review findings 2/3: the old remediation line was
    `export AMATERASU_IMPORT_ROOT="$(cd .. && pwd)"`. Per CLAUDE.md, the
    autonomous CLI (the only caller of `preflight()`) runs from the PARENT
    dir -- which already IS the import root -- so that recipe, run from the
    cwd this call site actually runs in, yields the GRANDPARENT: one level
    too shallow, silently breaking every interactive python MCP server.
    Fails red if that literal snippet reappears in the command body."""
    body = next(body for name, _desc, body in _COMMANDS if name == "amaterasu-hunt")
    assert "$(cd .. && pwd)" not in body


def test_install_sh_documents_the_scope_file_caveat():
    """Round 2 review finding 7, install.sh half: the printed
    AMATERASU_IMPORT_ROOT export recipe (install.sh) must also say plainly
    that mcp__arsenal__*/mcp__replay__* stay scope-denied in an interactive
    session without AMATERASU_SCOPE_FILE/AMATERASU_APEX_DIR too, which the
    installer never sets. Fails red if this caveat is ever dropped.

    Task 9 (controller ruling): the `arsenal/runner.py` Bash-workaround
    sentence that used to follow this caveat is reverted -- it routed the
    hunt agent around the project's own scope gate (CLAUDE.md: the
    `EXPOSED` dict, not the runner's `--confirm` flag, is the real gate; a
    human-only tool like `h1-race`/`fuxploider` is reachable through
    `runner.py run <tool> --confirm`)."""
    text = (_REPO_ROOT / "install.sh").read_text(encoding="utf-8")
    assert "AMATERASU_SCOPE_FILE" in text
    assert "AMATERASU_APEX_DIR" in text
    assert "arsenal/runner.py" not in text
    assert "--allow" not in text
    assert "--confirm" not in text


def test_amaterasu_hunt_command_documents_the_scope_file_caveat():
    """Round 2 review finding 7: exporting AMATERASU_IMPORT_ROOT alone does
    not unlock `mcp__arsenal__*`/`mcp__replay__*` -- both additionally
    fail-closed on AMATERASU_SCOPE_FILE (arsenal_mcp_server.py) and
    AMATERASU_APEX_DIR (replay_mcp_server.py), which only the autonomous
    orchestrator/dsh_bridge paths set. This stays documented as a plain
    fact; Task 9 reverts the `arsenal/runner.py` workaround sentence that
    used to follow it (see `test_amaterasu_hunt_command_never_recommends_the_runner_bash_workaround`)."""
    body = next(body for name, _desc, body in _COMMANDS if name == "amaterasu-hunt")
    assert "AMATERASU_SCOPE_FILE" in body
    assert "AMATERASU_APEX_DIR" in body


def test_amaterasu_hunt_command_never_recommends_the_runner_bash_workaround():
    """Task 9, Ruling 9 (controller ruling): the round-2 fix added agent-
    facing guidance telling the hunt agent to "drive the arsenal via
    `arsenal/runner.py run <tool> ...` over Bash instead of the
    `mcp__arsenal__*`/`mcp__replay__*` tools". In an interactive session the
    model itself holds Bash, so this is not documentation -- it is an
    instruction the agent will follow, and `runner.py run <tool> --confirm`
    reaches every human-only tool in CLAUDE.md's human-only set
    (fuxploider/multipart-mutator/h1-race/zero-day-fuzzer/msfconsole), and
    `--allow '*.com'` replaces the deterministic pre-dispatch scope gate
    with LLM judgment. Fails red if any of these reappear in the rendered
    body."""
    body = next(body for name, _desc, body in _COMMANDS if name == "amaterasu-hunt")
    assert "arsenal/runner.py" not in body
    assert "--allow" not in body
    assert "--confirm" not in body
    # Scoped to Step 0 only: Steps 1+ legitimately run `python3 -c "from
    # amaterasu...."` recipes from the PARENT dir (the import root), which is
    # correct there -- it is only Step 0's OWN root-finding recipe that must
    # not import the package it exists to help root.
    step0 = body.split("## Step 1", 1)[0]
    assert "from amaterasu." not in step0


def test_amaterasu_hunt_command_root_recipe_actually_runs(tmp_path):
    """Task 9, Ruling 9: the broken recipe this reverts
    (`from amaterasu.agent.mcp.rooting import import_root; print(import_root())`
    run "from inside this checkout") raises `ModuleNotFoundError` when
    actually executed from inside the checkout with `PYTHONPATH`/
    `AMATERASU_IMPORT_ROOT` unset -- proven live by the controller. Extract
    whatever `python3 -c "..."` root recipe the Step 0 section of the body
    contains and run it FOR REAL as a subprocess (not a string assertion),
    from inside this checkout, with both env vars cleared, and require it
    to succeed with stdout equal to `str(import_root())`."""
    import os
    import re
    import subprocess

    from amaterasu.agent.mcp.rooting import import_root

    body = next(body for name, _desc, body in _COMMANDS if name == "amaterasu-hunt")
    step0 = body.split("## Step 1", 1)[0]
    match = re.search(r'python3 -c "([^"]*)"', step0)
    assert match, f"no `python3 -c \"...\"` root recipe found in Step 0: {step0!r}"
    recipe = match.group(1)

    env = {k: v for k, v in os.environ.items()
            if k not in ("PYTHONPATH", "AMATERASU_IMPORT_ROOT")}
    result = subprocess.run(
        ["python3", "-c", recipe], cwd=str(_REPO_ROOT),
        capture_output=True, text=True, env=env, timeout=10,
    )
    assert result.returncode == 0, (
        f"root recipe failed (rc={result.returncode}): "
        f"stdout={result.stdout!r} stderr={result.stderr!r}"
    )
    assert result.stdout.strip() == str(import_root()), (
        f"root recipe printed {result.stdout!r}, expected {str(import_root())!r}"
    )


@pytest.mark.parametrize("cwd_name,cwd", [
    ("inside_the_checkout", _REPO_ROOT),
    ("the_parent_directory", _REPO_ROOT.parent),
])
def test_amaterasu_hunt_command_root_recipe_is_cwd_independent(cwd_name, cwd):
    """Task 12 blocking-1 re-adjudication (redesign-mcproot.md): the Step 0
    body used to open with "run from the PARENT directory" and then offer a
    root recipe that only gives the right answer run from INSIDE the
    checkout -- probe F in the audit showed that combination prints the
    GRANDPARENT when actually followed in order. The fixed recipe must give
    the correct import root from EITHER cwd, with no need to first work out
    which one you're in."""
    import os
    import re
    import subprocess

    from amaterasu.agent.mcp.rooting import import_root

    body = next(body for name, _desc, body in _COMMANDS if name == "amaterasu-hunt")
    step0 = body.split("## Step 1", 1)[0]
    match = re.search(r'python3 -c "([^"]*)"', step0)
    assert match, f"no `python3 -c \"...\"` root recipe found in Step 0: {step0!r}"
    recipe = match.group(1)

    env = {k: v for k, v in os.environ.items()
            if k not in ("PYTHONPATH", "AMATERASU_IMPORT_ROOT")}
    result = subprocess.run(
        ["python3", "-c", recipe], cwd=str(cwd),
        capture_output=True, text=True, env=env, timeout=10,
    )
    assert result.returncode == 0, (
        f"root recipe failed from cwd={cwd_name} ({cwd}): "
        f"stdout={result.stdout!r} stderr={result.stderr!r}"
    )
    assert result.stdout.strip() == str(import_root()), (
        f"root recipe run from cwd={cwd_name} printed {result.stdout!r}, "
        f"expected {str(import_root())!r}"
    )


def test_amaterasu_hunt_command_does_not_list_capabilities_as_a_session_server():
    """Residual drift (redesign-mcproot.md): Task 11 removed `capabilities`
    from both tracked MCP registries, but Step 0's own prose still listed it
    among the session's servers -- telling a hunt agent that a server which
    must never ship is part of its session, exactly the invitation Task 11
    exists to prevent."""
    body = next(body for name, _desc, body in _COMMANDS if name == "amaterasu-hunt")
    assert "capabilities" not in body
