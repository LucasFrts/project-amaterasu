from amaterasu.plugin.assemble import render_command, assemble, _COMMANDS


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
