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
