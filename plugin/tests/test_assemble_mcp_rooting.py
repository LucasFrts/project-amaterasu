"""Task 4 — `assemble()` materializes the import root into the generated
`.mcp.json`, because an installed plugin is launched by Claude Code from an
unknown cwd with no chance to export `AMATERASU_IMPORT_ROOT` first. The
TRACKED registry (`agent/mcp/amaterasu-mcp.json`) must stay untouched —
only the generated copy gets the absolute substitution.

Task 5 — the repo-root `.mcp.json` assemble() writes must itself be a
*generated, gitignored* artifact (never tracked source), and the value it
substitutes must be derived from assemble()'s own `root` argument
(`root.parent`), not the module-global `import_root()` — those two only
coincide when `root` is the real checkout; a fake/other-checkout `root`
must NOT get the real machine's import root baked in.
"""
import json
import subprocess
from pathlib import Path

from amaterasu.agent.mcp.rooting import import_root
from amaterasu.plugin.assemble import assemble

_REAL_REGISTRY = Path(__file__).resolve().parents[2] / "agent" / "mcp" / "amaterasu-mcp.json"
_REAL_REPO_ROOT = Path(__file__).resolve().parents[2]  # the amaterasu/ checkout itself


def _fake_root(tmp_path):
    (tmp_path / "arsenal" / "skills").mkdir(parents=True)
    (tmp_path / "agent" / "roles").mkdir(parents=True)
    mcp_dir = tmp_path / "agent" / "mcp"
    mcp_dir.mkdir(parents=True)
    # Use the real tracked registry's content so the test exercises the
    # actual ${AMATERASU_IMPORT_ROOT} tokens Task 3 landed.
    (mcp_dir / "amaterasu-mcp.json").write_text(_REAL_REGISTRY.read_text(), encoding="utf-8")
    return tmp_path


def test_generated_mcp_json_has_absolute_pythonpath_for_every_python_server(tmp_path):
    root = _fake_root(tmp_path)
    before = _REAL_REGISTRY.read_text()
    assemble(root, link=False)
    after = _REAL_REGISTRY.read_text()

    assert before == after, "the tracked registry must not be rewritten in place"

    generated = json.loads((root / ".mcp.json").read_text())
    # The substituted value must come from THIS CALL's `root` argument
    # (`root.parent`), never the module-global `import_root()` — a fake
    # `root` here must not be stamped with the real machine's import root.
    expected_root = str(root.parent)
    python_servers = {name: cfg for name, cfg in generated["mcpServers"].items()
                       if cfg.get("command") == "python3"}
    assert python_servers, "expected at least one python3 server in the registry"
    for name, cfg in python_servers.items():
        assert cfg["env"]["PYTHONPATH"] == expected_root, (
            f"server {name!r} PYTHONPATH not materialized to root.parent: "
            f"{cfg.get('env')!r}"
        )


def test_generated_mcp_json_uses_roots_own_parent_not_the_global_import_root(tmp_path):
    """A fake checkout's `root.parent` is, by construction, not the real
    machine's `import_root()` (tmp_path lives under the pytest tmp dir, not
    under this real repo's parent). If assemble() ever reverts to
    substituting the module-global `import_root()` instead of honoring its
    own `root` argument, this must fail."""
    root = _fake_root(tmp_path)
    assert str(root.parent) != str(import_root()), (
        "test fixture invariant broken: tmp_path's parent must differ from "
        "the real import root for this test to mean anything"
    )
    assemble(root, link=False)
    generated = json.loads((root / ".mcp.json").read_text())
    rag_env = generated["mcpServers"]["rag"]["env"]
    assert rag_env["PYTHONPATH"] == str(root.parent)
    assert rag_env["PYTHONPATH"] != str(import_root())


def test_generated_mcp_json_has_no_unexpanded_placeholder(tmp_path):
    root = _fake_root(tmp_path)
    assemble(root, link=False)
    text = (root / ".mcp.json").read_text()
    assert "${AMATERASU_IMPORT_ROOT}" not in text


def test_mcp_servers_count_unchanged(tmp_path):
    root = _fake_root(tmp_path)
    counts = assemble(root, link=False)
    expected = len(json.loads(_REAL_REGISTRY.read_text())["mcpServers"])
    assert counts["mcp_servers"] == expected


def test_generated_mcp_json_equals_tracked_registry_with_only_the_token_substituted():
    """Guards against the two copies drifting silently again: the generated
    `.mcp.json`'s `mcpServers` must be byte-for-byte the tracked registry's,
    with ONLY `${AMATERASU_IMPORT_ROOT}` substituted — nothing added,
    nothing dropped."""
    counts = assemble(_REAL_REPO_ROOT, link=False)
    assert counts  # sanity: assemble() ran
    generated = json.loads((_REAL_REPO_ROOT / ".mcp.json").read_text())
    expected_text = _REAL_REGISTRY.read_text().replace(
        "${AMATERASU_IMPORT_ROOT}", str(_REAL_REPO_ROOT.parent))
    expected = json.loads(expected_text)
    assert generated == expected


def test_assemble_against_real_repo_root_produces_a_gitignored_mcp_json():
    """The repo-root `.mcp.json` assemble() writes must be an ignored,
    generated artifact — never tracked source (Task 5). `git check-ignore`
    exits 0 (and prints the path) when the path IS ignored."""
    assemble(_REAL_REPO_ROOT, link=False)
    result = subprocess.run(
        ["git", "check-ignore", "-v", str(_REAL_REPO_ROOT / ".mcp.json")],
        cwd=_REAL_REPO_ROOT, capture_output=True, text=True,
    )
    assert result.returncode == 0, (
        f".mcp.json is not gitignored: check-ignore exited "
        f"{result.returncode}, stdout={result.stdout!r} stderr={result.stderr!r}"
    )
