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

import pytest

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


def test_generated_mcp_json_equals_tracked_registry_with_only_the_token_substituted(tmp_path):
    """Guards against the two copies drifting silently again: the generated
    `.mcp.json`'s `mcpServers` must be byte-for-byte the tracked registry's,
    with ONLY `${AMATERASU_IMPORT_ROOT}` substituted — nothing added,
    nothing dropped.

    Round 1 fix: this used to call `assemble(_REAL_REPO_ROOT, link=False)`,
    which `shutil.rmtree`s and rewrites the LIVE checkout's `skills/`,
    `agents/`, `commands/` (turning install.sh's symlinks into frozen
    copies — verified: after the old version ran, `skills/*` were plain
    directories, not symlinks) and the real `.mcp.json`, and races a
    concurrent real-root assemble under `-n auto`/`--dist=loadscope`
    rebalancing. Exercise the same real registry content through the
    `_fake_root` fixture instead, so nothing outside `tmp_path` is touched."""
    root = _fake_root(tmp_path)
    counts = assemble(root, link=False)
    assert counts  # sanity: assemble() ran
    generated = json.loads((root / ".mcp.json").read_text())
    expected_text = _REAL_REGISTRY.read_text().replace(
        "${AMATERASU_IMPORT_ROOT}", str(root.parent))
    expected = json.loads(expected_text)
    assert generated == expected


def test_assemble_against_real_repo_root_produces_a_gitignored_mcp_json():
    """The repo-root `.mcp.json` assemble() writes must be an ignored,
    generated artifact — never tracked source (Task 5).

    Round 1 fix: this used to call `assemble(_REAL_REPO_ROOT, link=False)`
    before checking — gratuitous, since `git check-ignore` evaluates a
    pathname whether or not the file exists, and that call is the one that
    rmtree's + rewrites the live checkout's `skills/`/`agents/`/`commands/`
    and `.mcp.json` (same live-checkout mutation as the test above). Check
    the pathname alone; `git check-ignore` exits 0 (and prints the path)
    when the path IS ignored."""
    result = subprocess.run(
        ["git", "check-ignore", "-v", str(_REAL_REPO_ROOT / ".mcp.json")],
        cwd=_REAL_REPO_ROOT, capture_output=True, text=True,
    )
    assert result.returncode == 0, (
        f".mcp.json is not gitignored: check-ignore exited "
        f"{result.returncode}, stdout={result.stdout!r} stderr={result.stderr!r}"
    )


def test_existing_repo_root_mcp_json_matches_the_tracked_registry_if_present():
    """Catches the staleness the transform test above structurally cannot:
    that test regenerates `.mcp.json` with `assemble()` before asserting, so
    a STALE on-disk repo-root `.mcp.json` (e.g. left over from before a new
    MCP server was added to the tracked registry, with nobody having re-run
    `./install.sh` since) would pass it silently -- proved by reproduction:
    editing the live `.mcp.json` to drop a server and corrupt a PYTHONPATH,
    then running the old suite, left it green and quietly rewrote the file
    back to correct content. Read whatever is ALREADY on disk, without
    calling `assemble()`, and compare it to what `assemble()` would produce
    today. Skipped only when no repo-root `.mcp.json` exists yet (a fresh
    checkout that never ran `./install.sh`)."""
    existing = _REAL_REPO_ROOT / ".mcp.json"
    if not existing.exists():
        pytest.skip("no repo-root .mcp.json on disk -- run ./install.sh first")
    actual = json.loads(existing.read_text())
    expected_text = _REAL_REGISTRY.read_text().replace(
        "${AMATERASU_IMPORT_ROOT}", str(_REAL_REPO_ROOT.parent))
    expected = json.loads(expected_text)
    assert actual == expected, (
        "repo-root .mcp.json is stale relative to the tracked registry -- "
        "re-run ./install.sh"
    )


def test_generated_mcp_json_pythonpath_is_absolute_even_with_a_relative_root(tmp_path, monkeypatch):
    """plugin/assemble.py must resolve `root` before deriving `root.parent`
    -- without that, a caller passing a cwd-relative `root` bakes a
    cwd-relative `"."` into the generated PYTHONPATH (reproduced before the
    fix: `os.chdir(tmp/rel); assemble(Path("amaterasu"), link=False)` wrote
    `{"PYTHONPATH": "."}` for the `rag` server), which resolves against
    whatever cwd the `claude` child happens to be launched from --
    ModuleNotFoundError again, silently, exactly the class of bug this
    branch exists to close."""
    root = _fake_root(tmp_path)
    monkeypatch.chdir(root.parent)
    relative_root = Path(root.name)
    assert not relative_root.is_absolute()

    assemble(relative_root, link=False)

    generated = json.loads((root / ".mcp.json").read_text())
    rag_pythonpath = generated["mcpServers"]["rag"]["env"]["PYTHONPATH"]
    assert Path(rag_pythonpath).is_absolute(), (
        f"PYTHONPATH not absolute for a relative root: {rag_pythonpath!r}"
    )
    assert rag_pythonpath == str(root.resolve().parent)
