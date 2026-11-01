"""Finish task 2 (partial -- see the 2026-10-31 implementer note in
docs/superpowers/plans/2026-10-24-mcp-import-rooting.md): `agent/mcp/launch.py`
is a self-rooting shim -- it derives the amaterasu import root from its OWN
file location (same shape as `rooting.import_root()`) and must import its
target module successfully from ANY cwd, with no env var and no absolute
path anywhere in the invocation, before either MCP registry is pointed at
it.

Hermetic: every subprocess clears PYTHONPATH and AMATERASU_IMPORT_ROOT so a
pass can only be explained by the shim's own `sys.path` insert, never by an
operator's shell env leaking through."""
import subprocess
import sys
from pathlib import Path

import pytest

_LAUNCH = Path(__file__).resolve().parents[1] / "mcp" / "launch.py"
_REPO_ROOT = _LAUNCH.resolve().parents[2]      # <root>/amaterasu
_IMPORT_ROOT = _REPO_ROOT.parent               # <root>


def _run(cwd: Path, *, extra_env: dict | None = None) -> subprocess.CompletedProcess:
    env = {"PATH": "/usr/bin:/bin"}
    env.update(extra_env or {})
    return subprocess.run(
        [sys.executable, str(_LAUNCH), "amaterasu.agent.mcp.rooting"],
        cwd=str(cwd), env=env, capture_output=True, text=True, timeout=15,
    )


@pytest.mark.parametrize("cwd_name,cwd_path", [
    ("repo_root", _REPO_ROOT),
    ("import_root_parent", _IMPORT_ROOT),
    ("tmp", Path("/tmp")),
])
def test_shim_imports_target_module_from_any_cwd_with_no_env(cwd_name, cwd_path):
    """No PYTHONPATH, no AMATERASU_IMPORT_ROOT -- the shim must still resolve
    `import amaterasu...` purely from its own `__file__`."""
    result = _run(cwd_path)
    assert result.returncode == 0, (
        f"launch.py failed to import amaterasu from cwd={cwd_name} "
        f"({cwd_path}): stderr={result.stderr!r}"
    )


def test_shim_derives_the_correct_import_root():
    from amaterasu.agent.mcp.launch import import_root
    from amaterasu.agent.mcp.rooting import import_root as rooting_import_root
    assert import_root() == rooting_import_root()


def test_shim_with_no_target_module_errors_cleanly():
    result = subprocess.run(
        [sys.executable, str(_LAUNCH)],
        cwd=str(_REPO_ROOT), env={"PATH": "/usr/bin:/bin"},
        capture_output=True, text=True, timeout=15,
    )
    assert result.returncode == 2
    assert "usage" in result.stderr.lower()


def test_shim_raises_loud_for_a_wrongly_named_checkout(tmp_path):
    """Stage 5 D9 item 3 (wrong-checkout rejection, launch.py half):
    `rooting.import_root()` already self-validates the checkout directory
    name (`test_mcp_rooting.py::
    test_import_root_raises_when_checkout_dir_is_not_named_amaterasu`), but
    `launch.py`'s own duplicated `import_root()` -- kept dependency-free on
    purpose, so it can't just call `rooting.py` -- never carried the same
    check. Build a real copy of the shim under a WRONG checkout-dir name
    and confirm it fails loud (non-zero exit, a named error), not a silent
    wrong-code success or an opaque crash."""
    import shutil

    wrong_root = tmp_path / "wrong-checkout-name"
    mcp_dir = wrong_root / "agent" / "mcp"
    mcp_dir.mkdir(parents=True)
    shutil.copy(_LAUNCH, mcp_dir / "launch.py")

    result = subprocess.run(
        [sys.executable, str(mcp_dir / "launch.py"), "amaterasu.agent.mcp.rooting"],
        cwd=str(wrong_root), env={"PATH": "/usr/bin:/bin"},
        capture_output=True, text=True, timeout=15,
    )
    assert result.returncode != 0, "expected launch.py to refuse a wrongly-named checkout"
    assert "RuntimeError" in result.stderr
    assert "wrong-checkout-name" in result.stderr or str(wrong_root) in result.stderr


def test_shim_a_stale_env_import_root_is_ignored_not_trusted():
    """The newly-created stale-cross-checkout-root hazard (Rooting proof,
    'Newly-created hazard' section): a leftover AMATERASU_IMPORT_ROOT in the
    operator's shell, pointing at a DIFFERENT checkout, must not steer this
    shim anywhere -- it never reads the var at all."""
    other_root = "/tmp/some-other-checkout"
    result = _run(_REPO_ROOT, extra_env={"AMATERASU_IMPORT_ROOT": other_root})
    assert result.returncode == 0
    # and the resolved root printed via -c confirms it's THIS checkout, not the stale one
    check = subprocess.run(
        [sys.executable, "-c",
         "import sys; sys.path.insert(0, " + repr(str(_IMPORT_ROOT)) + "); "
         "from amaterasu.agent.mcp.launch import import_root; print(import_root())"],
        env={"PATH": "/usr/bin:/bin"}, capture_output=True, text=True, timeout=15,
    )
    assert check.stdout.strip() == str(_IMPORT_ROOT)
