"""Tests for `agent.mcp.rooting` — the import root computed relatively from
`__file__`, never from cwd/env/a hardcoded path (CLAUDE.md "Package Rooting").

See docs/superpowers/plans/2026-10-24-mcp-import-rooting.md, Task 1.
"""
from __future__ import annotations

import os
from pathlib import Path

from amaterasu.agent.mcp import rooting


def test_import_root_contains_this_package():
    root = rooting.import_root()
    assert (root / "amaterasu" / "agent" / "mcp" / "rooting.py").exists()


def test_import_root_unaffected_by_cwd(tmp_path):
    before = rooting.import_root()
    cwd = os.getcwd()
    try:
        os.chdir(tmp_path)
        after = rooting.import_root()
    finally:
        os.chdir(cwd)
    assert after == before


def test_ensure_import_root_env_sets_both_keys_from_empty():
    result = rooting.ensure_import_root_env({})
    root = str(rooting.import_root())
    assert result["AMATERASU_IMPORT_ROOT"] == root
    assert result["PYTHONPATH"] == root


def test_ensure_import_root_env_prepends_to_existing_pythonpath():
    result = rooting.ensure_import_root_env({"PYTHONPATH": "/x"})
    root = str(rooting.import_root())
    assert result["PYTHONPATH"] == root + os.pathsep + "/x"


def test_ensure_import_root_env_idempotent():
    once = rooting.ensure_import_root_env({})
    twice = rooting.ensure_import_root_env(once)
    assert twice == once


def test_ensure_import_root_env_does_not_mutate_input():
    original = {"PYTHONPATH": "/x"}
    rooting.ensure_import_root_env(original)
    assert original == {"PYTHONPATH": "/x"}


def test_import_root_raises_when_checkout_dir_is_not_named_amaterasu(tmp_path):
    """Finish task 4 (redesign-mcproot.md): `import_root()` used to return
    `parents[3]` UNCHECKED. A checkout cloned under any other name (the repo
    IS the `amaterasu` package; CLAUDE.md's own "CRITICAL: Package Rooting"
    section says the checkout dir MUST be named `amaterasu`) yields a root
    under which `import amaterasu` cannot resolve -- diagnosable, before this
    fix, only as five opaque CONNECTION_CLOSEDs with no hint why. Build a real
    copy of the package tree's relevant slice under a WRONG directory name
    and confirm `import_root()` raises, naming the bad directory, instead of
    silently returning a dead root."""
    import shutil
    import subprocess
    import sys

    # Real layout: <tmp>/amaterasu/agent/mcp/rooting.py (correct name).
    # Wrong layout under test: <tmp>/not-amaterasu/agent/mcp/rooting.py --
    # same relative depth, wrong checkout-dir name.
    wrong_root = tmp_path / "wrong-checkout-name"
    mcp_dir = wrong_root / "agent" / "mcp"
    mcp_dir.mkdir(parents=True)
    real_rooting = Path(rooting.__file__)
    shutil.copy(real_rooting, mcp_dir / "rooting.py")

    result = subprocess.run(
        [sys.executable, "-c",
         "import sys; sys.path.insert(0, " + repr(str(wrong_root.parent)) + "); "
         "import importlib.util; "
         "spec = importlib.util.spec_from_file_location("
         "'rooting_under_test', " + repr(str(mcp_dir / "rooting.py")) + "); "
         "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); "
         "m.import_root()"],
        capture_output=True, text=True, timeout=10,
    )
    assert result.returncode != 0, "expected import_root() to raise for a wrongly-named checkout"
    assert "RuntimeError" in result.stderr
    assert "wrong-checkout-name" in result.stderr or str(wrong_root) in result.stderr
