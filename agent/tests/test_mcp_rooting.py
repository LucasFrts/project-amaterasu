"""Tests for `agent.mcp.rooting` — the import root computed relatively from
`__file__`, never from cwd/env/a hardcoded path (CLAUDE.md "Package Rooting").

See docs/superpowers/plans/2026-10-24-mcp-import-rooting.md, Task 1.
"""
from __future__ import annotations

import os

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
