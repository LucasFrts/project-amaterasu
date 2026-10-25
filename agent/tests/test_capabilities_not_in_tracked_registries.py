"""Task 11 (whole-branch review, critical) — no TRACKED MCP registry may
carry a `capabilities` server entry.

Why: rooting the two tracked registries (`.mcp.json`,
`agent/mcp/amaterasu-mcp.json`) brings the `capabilities` server to life in
INTERACTIVE Claude Code sessions for the first time -- before this branch it
was `CONNECTION_CLOSED` (the very `ModuleNotFoundError` this plan fixes).
`agent/capabilities.py`'s `invoke_capability(cap_id, target, in_scope, args)`
takes the caller's own `in_scope` list and `confirm` flag straight from the
model -- `invoke_capability`'s arsenal_tool branch takes `in_scope` and
`confirm` from the caller, so exposing it to a model bypasses `EXPOSED`, the
arg policy and the scope gate. It reaches every `arsenal/tools.yaml` entry,
including the five CLAUDE.md-documented human-only tools (`fuxploider`,
`multipart-mutator`, `h1-race`, `zero-day-fuzzer`, `msfconsole`), plus the
`full_hunt` pipeline -- with no `DEFAULT_ALLOWED` gate on the interactive
path (that gate only exists on the DeepSeek bridge path).

This test enumerates EVERY tracked file (`git ls-files -z`, not a hardcoded
pair of paths -- a third copy of the registry is exactly how this would come
back), parses whatever is valid JSON, and for every file shaped like an MCP
registry (top-level `mcpServers` dict) asserts it carries no `capabilities`
key. Skips cleanly (never fails) when git is unavailable or this isn't a real
checkout -- same convention as
`test_mcp_registry_rooting.py::test_mcp_json_registries_do_not_bake_an_absolute_pythonpath`."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest


def _git_available(repo_root: Path) -> bool:
    try:
        probe = subprocess.run(
            ["git", "rev-parse", "--is-inside-work-tree"],
            cwd=repo_root, capture_output=True, text=True,
        )
    except OSError:
        return False
    return probe.returncode == 0 and probe.stdout.strip() == "true"


def test_no_tracked_mcp_registry_carries_a_capabilities_server():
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
        if "capabilities" in servers:
            offenders.append(rel)

    assert not offenders, (
        "tracked MCP registry file(s) carry a 'capabilities' server entry -- "
        "invoke_capability's arsenal_tool branch takes in_scope and confirm "
        "from the caller, so exposing it to a model bypasses EXPOSED, the "
        "arg policy and the scope gate. Keep it operator-only via an "
        "untracked --mcp-config registry, never in a tracked one: "
        f"{offenders!r}"
    )
