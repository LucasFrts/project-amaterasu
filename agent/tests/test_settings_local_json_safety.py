"""Task 7 round 1 (findings 1, 2, 3, 4): `.claude/settings.local.json` is a
per-machine operator file (permissions allow/deny, enabledMcpjsonServers) that
must never be silently clobbered by install.sh, and must never land un-ignored
at the repo root where a stray `git add -A` could commit it (the hazard Task 7
exists to remove in the first place -- just moved from .mcp.json to this file).
"""
import subprocess
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[2]
_INSTALL_SH = _REPO_ROOT / "install.sh"


def _git_available(repo_root: Path) -> bool:
    try:
        probe = subprocess.run(
            ["git", "rev-parse", "--is-inside-work-tree"],
            cwd=repo_root, capture_output=True, text=True,
        )
    except OSError:
        return False
    return probe.returncode == 0 and probe.stdout.strip() == "true"


def test_install_sh_does_not_write_settings_local_json():
    """Findings 1/3/4: install.sh's prior settings.local.json writer fell back
    to `data = {}` on ANY read/parse failure and then unconditionally
    overwrote the file, silently discarding an operator's permissions
    allow/deny rules while printing success. The fix removes the write
    entirely (proven live to be ineffective at its own stated purpose --
    see install.sh's own comment). This fails red if a `write_text(...)`
    onto settings.local.json (destructive, non-atomic) is ever reintroduced."""
    text = _INSTALL_SH.read_text(encoding="utf-8")
    assert "settings_path.write_text" not in text
    assert ".claude\" / \"settings.local.json\"" not in text


def test_install_sh_no_longer_needs_the_export_step():
    """Stage 5 D9/F15 supersedes this test's old premise: the write is gone
    AND the guidance is gone too, deliberately -- the registries route
    through `agent/mcp/launch.py` now (self-rooting from its own file
    location), so there is nothing left for install.sh to tell the
    operator to export. Fails red if the stale export instruction
    reappears (that would mean the launch.py wiring regressed)."""
    text = _INSTALL_SH.read_text(encoding="utf-8")
    assert "export AMATERASU_IMPORT_ROOT=" not in text


def test_settings_local_json_is_gitignored_by_the_repo_itself():
    """Finding 2: `git check-ignore -v` on this operator's machine reported
    the matching rule as the operator's PERSONAL global git ignore
    (~/.config/git/ignore), not this repo's own .gitignore (0 matches for
    'claude|settings' before this fix). On any clone without that personal
    global rule, an un-ignored settings.local.json at the repo root is the
    exact per-machine-absolute-path hazard Task 7 exists to remove, in a repo
    with recorded `git add -A` subagent stray-commit sweeps. This asserts the
    REPO's .gitignore itself is the matching source, not just that the path
    is ignored by *some* ignore file."""
    if not _git_available(_REPO_ROOT):
        pytest.skip("not a git checkout")
    target = _REPO_ROOT / ".claude" / "settings.local.json"
    out = subprocess.run(
        ["git", "check-ignore", "-v", str(target)],
        cwd=_REPO_ROOT, capture_output=True, text=True,
    )
    assert out.returncode == 0, (
        f".claude/settings.local.json must be gitignored: {out.stdout!r} {out.stderr!r}"
    )
    matched_file = out.stdout.split(":", 1)[0]
    assert str(_REPO_ROOT / ".gitignore") == matched_file or matched_file == ".gitignore", (
        f"settings.local.json must be ignored by THIS repo's own .gitignore, "
        f"not an operator's personal global ignore config: matched {matched_file!r}"
    )
