"""Compute and export the amaterasu import root — relatively, never via cwd,
an env var, or a hardcoded path.

This repo IS the `amaterasu` package; its PARENT directory must be on
`sys.path` for `import amaterasu` to resolve (CLAUDE.md "Package Rooting").
Every python MCP server is spawned as `python3 -m amaterasu....` by a parent
process whose cwd Claude Code (or the DeepSeek bridge) controls, not us — so
the root is derived solely from this file's own location on disk.

Kept dependency-free (stdlib only): this module is imported by spawn paths
that run before anything else is wired.
"""
from __future__ import annotations

import os
from pathlib import Path


def import_root() -> Path:
    """The directory that must be on `sys.path` for `import amaterasu` to work.

    This file lives at `<root>/amaterasu/agent/mcp/rooting.py`, so `<root>` is
    `parents[3]` of its resolved path. Derived only from `__file__` — no cwd,
    no env, no hardcoded path.

    Finish task 4 (redesign-mcproot.md): self-validates before returning.
    `parents[3]` used to be returned UNCHECKED -- a checkout cloned under any
    name other than `amaterasu` (CLAUDE.md's own "CRITICAL: Package Rooting"
    section requires that exact name) yields a root under which
    `import amaterasu` cannot resolve, diagnosable before this fix only as
    five opaque CONNECTION_CLOSEDs with no hint why. Catches it right here,
    with a message naming the bad directory and the expected layout.
    """
    root = Path(__file__).resolve().parents[3]
    if not (root / "amaterasu" / "agent" / "mcp" / "rooting.py").exists():
        checkout = Path(__file__).resolve().parents[2]
        raise RuntimeError(
            f"amaterasu import root computed as {root}, but "
            f"{root / 'amaterasu' / 'agent' / 'mcp' / 'rooting.py'} does not "
            f"exist -- the checkout directory ({checkout}) is not named "
            f"'amaterasu'. CLAUDE.md's \"CRITICAL: Package Rooting\" section "
            f"requires the checkout dir be named exactly 'amaterasu' (clone "
            f"with `git clone <url> amaterasu` if needed)."
        )
    return root


def ensure_import_root_env(environ) -> dict:
    """Return a NEW dict: `environ` plus the import root wired onto
    `AMATERASU_IMPORT_ROOT` and the front of `PYTHONPATH`.

    Idempotent — applying it to its own output yields the same dict, and the
    input mapping is never mutated.
    """
    root = str(import_root())
    result = dict(environ)
    result["AMATERASU_IMPORT_ROOT"] = root

    existing = result.get("PYTHONPATH", "")
    entries = existing.split(os.pathsep) if existing else []
    if entries and entries[0] == root:
        pass  # already first — idempotent, no duplicate
    else:
        entries = [root] + [e for e in entries if e != root]
    result["PYTHONPATH"] = os.pathsep.join(entries)

    return result
