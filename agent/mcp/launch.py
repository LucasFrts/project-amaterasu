"""Self-rooting launcher shim for a python MCP server module.

Finish task 2 (docs/superpowers/plans/2026-10-24-mcp-import-rooting.md's
"Implementer note, 2026-10-31", redesign-mcproot.md's Finish task 2): the
interactive Claude Code path has no mechanism that performs
`export AMATERASU_IMPORT_ROOT=...` for the operator -- `install.sh` only
prints the command (see its own comment at the time of writing). This shim
removes the need for that export (and for any `${AMATERASU_IMPORT_ROOT}`
token) by deriving the import root straight from ITS OWN file location --
identical in shape to `rooting.import_root()` -- then running the target
module as `__main__` with that root already on `sys.path`.

Deliberately dependency-free (stdlib only, no `from amaterasu...` import):
this file runs BEFORE `amaterasu` is importable, so it cannot import
`rooting.py` without already having done the work `rooting.py` does. The
one-line `parents[3]` derivation is intentionally duplicated here, at the
same file depth (`<root>/amaterasu/agent/mcp/launch.py`) as
`rooting.py` (`<root>/amaterasu/agent/mcp/rooting.py`).

Usage: `python3 launch.py <dotted.module.path> [-- module args...]`
e.g.:  `python3 agent/mcp/launch.py amaterasu.rag.mcp_server`

NOT YET wired into either MCP registry -- see the implementer note above
for why the registry-rewiring half of this task is deferred, pending a live
`claude mcp list` check this session could not complete.
"""
from __future__ import annotations

import runpy
import sys
from pathlib import Path


def import_root() -> Path:
    """Same derivation as `amaterasu.agent.mcp.rooting.import_root()`, kept
    independent (not imported) because `amaterasu` is not yet on `sys.path`
    at the point this file is executed as a script."""
    return Path(__file__).resolve().parents[3]


def main(argv: list[str]) -> int:
    if not argv:
        print("usage: launch.py <dotted.module.path>", file=sys.stderr)
        return 2
    root = str(import_root())
    if root not in sys.path:
        sys.path.insert(0, root)
    module, *rest = argv
    # Make the target module's own `sys.argv` look like it was invoked
    # directly (`python3 -m <module> <rest...>`), not via this shim.
    sys.argv = [module] + rest
    runpy.run_module(module, run_name="__main__")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
