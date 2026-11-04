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

WIRED into both MCP registries (Stage 5 D9/F15, 2026-10-31 round 2): the
cwd premise named above was settled by binary-string analysis of the
installed `claude` CLI itself (the log lines "stdio MCP server(s) spawned
in the launch directory" / "re-dialled under the new project root after
set_cwd" -- a project `.mcp.json`'s stdio servers spawn with cwd = the repo
root), and `McpBridge`/`McpStdioSession` now give the DeepSeek-bridge path
that same cwd (`agent/deepseek/tests/test_mcp_bridge_spawn_cwd.py`), so a
single relative-path registry entry (`agent/mcp/launch.py`) resolves
identically under either launcher. Both registries now point every
amaterasu-importing python server at this file, with no `env` block and
no `${AMATERASU_IMPORT_ROOT}` token anywhere -- see
`agent/tests/test_mcp_registry_launch_wiring.py` and the 2026-10-31 round-2
note in docs/superpowers/plans/2026-10-24-mcp-import-rooting.md for the
full premise + the (now moot) hackerone case (it imports no amaterasu
code at all, so it needs neither this shim nor any token -- just the bare
repo-relative script path).
"""
from __future__ import annotations

import runpy
import sys
from pathlib import Path


def import_root() -> Path:
    """Same derivation as `amaterasu.agent.mcp.rooting.import_root()`, kept
    independent (not imported) because `amaterasu` is not yet on `sys.path`
    at the point this file is executed as a script.

    Self-validates the same way `rooting.import_root()` does (Stage 5 D9
    item 3): a checkout cloned under any name other than `amaterasu` yields
    a root under which `import amaterasu` cannot resolve. Without this
    check that surfaced only as an opaque `ModuleNotFoundError` from
    `runpy`, with no hint why -- the duplicated check here names the bad
    directory the same way `rooting.py`'s does."""
    root = Path(__file__).resolve().parents[3]
    if not (root / "amaterasu" / "agent" / "mcp" / "launch.py").exists():
        checkout = Path(__file__).resolve().parents[2]
        raise RuntimeError(
            f"amaterasu import root computed as {root}, but "
            f"{root / 'amaterasu' / 'agent' / 'mcp' / 'launch.py'} does not "
            f"exist -- the checkout directory ({checkout}) is not named "
            f"'amaterasu'. CLAUDE.md's \"CRITICAL: Package Rooting\" section "
            f"requires the checkout dir be named exactly 'amaterasu' (clone "
            f"with `git clone <url> amaterasu` if needed)."
        )
    return root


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
