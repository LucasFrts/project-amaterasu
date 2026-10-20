"""Entry point: `python3 -m amaterasu.agent.tui <apex>`.

Resolves `<apex>` against `config.TARGETS_DIR` and attaches the cockpit to
that run. Run from the PARENT of this repo checkout (the import root) — see
CLAUDE.md "Package Rooting".
"""
from __future__ import annotations

import sys

from amaterasu.agent import config


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print("usage: python3 -m amaterasu.agent.tui <apex>")
        return 1

    apex = argv[0]
    apex_dir = config.TARGETS_DIR / apex
    if not apex_dir.is_dir():
        print(f"no run found for {apex} (looked in {apex_dir})")
        return 1

    from amaterasu.agent.tui.app import CockpitApp

    app = CockpitApp(apex)
    app.run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
