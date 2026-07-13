"""Black-box wall: guarantee the Juice Shop source clone is never reachable from
the hunt agent's scope dir or working dir. The agent must work from live HTTP only."""
from __future__ import annotations

from pathlib import Path


class BlackBoxViolation(Exception):
    pass


def _is_within(child: Path, parent: Path) -> bool:
    child, parent = child.resolve(), parent.resolve()
    return child == parent or parent in child.parents


def assert_blackbox(*, agent_workdir, scope_dir, source_clone) -> None:
    src = Path(source_clone)
    for label, base in (("agent_workdir", agent_workdir), ("scope_dir", scope_dir)):
        if _is_within(src, Path(base)):
            raise BlackBoxViolation(
                f"Juice Shop source {src} is inside {label} {base} — the hunt agent "
                f"could read the source. Move the clone outside agent-visible paths."
            )
