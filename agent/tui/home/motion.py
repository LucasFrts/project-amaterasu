"""Pure animation-frame primitives for the Home screen.

Task 3 of `docs/superpowers/plans/2026-10-24-tui-home-screen.md`. Every
function here is a pure function of a time value `t` (plus, for
`motion_enabled`, the process environment) -- no Textual import, no timer,
no thread, no module-level mutable state. The Home screen is the only
caller that reads a real clock; this module just turns "how much time has
passed" into "what frame to show".

`motion_enabled` reuses `theme.colors_enabled`'s env predicate (NO_COLOR +
TERM=dumb) rather than re-reading `NO_COLOR` itself, and adds one more
disabling signal on top: `AMATERASU_TUI_REDUCED_MOTION`, honored only when
its value is non-empty (unlike `NO_COLOR`, whose mere presence -- even
empty -- disables color per the NO_COLOR convention; motion has no such
external convention to honor, so an explicit non-empty value is required).

When motion is disabled, every helper below returns its final/static
value -- never a mid-animation frame -- so a dumb terminal (or an operator
who asked for reduced motion) sees the finished state, not a frozen
partial one.
"""
from __future__ import annotations

from typing import Mapping

from amaterasu.agent.tui.liveness import GLYPHS
from amaterasu.agent.tui.theme import colors_enabled

# Number of steps in the dim<->bright breathing ramp `breathe()` indexes
# into. Four steps is enough to read as a pulse without being so fine-
# grained that adjacent frames are indistinguishable on a real terminal.
BREATHE_STEPS = 4

# The spinner's frame vocabulary IS `liveness.GLYPHS`'s glyph set -- the
# cockpit's existing, already-vetted-as-single-display-column glyphs
# (`roster.py`, `reasoning.py`, `health.py` all render these today). Reusing
# them here means the Home screen never introduces a second glyph
# vocabulary the operator has to learn. Snapshotting `.values()` into a
# tuple once at import time (not a fresh list per call) keeps this module
# free of any call-order-dependent state: the tuple's contents and order
# are fixed by `GLYPHS`'s own definition, never mutated after import.
_SPINNER_FRAMES: tuple[str, ...] = tuple(GLYPHS.values())


def motion_enabled(env: Mapping[str, str] | None = None) -> bool:
    """Whether animation should run at all.

    False under `TERM=dumb`, `NO_COLOR` (any value, via `colors_enabled`),
    or `AMATERASU_TUI_REDUCED_MOTION` set to any non-empty value. `env`
    defaults to the real process environment when omitted; tests pass a
    bare dict to pin a scenario.
    """
    import os

    active_env = env if env is not None else os.environ
    if not colors_enabled(active_env):
        return False
    if active_env.get("AMATERASU_TUI_REDUCED_MOTION"):
        return False
    return True


def breathe(t: float, *, period: float = 2.0) -> int:
    """A 0..BREATHE_STEPS-1 index into a dim/bright ramp for a "live run"
    pulse. Pure function of `t`: a triangle wave (dim -> bright -> dim)
    over `period` seconds, bounded for any `t` (including negative or huge)
    and for a degenerate `period` (<= 0, which falls back to the default
    rather than dividing by zero).

    Static (brightest frame) when `motion_enabled()` is False.
    """
    if not motion_enabled():
        return BREATHE_STEPS - 1
    if period <= 0:
        period = 2.0
    phase = (t % period) / period  # always in [0, 1), even for negative t
    triangle = 1.0 - abs(2.0 * phase - 1.0)  # 0..1, peak at phase == 0.5
    idx = int(triangle * (BREATHE_STEPS - 1) + 0.5)
    return max(0, min(BREATHE_STEPS - 1, idx))


def spinner_frame(t: float, *, fps: float = 6.0) -> str:
    """The spinner frame for time `t`, cycling through the cockpit's
    existing glyph vocabulary (`liveness.GLYPHS`) at `fps` frames/second.
    Bounded for any `t` (including negative or huge) and for a degenerate
    `fps` (<= 0, which falls back to the default).

    Static (the first/resting frame) when `motion_enabled()` is False.
    """
    if not motion_enabled():
        return _SPINNER_FRAMES[0]
    if fps <= 0:
        fps = 6.0
    idx = int(t * fps) % len(_SPINNER_FRAMES)
    return _SPINNER_FRAMES[idx]


def reveal_rows(n: int, t: float, *, stagger: float = 0.04) -> int:
    """How many of `n` rows are revealed at time `t`: monotonic in `t`,
    `0` at or before `t == 0`, and saturating at `n` once
    `t >= n * stagger`.

    `n` immediately (no staged reveal) when `motion_enabled()` is False,
    or when `n`/`stagger` are degenerate (`n <= 0` or `stagger <= 0`).
    """
    if n <= 0:
        return 0
    if not motion_enabled():
        return n
    if stagger <= 0:
        return n
    if t <= 0:
        return 0
    revealed = int(t / stagger)
    return max(0, min(n, revealed))
