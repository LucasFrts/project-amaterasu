"""Pure animation-frame primitives for the Home screen.

Task 3 of `docs/superpowers/plans/2026-10-24-tui-home-screen.md`. Every
function here is a pure function of a time value `t` and an (optional)
`env` mapping -- no Textual import, no timer, no thread, no module-level
mutable state. The Home screen is the only caller that reads a real clock;
this module just turns "how much time has passed" (plus "is motion
allowed in this environment") into "what frame to show".

`motion_enabled` reuses `theme.colors_enabled`'s env predicate (NO_COLOR +
TERM=dumb) rather than re-reading `NO_COLOR` itself, and adds one more
disabling signal on top: `AMATERASU_TUI_REDUCED_MOTION`, honored only when
its value is non-empty (unlike `NO_COLOR`, whose mere presence -- even
empty -- disables color per the NO_COLOR convention; motion has no such
external convention to honor, so an explicit non-empty value is required).

When motion is disabled, every helper below returns its final/static
value -- never a mid-animation frame -- so a dumb terminal (or an operator
who asked for reduced motion) sees the finished state, not a frozen
partial one. Every helper below also takes `env`, the same optional
mapping shape `theme.badge` uses: `env=None` (the default) reads the real
process environment, and a test (or the Home screen, which is handed its
own injected `env`) passes an explicit mapping to pin a scenario without
touching `os.environ`.
"""
from __future__ import annotations

import os
from typing import Mapping

from amaterasu.agent.tui.theme import colors_enabled

# Number of steps in the dim<->bright breathing ramp `breathe()` indexes
# into. Four steps is enough to read as a pulse without being so fine-
# grained that adjacent frames are indistinguishable on a real terminal.
BREATHE_STEPS = 4

# The spinner's own frame vocabulary -- deliberately NOT `liveness.GLYPHS`.
# GLYPHS is a *meaning-bearing* status map (active/thinking/starting/
# stalled/inactive); cycling a spinner through it would mean a perfectly
# healthy row flashes "■" (stalled) and "○" (inactive) for 2/5 of every
# cycle, and the motion-disabled static frame would always be "▶"
# (active) regardless of the row's real status. Either direction is the
# exact lie `liveness.py` exists to prevent (a dead run must never read as
# active; a live one must never flicker the stalled glyph). So the
# spinner gets a separate, semantically empty, ASCII-safe cycle that is
# disjoint from every status glyph -- see
# `test_spinner_frames_disjoint_from_status_glyphs` in
# `test_home_motion.py`, which pins that disjointness so a future glyph
# (or spinner) change can't silently re-collide the two vocabularies.
#
# Markup-inert, not just ASCII-safe: a frame is interpolated directly next
# to Rich markup tags by callers (e.g. `f"{spinner_frame(t)}[dim]{apex}
# [/dim]"`), with no separating space, so a frame containing a Rich markup
# control character would corrupt or crash that render. An earlier draft
# used "\\" (backslash) as one of the four frames -- Rich's own markup
# escape character -- which raises `rich.errors.MarkupError` one frame in
# four the instant it sits immediately before a tag (confirmed live:
# `Console.print(f"{frame}[bold]x[/bold]")`), and isn't fixable by escaping
# at the call site either: `rich.markup.escape("\\")` returns TWO
# characters, which would silently break the single-display-column
# invariant `test_spinner_frame_is_single_display_column` pins. So every
# frame here must avoid "\\", "[", and "]" -- pinned by
# `test_spinner_frames_are_markup_inert` in `test_home_motion.py`.
_SPINNER_FRAMES: tuple[str, ...] = ("-", "|", "/", "~")

# The resting frame shown when motion is disabled. Plain "-" reads as
# neutral/paused, never as any particular liveness status (contrast: an
# earlier draft returned GLYPHS["active"], which painted "▶" on a dead
# run under TERM=dumb).
_SPINNER_RESTING_FRAME = _SPINNER_FRAMES[0]


def motion_enabled(env: Mapping[str, str] | None = None) -> bool:
    """Whether animation should run at all.

    False under `TERM=dumb`, `NO_COLOR` (any value, via `colors_enabled`),
    or `AMATERASU_TUI_REDUCED_MOTION` set to any non-empty value. `env`
    defaults to the real process environment when omitted; tests (and the
    Home screen's own injected environment) pass a bare dict to pin a
    scenario without touching `os.environ`.
    """
    active_env = env if env is not None else os.environ
    if not colors_enabled(active_env):
        return False
    if active_env.get("AMATERASU_TUI_REDUCED_MOTION"):
        return False
    return True


def breathe(t: float, *, period: float = 2.0, env: Mapping[str, str] | None = None) -> int:
    """A 0..BREATHE_STEPS-1 index into a dim/bright ramp for a "live run"
    pulse. Pure function of `t` and `env`: a triangle wave (dim -> bright
    -> dim) over `period` seconds, bounded for any `t` (including negative
    or huge) and for a degenerate `period` (<= 0, which falls back to the
    default rather than dividing by zero).

    Static (brightest frame) when `motion_enabled(env)` is False. `env`
    defaults to the real process environment when omitted.
    """
    if not motion_enabled(env):
        return BREATHE_STEPS - 1
    if period <= 0:
        period = 2.0
    phase = (t % period) / period  # always in [0, 1), even for negative t
    triangle = 1.0 - abs(2.0 * phase - 1.0)  # 0..1, peak at phase == 0.5
    idx = int(triangle * (BREATHE_STEPS - 1) + 0.5)
    return max(0, min(BREATHE_STEPS - 1, idx))


def spinner_frame(t: float, *, fps: float = 6.0, env: Mapping[str, str] | None = None) -> str:
    """The spinner frame for time `t`, cycling through a dedicated,
    ASCII-safe, status-free frame set (`_SPINNER_FRAMES`) at `fps`
    frames/second. Bounded for any `t` (including negative or huge) and
    for a degenerate `fps` (<= 0, which falls back to the default).

    Static (a neutral resting frame, never a `liveness.GLYPHS` status
    glyph) when `motion_enabled(env)` is False. `env` defaults to the real
    process environment when omitted.
    """
    if not motion_enabled(env):
        return _SPINNER_RESTING_FRAME
    if fps <= 0:
        fps = 6.0
    idx = int(t * fps) % len(_SPINNER_FRAMES)
    return _SPINNER_FRAMES[idx]


def reveal_rows(
    n: int, t: float, *, stagger: float = 0.04, env: Mapping[str, str] | None = None
) -> int:
    """How many of `n` rows are revealed at time `t`: monotonic in `t`,
    `0` at or before `t == 0`, and saturating at `n` once
    `t >= n * stagger`.

    `n` immediately (no staged reveal) when `motion_enabled(env)` is
    False, or when `n`/`stagger` are degenerate (`n <= 0` or
    `stagger <= 0`). `env` defaults to the real process environment when
    omitted.
    """
    if n <= 0:
        return 0
    if not motion_enabled(env):
        return n
    if stagger <= 0:
        return n
    if t <= 0:
        return 0
    revealed = int(t / stagger)
    return max(0, min(n, revealed))
