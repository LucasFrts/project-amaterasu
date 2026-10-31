"""Tests for `agent/tui/home/motion.py` -- pure animation-frame primitives.

No Textual import, no timer, no thread: every function here is a pure
function of a time value `t` and an `env` mapping. See the Task 3 entry of
`docs/superpowers/plans/2026-10-24-tui-home-screen.md` for the contract.
"""
from __future__ import annotations

import pytest
from rich.cells import cell_len

from amaterasu.agent.tui.home import motion
from amaterasu.agent.tui.liveness import GLYPHS

_ENV_FLAGS = ["TERM", "NO_COLOR", "AMATERASU_TUI_REDUCED_MOTION"]


def _clear_motion_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in _ENV_FLAGS:
        monkeypatch.delenv(name, raising=False)


# --- motion_enabled ----------------------------------------------------


def test_motion_enabled_true_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_motion_env(monkeypatch)
    assert motion.motion_enabled() is True


def test_motion_enabled_false_under_term_dumb(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_motion_env(monkeypatch)
    monkeypatch.setenv("TERM", "dumb")
    assert motion.motion_enabled() is False


def test_motion_enabled_false_under_no_color(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_motion_env(monkeypatch)
    monkeypatch.setenv("NO_COLOR", "1")
    assert motion.motion_enabled() is False


def test_motion_enabled_false_under_reduced_motion(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_motion_env(monkeypatch)
    monkeypatch.setenv("AMATERASU_TUI_REDUCED_MOTION", "1")
    assert motion.motion_enabled() is False


def test_motion_enabled_honors_explicit_env_mapping() -> None:
    assert motion.motion_enabled({"TERM": "dumb"}) is False
    assert motion.motion_enabled({}) is True


# --- spinner_frame ---------------------------------------------------------


def test_spinner_frames_disjoint_from_status_glyphs() -> None:
    # The spinner must never alias a `liveness.GLYPHS` status glyph in
    # either direction: an animated frame reading as "stalled"/"inactive"
    # on a healthy row, or the static frame reading as "active" on a dead
    # one. Pinning this disjointness means a future edit that re-couples
    # the spinner to GLYPHS (as a prior draft did) goes red here.
    spinner_vocab = set(motion._SPINNER_FRAMES) | {motion._SPINNER_RESTING_FRAME}
    assert spinner_vocab.isdisjoint(set(GLYPHS.values()))


def test_spinner_frames_are_markup_inert() -> None:
    # A frame is interpolated directly next to Rich markup tags by callers
    # (e.g. `f"{spinner_frame(t)}[dim]{apex}[/dim]"`, no separating space),
    # so any frame (or the resting frame) containing a Rich markup control
    # character crashes that render with `rich.errors.MarkupError` --
    # intermittently, once every few frames, since only some cycle
    # positions sit next to a tag. Without this test, a frame set like
    # `("-", "\\", "|", "/")` (a prior draft) passes every other test in
    # this file (it IS disjoint from GLYPHS, IS single-display-column, DOES
    # cycle) while still crashing the Home screen's render loop, because
    # none of those tests render the frame next to a markup tag the way the
    # real row renderer does. Escaping is not an escape hatch here either:
    # `rich.markup.escape("\\")` returns two characters, which would break
    # the single-display-column invariant instead.
    markup_significant = {"\\", "[", "]"}
    spinner_vocab = set(motion._SPINNER_FRAMES) | {motion._SPINNER_RESTING_FRAME}
    assert spinner_vocab.isdisjoint(markup_significant)

    from rich.console import Console
    from rich.text import Text

    console = Console(file=__import__("io").StringIO(), width=40)
    for frame in spinner_vocab:
        # Must not raise MarkupError when sitting directly against a tag.
        rendered = Text.from_markup(f"{frame}[bold]x[/bold]")
        assert rendered.plain == f"{frame}x"
        console.print(f"{frame}[bold]x[/bold]")


def test_spinner_frame_cycles_through_its_own_vocabulary(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_motion_env(monkeypatch)
    frames = {motion.spinner_frame(t) for t in [i / 6.0 for i in range(0, 60)]}
    assert frames <= set(motion._SPINNER_FRAMES)
    assert len(frames) == len(motion._SPINNER_FRAMES)


def test_spinner_frame_is_single_display_column(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_motion_env(monkeypatch)
    for t in [i / 6.0 for i in range(0, 12)]:
        frame = motion.spinner_frame(t)
        # Display width, not codepoint count: a wide/emoji glyph can be
        # len() == 1 while still occupying two terminal columns
        # (cell_len("🔥") == 2), which would shift the row layout.
        assert cell_len(frame) == 1
        assert len(frame) == 1


def test_spinner_frame_bounded_for_negative_and_huge_t(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_motion_env(monkeypatch)
    for t in [-5.0, 0.0, 1e9]:
        frame = motion.spinner_frame(t)
        assert frame in set(motion._SPINNER_FRAMES)


def test_spinner_frame_bounded_for_nonpositive_fps(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_motion_env(monkeypatch)
    for fps in [0.0, -3.0]:
        frame = motion.spinner_frame(1.0, fps=fps)
        assert frame in set(motion._SPINNER_FRAMES)


def test_spinner_frame_static_when_motion_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_motion_env(monkeypatch)
    monkeypatch.setenv("NO_COLOR", "1")
    # Pin the literal resting frame, not just "agrees across t".
    for t in [0.0, 1.0, 5.0, 100.0]:
        assert motion.spinner_frame(t) == motion._SPINNER_RESTING_FRAME


def test_spinner_frame_honors_injected_env_without_touching_os_environ(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _clear_motion_env(monkeypatch)
    animated = {motion.spinner_frame(t) for t in [i / 6.0 for i in range(0, 12)]}
    assert len(animated) > 1  # real env: genuinely animates
    for t in [0.0, 1.0, 5.0, 100.0]:
        assert motion.spinner_frame(t, env={"TERM": "dumb"}) == motion._SPINNER_RESTING_FRAME


# --- purity / no module-level mutable state --------------------------------


def test_functions_are_pure_across_interleaved_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_motion_env(monkeypatch)
    first_spinner = motion.spinner_frame(0.5)

    # Interleave calls with different `t` values.
    motion.spinner_frame(99.0)
    motion.spinner_frame(-1.0)

    assert motion.spinner_frame(0.5) == first_spinner


def test_functions_are_pure_across_interleaved_envs() -> None:
    # Same (t) under two different injected envs must not leak state
    # between calls -- i.e. `env` really is a per-call argument, not
    # something that mutates shared state the next call reads back.
    first = motion.spinner_frame(0.5, env={})
    motion.spinner_frame(0.5, env={"TERM": "dumb"})
    second = motion.spinner_frame(0.5, env={})
    assert first == second


# --- the "static value under reduced motion" sweep described in Step 1 ----


@pytest.mark.parametrize(
    "env_name,env_value",
    [
        ("TERM", "dumb"),
        ("NO_COLOR", "1"),
        ("AMATERASU_TUI_REDUCED_MOTION", "1"),
    ],
)
def test_each_disabling_flag_forces_every_helper_static(
    monkeypatch: pytest.MonkeyPatch, env_name: str, env_value: str
) -> None:
    _clear_motion_env(monkeypatch)
    monkeypatch.setenv(env_name, env_value)

    assert motion.motion_enabled() is False

    # spinner_frame: the literal resting frame, regardless of t.
    for t in [0.0, 1.3, 50.0]:
        assert motion.spinner_frame(t) == motion._SPINNER_RESTING_FRAME


@pytest.mark.parametrize(
    "env_name,env_value",
    [
        ("TERM", "dumb"),
        ("NO_COLOR", "1"),
        ("AMATERASU_TUI_REDUCED_MOTION", "1"),
    ],
)
def test_each_disabling_flag_forces_every_helper_static_via_injected_env(
    monkeypatch: pytest.MonkeyPatch, env_name: str, env_value: str
) -> None:
    # Same sweep as above, but through an explicitly injected `env` while
    # the real `os.environ` stays clean -- the shape `HomeApp(env=...)`
    # actually uses.
    _clear_motion_env(monkeypatch)
    injected = {env_name: env_value}

    assert motion.motion_enabled(injected) is False

    for t in [0.0, 1.3, 50.0]:
        assert motion.spinner_frame(t, env=injected) == motion._SPINNER_RESTING_FRAME
