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


# --- breathe -------------------------------------------------------------


def test_breathe_bounded_for_normal_t(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_motion_env(monkeypatch)
    for t in [0.0, 0.3, 1.0, 1.7, 2.0, 50.5]:
        idx = motion.breathe(t)
        assert isinstance(idx, int)
        assert 0 <= idx < motion.BREATHE_STEPS


def test_breathe_bounded_at_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_motion_env(monkeypatch)
    idx = motion.breathe(0.0)
    assert 0 <= idx < motion.BREATHE_STEPS


def test_breathe_bounded_for_huge_t(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_motion_env(monkeypatch)
    idx = motion.breathe(1e9)
    assert 0 <= idx < motion.BREATHE_STEPS


def test_breathe_bounded_for_negative_t(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_motion_env(monkeypatch)
    idx = motion.breathe(-37.5)
    assert 0 <= idx < motion.BREATHE_STEPS


def test_breathe_bounded_for_nonpositive_period(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_motion_env(monkeypatch)
    for period in [0.0, -1.0, -0.001]:
        idx = motion.breathe(5.0, period=period)
        assert 0 <= idx < motion.BREATHE_STEPS


def test_breathe_periodic(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_motion_env(monkeypatch)
    period = 2.0
    for t in [0.1, 0.9, 1.5]:
        assert motion.breathe(t, period=period) == motion.breathe(t + period, period=period)


def test_breathe_static_when_motion_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_motion_env(monkeypatch)
    monkeypatch.setenv("AMATERASU_TUI_REDUCED_MOTION", "1")
    # Pin the literal final value, not just "agrees across t" -- a
    # regression that made the disabled branch return any OTHER fixed
    # step (e.g. the dimmest one) would still pass a same-as-itself
    # comparison but must fail this.
    for t in [0.0, 1.0, 3.0, 100.0]:
        assert motion.breathe(t) == motion.BREATHE_STEPS - 1


def test_breathe_honors_injected_env_without_touching_os_environ(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Real environment is clean (motion enabled); an explicit injected
    # `env` saying TERM=dumb must still force the static value -- this is
    # the exact seam the Home screen's injected `env` relies on.
    _clear_motion_env(monkeypatch)
    animated = {motion.breathe(t) for t in [0.0, 0.5, 1.0, 1.5]}
    assert len(animated) > 1  # real env: genuinely animates across t
    for t in [0.0, 1.0, 3.0, 100.0]:
        assert motion.breathe(t, env={"TERM": "dumb"}) == motion.BREATHE_STEPS - 1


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


# --- reveal_rows -------------------------------------------------------------


def test_reveal_rows_monotonic(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_motion_env(monkeypatch)
    n = 10
    stagger = 0.04
    ts = [i * 0.01 for i in range(0, 60)]
    values = [motion.reveal_rows(n, t, stagger=stagger) for t in ts]
    assert values == sorted(values)


def test_reveal_rows_saturates_at_n(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_motion_env(monkeypatch)
    n = 7
    stagger = 0.04
    assert motion.reveal_rows(n, n * stagger, stagger=stagger) == n
    assert motion.reveal_rows(n, n * stagger + 10.0, stagger=stagger) == n


def test_reveal_rows_zero_at_t_zero(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_motion_env(monkeypatch)
    assert motion.reveal_rows(10, 0.0) == 0


def test_reveal_rows_never_negative_or_over_n(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_motion_env(monkeypatch)
    for t in [-5.0, 0.0, 0.02, 1.0, 1e6]:
        value = motion.reveal_rows(5, t)
        assert 0 <= value <= 5


def test_reveal_rows_is_n_immediately_when_motion_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_motion_env(monkeypatch)
    monkeypatch.setenv("TERM", "dumb")
    assert motion.reveal_rows(10, 0.0) == 10
    assert motion.reveal_rows(10, 1000.0) == 10


def test_reveal_rows_honors_injected_env_without_touching_os_environ(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The exact scenario Task 4 declares: with the real environment
    # clean (motion enabled), an injected `env={'TERM': 'dumb'}` must
    # still force the full static reveal at `t == 0.0` -- this is
    # unimplementable against the pre-fix signature (no `env` param), so
    # this test fails without the fix.
    _clear_motion_env(monkeypatch)
    assert motion.reveal_rows(10, 0.0) == 0  # real env: staged, not immediate
    assert motion.reveal_rows(10, 0.0, env={"TERM": "dumb"}) == 10
    assert motion.reveal_rows(10, 1000.0, env={"TERM": "dumb"}) == 10


# --- purity / no module-level mutable state --------------------------------


def test_functions_are_pure_across_interleaved_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    _clear_motion_env(monkeypatch)
    first_breathe = motion.breathe(0.5)
    first_spinner = motion.spinner_frame(0.5)
    first_reveal = motion.reveal_rows(10, 0.5)

    # Interleave calls with different `t` values.
    motion.breathe(99.0)
    motion.spinner_frame(99.0)
    motion.reveal_rows(10, 99.0)
    motion.breathe(-1.0)
    motion.spinner_frame(-1.0)
    motion.reveal_rows(10, -1.0)

    assert motion.breathe(0.5) == first_breathe
    assert motion.spinner_frame(0.5) == first_spinner
    assert motion.reveal_rows(10, 0.5) == first_reveal


def test_functions_are_pure_across_interleaved_envs() -> None:
    # Same (t) under two different injected envs must not leak state
    # between calls -- i.e. `env` really is a per-call argument, not
    # something that mutates shared state the next call reads back.
    first = (
        motion.breathe(0.5, env={}),
        motion.spinner_frame(0.5, env={}),
        motion.reveal_rows(10, 0.5, env={}),
    )
    motion.breathe(0.5, env={"TERM": "dumb"})
    motion.spinner_frame(0.5, env={"TERM": "dumb"})
    motion.reveal_rows(10, 0.5, env={"TERM": "dumb"})
    second = (
        motion.breathe(0.5, env={}),
        motion.spinner_frame(0.5, env={}),
        motion.reveal_rows(10, 0.5, env={}),
    )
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

    # breathe: the literal final step, regardless of t.
    for t in [0.0, 1.3, 50.0]:
        assert motion.breathe(t) == motion.BREATHE_STEPS - 1

    # spinner_frame: the literal resting frame, regardless of t.
    for t in [0.0, 1.3, 50.0]:
        assert motion.spinner_frame(t) == motion._SPINNER_RESTING_FRAME

    # reveal_rows: fully revealed immediately, regardless of t.
    assert motion.reveal_rows(6, 0.0) == 6
    assert motion.reveal_rows(6, 50.0) == 6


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
    # actually uses. Fails outright against the pre-fix API (no `env`
    # parameter on any of the three helpers).
    _clear_motion_env(monkeypatch)
    injected = {env_name: env_value}

    assert motion.motion_enabled(injected) is False

    for t in [0.0, 1.3, 50.0]:
        assert motion.breathe(t, env=injected) == motion.BREATHE_STEPS - 1

    for t in [0.0, 1.3, 50.0]:
        assert motion.spinner_frame(t, env=injected) == motion._SPINNER_RESTING_FRAME

    assert motion.reveal_rows(6, 0.0, env=injected) == 6
    assert motion.reveal_rows(6, 50.0, env=injected) == 6
