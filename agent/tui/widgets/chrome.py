"""Chrome strip: phase progress, spinner, thinking line, alert banners.

Spec §4/§11, Task 7. Pure rendering over a `RunState` snapshot — no polling,
no file I/O. `render_phase_strip()` is exposed standalone (and truncates to
the widget's own width) so it stays testable without mounting a live app.

`_fmt_phase_strip` lives here now (moved out of `app.py`, which keeps only a
backward-compatible re-export for the pre-existing test that imports it from
there) — this is the "phase strip" the wiring checklist in CLAUDE.md points
at; see that checklist's item 5.
"""
from __future__ import annotations

from textual.app import ComposeResult
from textual.containers import Horizontal
from textual.css.query import NoMatches
from textual.widget import Widget
from textual.widgets import LoadingIndicator, Static

from amaterasu.agent import config
from amaterasu.agent.tui.aggregate import RunState


def _fmt_phase_strip(phases: list[str], current: str | None) -> str:
    """Render the phase strip, bracketing the current phase."""
    parts = []
    for p in phases:
        parts.append(f"[{p}]" if p == current else p)
    return "  ".join(parts) if parts else "(no phases)"


def _truncate(text: str, width: int) -> str:
    """Truncate `text` to at most `width` columns, marking the cut with an
    ellipsis. Never raises on a degenerate (<=0) width."""
    if width <= 0:
        return ""
    if len(text) <= width:
        return text
    if width == 1:
        return text[:1]
    return text[: width - 1] + "…"


class Chrome(Widget):
    """The run's always-visible status strip: phase progress + spinner +
    thinking line + error/alert banners. Never a navigable view."""

    def __init__(
        self,
        *,
        width: int = 80,
        name: str | None = None,
        id: str | None = None,
        classes: str | None = None,
    ) -> None:
        super().__init__(name=name, id=id, classes=classes)
        self.width_hint = width
        self._phase: str | None = None

    def compose(self) -> ComposeResult:
        with Horizontal(id="status-row"):
            yield Static(_fmt_phase_strip(config.PHASES, None), id="phase-strip")
            yield LoadingIndicator(id="spinner")
        yield Static("idle", id="thinking-banner")
        yield Static("", id="error-banner", classes="hidden")
        yield Static("", id="alert-banner", classes="hidden")

    def render_phase_strip(self) -> str:
        return _truncate(_fmt_phase_strip(config.PHASES, self._phase), self.width_hint)

    def update(self, state: RunState, *, running: bool, thinking: str) -> None:
        """Redraw from a `RunState` snapshot plus the two derived values the
        caller already computed (`running` drives the spinner, `thinking` is
        the one-line banner from `thinking.compose_thinking`)."""
        self._phase = state.phase or None
        try:
            self.query_one("#phase-strip", Static).update(self.render_phase_strip())
            self.query_one("#spinner", LoadingIndicator).display = running
            self.query_one("#thinking-banner", Static).update(thinking)
        except NoMatches:
            # Not mounted yet (e.g. a unit test constructing Chrome(width=N)
            # without compose()) — render_phase_strip() stays usable.
            pass
