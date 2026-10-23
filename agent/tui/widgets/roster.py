"""Permanently visible roster of hosts + agents with computed liveness.

Spec §4 (G1), Task 7. The whole point of this widget: a stalled agent must
be visible without the operator pressing anything — so it is mounted beside
the content views (`#main-split` in `cockpit.tcss`), never behind a view
switch. Pure rendering over a `RunState` snapshot; `liveness.compute_status`
does the actual stalled/active/... judgment, this widget only lays it out.
"""
from __future__ import annotations

import time

from rich.markup import escape as _escape_markup
from textual.app import ComposeResult
from textual.css.query import NoMatches
from textual.reactive import reactive
from textual.widget import Widget
from textual.widgets import Static

from amaterasu.agent.tui import theme
from amaterasu.agent.tui.aggregate import RunState
from amaterasu.agent.tui.liveness import GLYPHS, EntityState, compute_status

# liveness.Status -> theme.STYLES role. Mirrors liveness.GLYPHS' key set
# exactly (see test_roster_status_style_covers_every_liveness_status).
_STYLE_FOR_STATUS = {
    "active": "agent_active",
    "thinking": "agent_thinking",
    "starting": "agent_starting",
    "stalled": "agent_stalled",
    "inactive": "agent_inactive",
}


class Roster(Widget):
    """Host + agent roster. `update(state)` redraws it from a `RunState`;
    `selected_host`/`selected_agent` track which row (if any) the operator
    has focused, so a future detail panel can key off them without
    re-deriving selection from scratch."""

    selected_host: reactive[str | None] = reactive(None)
    selected_agent: reactive[str | None] = reactive(None)

    def __init__(
        self,
        *,
        name: str | None = None,
        id: str | None = None,
        classes: str | None = None,
    ) -> None:
        super().__init__(name=name, id=id, classes=classes)
        self._lines: list[str] = []
        self.markup_text = ""
        self.stalled_count = 0

    def compose(self) -> ComposeResult:
        yield Static(id="roster-body")

    def update(self, state: RunState, *, now: float | None = None) -> None:
        now = time.time() if now is None else now
        # `markup_lines` is Textual markup (`[$token]...[/]`) for the
        # mounted Static -- Textual's own markup parser resolves `$token`
        # CSS variables when given a markup STRING (what `Static.update()`
        # is fed here), unlike a prebuilt `rich.Text` with a raw `$token`
        # style string, which Rich's plain `Style.parse()` rejects outright
        # ("'$error' is not a valid color"). `theme.badge()` is still the
        # single place the style/NO_COLOR decision is made; `plain_lines`
        # mirrors the same content as plain strings for `render_text()`,
        # the test seam that never needs a running app.
        markup_lines: list[str] = []
        plain_lines: list[str] = []
        stalled = 0

        def _section(title: str, entities: dict[str, EntityState]) -> None:
            nonlocal stalled
            markup_lines.append(title)
            plain_lines.append(title)
            if not entities:
                markup_lines.append("  (nenhum)")
                plain_lines.append("  (nenhum)")
                return
            for entity_id in sorted(entities):
                status, ctx = compute_status(entities[entity_id], now)
                if status == "stalled":
                    stalled += 1
                glyph = GLYPHS[status]
                label = f"{entity_id} {ctx}".strip()
                badge = theme.badge(_STYLE_FOR_STATUS[status], glyph, label)
                plain_lines.append(f"  {badge.plain}")
                escaped = _escape_markup(badge.plain)
                markup_lines.append(
                    f"  [{badge.style}]{escaped}[/]" if badge.style else f"  {escaped}")

        _section("HOSTS", state.hosts)
        markup_lines.append("")
        plain_lines.append("")
        _section("AGENTS", state.agents)

        self._lines = plain_lines
        self.markup_text = "\n".join(markup_lines)
        self.stalled_count = stalled
        try:
            self.query_one("#roster-body", Static).update(self.markup_text)
        except NoMatches:
            pass

    def render_text(self) -> str:
        return "\n".join(self._lines)
