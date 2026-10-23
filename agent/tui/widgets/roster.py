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
from textual.containers import VerticalScroll
from textual.css.query import NoMatches
from textual.reactive import reactive
from textual.widget import Widget
from textual.widgets import Static

from amaterasu.agent.tui import theme
from amaterasu.agent.tui.aggregate import RunState
from amaterasu.agent.tui.liveness import GLYPHS, EntityState, compute_status

# liveness.Status -> theme.STYLES role. Mirrors liveness.GLYPHS' key set
# exactly (see test_shell.py::test_roster_status_style_covers_every_liveness_status).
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
        # How many rendered rows don't fit the current viewport, per the
        # last `update()` -- 0 means nothing is clipped. Surfaced on screen
        # via `#roster-footer` so a truncated roster is never silently
        # truncated (G1's whole point: the operator must not have to guess
        # whether the roster is showing everything).
        self.truncated_count = 0

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="roster-scroll"):
            yield Static(id="roster-body")
        yield Static(id="roster-footer")

    def update(
        self, state: RunState, *, now: float | None = None, run_ended: bool = False
    ) -> None:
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
            # Compute every entity's status first, then sort stalled rows to
            # the top of the section (ties broken alphabetically). The
            # roster can't always show every row without scrolling (see the
            # footer below) -- when it can't, a stalled entity must still be
            # the one row the operator sees without pressing anything, never
            # the one that happened to scroll off because its id sorts late.
            rows = [(eid, *compute_status(entities[eid], now, run_ended=run_ended))
                    for eid in entities]
            rows.sort(key=lambda r: (0 if r[1] == "stalled" else 1, r[0]))
            for entity_id, status, ctx in rows:
                if status == "stalled":
                    stalled += 1
                glyph = GLYPHS[status]
                # No Python-side truncation of `label` here on purpose: a
                # host/agent id must never WRAP onto a second physical
                # line (a long hostname splitting mid-word, with its
                # "parado 102d"/"encerrado ..." context landing on the
                # line below, read like two separate roster rows) -- but
                # clipping it in the logical content this method builds
                # would make `render_text()`/`self.markup_text` lossy
                # (several tests, and the overlay body, read the full
                # un-clipped id off them). Both are solved instead at
                # render time by `#roster-body`/`#roster-overlay-body`'s
                # CSS (`text-wrap: nowrap; text-overflow: ellipsis;` in
                # cockpit.tcss) -- the same convention `#activity-list`
                # already uses -- which crops the actually-rendered line
                # to the real column width with a single "…", never a
                # wrap, while the full id stays intact in every string
                # this widget hands to a caller or a test.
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
        self._update_footer(len(markup_lines))

    @staticmethod
    def hidden_row_count(total_rows: int, viewport_height: int) -> int:
        """How many rows don't fit a viewport `viewport_height` rows tall.
        `0` (never negative) when everything fits, or the viewport's height
        isn't known yet (not yet laid out -- never claim a truncation that
        can't be measured)."""
        if not viewport_height:
            return 0
        return max(0, total_rows - viewport_height)

    def _update_footer(self, total_rows: int) -> None:
        # Visible truncation indicator (G1): a `VerticalScroll` grows a
        # native scrollbar on overflow, but that alone is easy to miss at a
        # glance -- this footer says explicitly, in text, "there is more",
        # so a clipped roster never silently reads as a complete one.
        try:
            scroll = self.query_one("#roster-scroll")
            footer = self.query_one("#roster-footer", Static)
        except NoMatches:
            return
        self.truncated_count = self.hidden_row_count(total_rows, scroll.size.height)
        footer.update(f"… +{self.truncated_count} linha(s) — role para ver"
                      if self.truncated_count else "")

    def render_text(self) -> str:
        return "\n".join(self._lines)
