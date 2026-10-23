"""Fixed three-zone status bar: left (health/phase), center (message/alert),
right (key hints).

Spec §4/§11, Task 7. The three-zone contract is enforced here, not left to
callers: `left` and `right` are load-bearing (health state, key hints) and
are never truncated; `center` is the one zone allowed to lose content on a
narrow terminal, and it is cut, never the hints — an operator who can't see
what's happening at least still sees how to act.
"""
from __future__ import annotations

from textual.app import ComposeResult
from textual.css.query import NoMatches
from textual.widget import Widget
from textual.widgets import Static

_SEP = "  "


def _truncate_center(left: str, center: str, right: str, width: int) -> str:
    seps = 0
    if left and center:
        seps += len(_SEP)
    if (left or center) and right:
        seps += len(_SEP)
    budget = max(0, width - len(left) - len(right) - seps)
    if len(center) > budget:
        if budget <= 0:
            center = ""
        elif budget == 1:
            center = center[:1]
        else:
            center = center[: budget - 1] + "…"
    parts = [p for p in (left, center, right) if p]
    return _SEP.join(parts)


class StatusBar(Widget):
    """The three fixed zones, rendered as one line. `update()` takes the
    zones by keyword so a caller can never accidentally swap them."""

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
        self._left = self._center = self._right = ""

    def compose(self) -> ComposeResult:
        yield Static(id="statusbar-body")

    def update(self, *, left: str = "", center: str = "", right: str = "") -> None:
        self._left, self._center, self._right = left, center, right
        try:
            self.query_one("#statusbar-body", Static).update(self.render_text())
        except NoMatches:
            pass

    def render_text(self) -> str:
        return _truncate_center(self._left, self._center, self._right, self.width_hint)
