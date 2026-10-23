"""Detail popup: one finding's evidence, PoC path and scope-audit result,
shown as a popup OVER the dimmed findings list rather than a third pane.

Spec §6.3 (Task 12). Below ~140 columns (`theme.breakpoint_for`) there is
no room for a third column beside the roster and the content pane, so
the detail surface here is a popup over the SAME content area the list
already occupies, not a sibling widget placed next to it -- the list
stays mounted and merely dims (a CSS class its owner toggles), so the
operator can still see which row the popup belongs to.

Kept Textual-free in its content-building half (`render_popup_text`), the
same split `theme.py`/`views/activity.py`'s `_markup_from_spans` already
establish -- a pure function is testable with no running app. `Popup`
itself is a thin widget: `open(content)` / `close()` is its whole
interface, and `is_open` is the one bit of state a caller needs to read.

Core requirement this module exists to satisfy (see `views/findings.py`'s
module docstring): a candidate that has not been through the 7-Question
Gate must never read like a fully reviewed finding, and evidence must be
shown alongside *which gate questions it actually satisfied* -- never
floating free of that context. `PopupContent.gate_passed` is read by
`render_popup_text` to choose between "the gate ran, here is what it
cleared" and "the gate has not run on this candidate yet" -- there is no
path that prints evidence/questions for a candidate the gate never
touched.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from rich.markup import escape as _escape_markup
from textual.widgets import Static

# What a missing field reads as -- never a blank line, which would be
# indistinguishable from a field this popup forgot to render at all.
_NA = "indisponível"


@dataclass
class PopupContent:
    """What one finding's popup shows. Every optional field renders its
    own "indisponível" line rather than vanishing -- an absent PoC path or
    absent evidence is itself something the operator needs to see stated,
    not a row that silently has less in it than its neighbour."""

    title: str
    gate_label: str
    gate_passed: bool
    evidence: str | None = None
    questions_satisfied: list[str] = field(default_factory=list)
    poc_path: str | None = None
    scope_audit: str | None = None


def render_popup_text(content: PopupContent) -> str:
    """Plain text (no markup) for the popup body -- the pure test seam.
    `Popup.open()` escapes this same string before feeding it to the
    mounted `Static` (Textual markup would otherwise read a bare `[...]`
    in, say, a PoC path as a style tag)."""
    lines = [content.title, content.gate_label]
    if content.gate_passed:
        if content.questions_satisfied:
            lines.append(
                "perguntas do gate satisfeitas: " + ", ".join(content.questions_satisfied)
            )
        else:
            # The gate passed but this view was never told which questions
            # it actually cleared -- say so explicitly rather than printing
            # evidence as if it were self-evidently tied to the verdict.
            lines.append("perguntas do gate satisfeitas: " + _NA)
    else:
        # A candidate the gate has not run on yet: no questions-satisfied
        # line at all -- there is nothing to attribute evidence to, and
        # printing an empty "perguntas satisfeitas:" line here would imply
        # the gate ran and found nothing, which is a different (and false)
        # claim than "the gate has not run".
        lines.append("gate 7-Q ainda não aplicado a este candidato")
    lines.append(f"evidência: {content.evidence or _NA}")
    lines.append(f"PoC: {content.poc_path or _NA}")
    lines.append(f"auditoria de escopo: {content.scope_audit or _NA}")
    return "\n".join(lines)


class Popup(Static):
    """The mounted popup widget. `is_open` is the state `FindingsView`
    reads to decide `popup_open`/`list_dimmed`; `open()`/`close()` are the
    only way to change it. Starts closed and hidden (`"hidden"` CSS
    class, same convention `#direct-form`/`#roster-overlay` already use
    in `app.py`)."""

    def __init__(self, *, name: str | None = None, id: str | None = None,
                 classes: str | None = None) -> None:
        super().__init__("", name=name, id=id, classes=classes)
        self._is_open = False
        self.add_class("hidden")

    @property
    def is_open(self) -> bool:
        return self._is_open

    def open(self, content: PopupContent) -> None:
        self._is_open = True
        self.remove_class("hidden")
        self.update(_escape_markup(render_popup_text(content)))

    def close(self) -> None:
        self._is_open = False
        self.add_class("hidden")
        self.update("")
