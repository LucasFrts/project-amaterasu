"""Confirm-gated chat action card -- Task 17 (spec §8.1).

A `ProposedAction` `chat.propose()` surfaced is NEVER executed on its own
(see `chat.py`'s own module docstring addition for the full contract).
This widget is the one card the operator reads before `↵` sends it down
an EXISTING control path, via `chat.execute_confirmed_action()` -- that
call, and the layering/logging around it, stays `app.py`'s job; this
widget only ever renders the pending `ProposedAction` and hands it back
on `confirm()`.

Kept Textual-free in its content-building half (`render_confirm_text`),
the same split `widgets/popup.py`'s `render_popup_text` already
establishes -- a pure function naming the exact target is testable with
no running app, no mount required.
"""
from __future__ import annotations

from rich.markup import escape as _escape_markup
from textual.app import ComposeResult
from textual.css.query import NoMatches
from textual.widget import Widget
from textual.widgets import Static

from amaterasu.agent.tui.chat import ProposedAction

_KIND_LABEL_PT = {
    "pause": "Pausar a execução",
    "resume": "Retomar a execução",
    "directive": "Dirigir a caça",
}

# A "directive" changes where the hunt points NEXT and "pause" halts a
# running pipeline -- both have a real-world consequence a terminal has
# no undo for, so both get the tinted-background modal the brief asks
# for. "resume" only hands control back to the agent (reversible with one
# more `p`), so it keeps the plain surface background.
DESTRUCTIVE_KINDS = ("pause", "directive")


def is_destructive(action: ProposedAction) -> bool:
    return action.kind in DESTRUCTIVE_KINDS


def render_confirm_text(action: ProposedAction) -> str:
    """Plain text (no markup) naming the EXACT target this action would
    act on -- host, lead, agent, id -- never a vague "this run". `args`
    (a `directive`'s `vuln_class`/`hint`) are shown alongside, never
    hidden; the model's own `summary_pt` gloss is shown too, but never in
    place of the structured fields above it."""
    label = _KIND_LABEL_PT.get(action.kind, action.kind)
    lines = [f"{label}: {action.target}"]
    if action.kind == "directive":
        vuln_class = (action.args or {}).get("vuln_class")
        hint = (action.args or {}).get("hint")
        if vuln_class:
            lines.append(f"classe: {vuln_class}")
        if hint:
            lines.append(f"dica: {hint}")
    if action.summary_pt:
        lines.append(action.summary_pt)
    lines.append("↵ confirma  —  esc cancela")
    return "\n".join(lines)


class ConfirmModal(Widget):
    """`open_for(action)` is the mounted-widget entry point (`app.py`);
    `ConfirmModal(action)` (the bare constructor, no mount required) is
    the pure test seam `render_text()` works against -- same convention
    `widgets/credentials.py::CredentialsModal`/`widgets/popup.py::Popup`
    already use for their own pure render functions."""

    def __init__(self, action: ProposedAction | None = None, *,
                 name: str | None = None, id: str | None = None,
                 classes: str | None = None) -> None:
        super().__init__(name=name, id=id, classes=classes)
        self._action = action

    def compose(self) -> ComposeResult:
        yield Static("", id="confirm-text")

    @property
    def action(self) -> ProposedAction | None:
        return self._action

    def open_for(self, action: ProposedAction) -> None:
        # Render FIRST, adopt the action only once it succeeded: a raise in
        # `render_confirm_text` must leave this widget action-free, matching
        # `app.py::_open_confirm`'s own "a failed open reads as nothing
        # pending" invariant. Adopting it first left `_action` set behind a
        # hidden card -- no layer for `esc`, but `confirm()` still armed.
        text = _escape_markup(render_confirm_text(action))
        self._action = action
        # Destructive vs. plain background -- see DESTRUCTIVE_KINDS above.
        self.set_class(is_destructive(action), "confirm-tinted")
        try:
            self.query_one("#confirm-text", Static).update(text)
        except NoMatches:
            pass

    def render_text(self) -> str:
        if self._action is None:
            return ""
        return render_confirm_text(self._action)

    def confirm(self) -> ProposedAction | None:
        """`↵`: returns the pending action so the caller (`app.py`) can
        run it through `chat.execute_confirmed_action()`. This widget
        itself never calls `controls`/`chat.execute_confirmed_action` --
        same separation `CredentialsModal.submit()` keeps from ITS own
        caller."""
        return self._action

    def close(self) -> None:
        self._action = None
        self.remove_class("confirm-tinted")
        try:
            self.query_one("#confirm-text", Static).update("")
        except NoMatches:
            pass
