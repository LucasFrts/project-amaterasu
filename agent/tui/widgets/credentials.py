"""Credentials modal: the one capability the (now-deleted) web dashboard had
that the cockpit lacked -- a place for the operator to type the value a
critical `human_needed` asked for (e.g. a fresh username/password so a dead
session can resume) and have it actually persisted.

Spec §6.7, Task 14. Reuses the EXACT read/write contract
`dashboard/backend/main.py:83-95` already implements (`GET`/`PUT
/api/targets/{apex}/credentials`), rather than inventing a second one:
`credentials.normalize` -> `credentials.validate` -> `credentials.save`
(`agent/credentials.py`), the same three calls `put_credentials` makes
(main.py:87-95). `load`/`path` (the GET side) are reused unchanged too, for
pre-filling the form from whatever is already on disk.

NOT TELEMETRY: what the operator types here must never reach
`events.jsonl` and must never render into any Health section row (the
brief's own constraint, verbatim). This module enforces that by
construction, not by convention -- nothing in this file imports or holds a
reference to an `EventLog`/`elog`, and `submit()`'s only side effect is
`credentials.save()` writing `credentials.json` on disk. The modal's own
on-screen error text echoes validation PROBLEM STRINGS (static messages
like "at least 2 users are required (user A + user B)"), never a typed
username/password value, so even a validation failure cannot leak an
operator-typed credential onto the screen outside its own input field.
"""
from __future__ import annotations

import logging
from pathlib import Path

from rich.markup import escape as _escape_markup
from textual.app import ComposeResult
from textual.containers import Vertical
from textual.css.query import NoMatches
from textual.widget import Widget
from textual.widgets import Input, Label, Static

from amaterasu.agent import credentials as credentials_mod

# Two user rows -- `credentials.validate` requires >= 2 (user A + user B,
# the authz-replay own/cross-account pattern every real caller of this
# store assumes, `agent/credentials.py`'s own docstring). The modal does
# not relax that floor; it is the same store every other consumer reads.
_ROWS = ("A", "B")
_FIELDS = ("username", "password", "note")

# `app.py::_maybe_open_human_needed_modal`'s module docstring states the
# pre-existing contract this file must not break: "a critical `human_needed`
# opens the credentials modal" -- full stop, `severity == "critical"` is the
# whole gate, matching `agent.notify.should_desktop_notify`'s own policy.
# `agent/tui/tests/test_alerts.py` (Task 18 / spec §10) pins exactly this:
# ANY critical reason -- including a synthetic one its own fixture invents
# ("captcha") that is not a real production emit site -- must open the modal.
#
# Task 6 review finding 1 found one REAL exception to that contract: an
# arsenal MCP spawn failure (`mcp_bridge.py`'s
# `arsenal_mcp_required_but_absent`) is critical, but its remedy is "check
# the arsenal MCP server spawn", not "type a username/password" -- routing
# it to this modal mistrains the operator into answering the wrong alarm
# with the wrong form.
#
# Resolving the two without breaking either: a DENYLIST of the specific
# reasons proven NOT to be a credentials remedy, not an allowlist of the
# ones that are. An allowlist would silently exclude every reason this repo
# does not yet enumerate here -- including `test_alerts.py`'s own
# "captcha" and any future session-recovery reason nobody remembers to add
# to the list -- regressing the general contract back to "most criticals
# open nothing" for anything novel. `app.py::_maybe_open_human_needed_modal`
# and `health.py::_build_humano` both gate on this denylist, not on
# severity alone (through `is_credentials_actionable` below, which also
# checks the emitter's own `remedy` field first).
#
# Task 8 (controller ruling): Task 6's round-2 fix introduced a SECOND real
# exception -- `provider.py`'s `mcp_bridge_unavailable` (the whole MCP
# bridge failed to construct; remedy is "check mcp_config", not a
# credential) -- and shipped it without adding it here, so it defaulted to
# credentials-answerable and auto-opened the same wrong form a second time.
# Added below.
#
# Task 10 (controller ruling) replaced Task 8's AST source-scanner pin --
# every one of that scanner's surviving findings was a defect in the
# scanner, not the product -- with a structural one: both reasons above are
# now also declared in `agent/deepseek/mcp_bridge.py`'s
# `HUMAN_NEEDED_REMEDY` mapping, and every NEW critical reason an emit site
# wants to raise must go through that mapping's `human_needed_detail()`
# helper, which raises `KeyError` for a reason not in it -- a lookup
# failure at the call site, not a test that may or may not notice. This
# denylist stays only as the back-compat default for a record with no
# `remedy` field at all (`session_refresh.py`/`orchestrator.py`'s two
# pre-existing emit sites, which that mapping does not cover).
NOT_CREDENTIALS_REASONS = frozenset({
    "arsenal_mcp_required_but_absent",
    "mcp_bridge_unavailable",
})

_log = logging.getLogger(__name__)


def is_credentials_actionable(detail: dict) -> bool:
    """Whether a critical `human_needed` record (the caller has already
    checked `severity == "critical"`) is answerable by this modal.

    Checks the emitter's own `detail["remedy"]` field first -- `"operator"`
    or `"credentials"` -- since the emitter is the one place that actually
    knows what would resolve its own alarm; a UI-side denylist in a
    different package has to be told, and (twice now) has been told late.
    Falls back to `NOT_CREDENTIALS_REASONS` (the pre-existing denylist)
    only when the record carries no `remedy` at all, so every record
    emitted before this field existed keeps behaving exactly as it did.
    The single point `app.py` and `health.py` both call, so there is one
    seam to fix instead of two to keep in sync.

    Review round 1 finding 4: a declared `remedy` is normalized
    (`str(remedy).strip().lower()`) and FAILS CLOSED -- any value that is
    not exactly `"credentials"` once normalized (a case/whitespace/type/
    vocabulary variant such as `"Operator"`, `"operator "`, `["operator"]`,
    or an emitter's own made-up label) is treated as NOT
    credentials-answerable, the same as an explicit `"operator"`. The
    emitter is only given the auto-open form when it unambiguously asked
    for it; an unrecognized value logs loudly so a typo surfaces instead of
    silently defaulting to the credentials modal -- the exact mistraining
    this field exists to end. `NOT_CREDENTIALS_REASONS` is consulted only
    when the key is genuinely absent."""
    if "remedy" in detail:
        remedy = detail.get("remedy")
        normalized = str(remedy).strip().lower() if remedy is not None else ""
        if normalized == "credentials":
            return True
        if normalized != "operator":
            _log.warning(
                "credentials: unrecognized human_needed remedy %r (reason=%r) "
                "-- treating as NOT credentials-answerable (fail closed) "
                "instead of falling back to NOT_CREDENTIALS_REASONS",
                remedy, detail.get("reason"))
        return False
    return detail.get("reason") not in NOT_CREDENTIALS_REASONS


class CredentialsModal(Widget):
    """`open_for(apex_dir)` loads the existing store (if any) into the
    form; `submit(creds)` is the pure data-path write (no mount required,
    same convention `LeadsView.rows(state)` and `HealthView.sections(state)`
    establish) -- validate, then persist via the dashboard's own contract,
    never touching `events.jsonl`."""

    def __init__(self, *, name: str | None = None, id: str | None = None,
                 classes: str | None = None) -> None:
        super().__init__(name=name, id=id, classes=classes)
        self._apex_dir: Path | None = None

    def compose(self) -> ComposeResult:
        yield Label("Credenciais (responder a human_needed crítico)", id="cred-title")
        with Vertical(id="cred-form"):
            for row in _ROWS:
                yield Input(placeholder=f"usuário {row}", id=f"cred-{row}-username")
                yield Input(placeholder=f"senha {row}", password=True, id=f"cred-{row}-password")
                yield Input(placeholder=f"nota {row} (opcional)", id=f"cred-{row}-note")
        yield Static("", id="cred-error")
        yield Static("enter em qualquer campo para salvar — esc para cancelar",
                      id="cred-hint")

    # -- lifecycle -----------------------------------------------------------

    def open_for(self, apex_dir: Path) -> None:
        """Prefill the form from whatever `credentials.load()` already has
        on disk for this apex (the same GET the dashboard's own
        `/credentials` endpoint served) -- never from any in-memory
        telemetry, since a prior submission is never recorded as an
        event."""
        self._apex_dir = Path(apex_dir)
        store = credentials_mod.load(self._apex_dir)
        users = store.get("users") or []
        for i, row in enumerate(_ROWS):
            u = users[i] if i < len(users) else {}
            for field in _FIELDS:
                try:
                    self.query_one(f"#cred-{row}-{field}", Input).value = str(u.get(field, ""))
                except NoMatches:
                    pass
        self._set_error("")

    def collect(self) -> dict:
        """The form's current contents as a `credentials` store dict --
        read straight out of the mounted `Input` widgets, nowhere else
        held or cached."""
        users = []
        for row in _ROWS:
            u = {"label": row}
            for field in _FIELDS:
                try:
                    u[field] = self.query_one(f"#cred-{row}-{field}", Input).value
                except NoMatches:
                    u[field] = ""
            users.append(u)
        return {"users": users}

    def submit(self, creds: dict) -> list[str]:
        """Validate + persist `creds`, via the EXACT path
        `dashboard/backend/main.py`'s `PUT /credentials` uses:
        `normalize` -> `validate` -> `save`. Returns the validation
        problem list (empty on success). Raises `RuntimeError` if
        `open_for()` was never called -- there is no apex to write to, and
        silently no-op-ing would read as a successful save that never
        happened."""
        if self._apex_dir is None:
            raise RuntimeError("CredentialsModal.submit() called before open_for()")
        store = credentials_mod.normalize(creds)
        problems = credentials_mod.validate(store)
        if problems:
            self._set_error("; ".join(problems))
            return problems
        credentials_mod.save(self._apex_dir, store)
        self._set_error("")
        return []

    def submit_form(self) -> list[str]:
        """Convenience: `submit(self.collect())` -- what the mounted
        widget's own enter-to-save binding calls."""
        return self.submit(self.collect())

    def focus_first(self) -> None:
        try:
            self.query_one(f"#cred-{_ROWS[0]}-username", Input).focus()
        except NoMatches:
            pass

    def _set_error(self, problems_text: str) -> None:
        try:
            self.query_one("#cred-error", Static).update(_escape_markup(problems_text))
        except NoMatches:
            pass
