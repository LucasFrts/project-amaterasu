"""Findings view: the list of items the pipeline produced, each one's
review-gate state, and a popup detail panel.

Spec §6.3, Task 12. The core requirement this view exists to satisfy
(repeated verbatim from the task brief, because it is the one thing this
module must never get wrong): each item carries a review-gate state --
some have passed the full 7-Question Gate, others are only candidates
still under evaluation -- and the screen must make that distinction
UNMISSABLE. The recurring defect across this branch has been a display
implying something the data does not support; here that would be an
unreviewed candidate reading like a completed finding. Every row and
every popup therefore states its gate state as its own first-class field
(`FindingRow.gate_passed` / `gate_label`), never inferred by the operator
from severity or color alone, and the popup's evidence section never
shows "questions satisfied" for a candidate the gate has not run on (see
`widgets/popup.py`'s `render_popup_text`).

Data source: `aggregate.RunState.findings` -- a plain list of dicts folded
by `Aggregator._h_finding` straight from each `finding` event's own
`detail`, plus `host`/`ts` (see `aggregate.py`). `update(state)` takes the
whole `RunState` as an explicit, required parameter (unlike
`views/activity.py`, which deliberately takes raw events -- see that
module's docstring for why; this view has no comparable need for the raw
event stream, `RunState.findings` is already the right shape, so reading
it directly is the honest version of "feed the view what it actually
needs", not a `getattr` shortcut).

KNOWN DATA GAP (found while building this view, not something this task's
file list covers fixing): `orchestrator.py`'s `elog.emit("finding", ...)`
call sites never put `poc`, `evidence` or a scope-audit result into the
event's `detail` -- only `vuln_class`, `confirmed`, and (for a
gate-confirmed finding) `severity`/`reason`. Until the orchestrator is
changed to emit those fields, every popup's evidence/PoC/scope-audit
lines will legitimately render "indisponível" even for a real, confirmed
finding. This view is built to treat that as the normal "field absent"
path (see `widgets/popup.py`), not a bug in this view -- but it is a real
gap in what the operator can see today, worth flagging for whoever wires
the orchestrator side next.

TELEMETRY GAP #2 (the consequential one -- the task's core requirement):
nothing in `agent/` records WHICH 7-Question Gate questions a finding's
evidence satisfied. The validate agent returns only
`{"confirmed", "severity", "poc"}` (`orchestrator.py::_validate_body`,
~line 375) and the `finding` event is emitted without any per-question
result. `gate_evidence` (read by `_gate_evidence_from`) is therefore a key
no producer writes yet; the popup renders the named gap
(`popup.ATTRIBUTION_GAP`) rather than an empty list that would read as
"no questions satisfied". FOLLOW-UP (one grep away:
`grep -n 'emit("finding' agent/orchestrator.py`): the gate-confirmed emit
at `orchestrator.py:618` (`elog.emit("finding" if added else
"finding_deduped", ...)`) must carry `gate_evidence=[{"question",
"evidence"}, ...]`, which in turn needs `_validate_body` (:375) to ask the
validate agent for per-question results and `vdata` (:605) to forward them.
Deliberately NOT added here: a pipeline change this late would destabilise
the branch.

Row/list mechanics mirror `views/activity.py`'s established shape
(incremental append, bounded `RING_CAPACITY`/`PAGE_LIMIT`, never
`clear_options()` + rebuild, scroll/selection survive a refresh) -- see
that module's docstring for the two-cap reasoning, repeated here only
where it differs (findings has no filter, so there is one cap pipeline,
not two).
"""
from __future__ import annotations

from dataclasses import dataclass, field

from rich.markup import escape as _escape_markup
from rich.text import Text
from textual.app import ComposeResult
from textual.css.query import NoMatches
from textual.widget import Widget
from textual.widgets import OptionList, Static
from textual.widgets.option_list import Option

from amaterasu.agent.tui import theme
from amaterasu.agent.tui.widgets.popup import GateEvidence, Popup, PopupContent

# Same two independent caps `views/activity.py` establishes, scaled down:
# findings are rarer than raw events, so a smaller ring is still generous.
RING_CAPACITY = 500
PAGE_LIMIT = 50

_NA = "desconhecida"


@dataclass
class FindingRow:
    """One rendered row's worth of data, kept separate from its Rich
    `Text` rendering -- the same split `ActivityRow` establishes, so
    `rows()`/`visible_rows()` stay plain, Textual-free functions."""

    vuln_class: str
    host: str
    severity: str
    gate_label: str
    gate_passed: bool
    badge_style: str
    badge_glyph: str
    raw: dict = field(default_factory=dict)

    @property
    def text(self) -> str:
        """Plain row text: class · host · severity · 7-Q gate state. The
        literal "7Q" token lives in `gate_label` -- see `_row_for` -- so a
        row's gate state is readable even with color stripped (NO_COLOR)
        or in a plain-text test assertion."""
        return f"{self.vuln_class} · {self.host} · severidade: {self.severity} · {self.gate_label}"


def _row_for(d: dict) -> FindingRow:
    """Build one `FindingRow` from a `state.findings` entry.

    `confirmed` is the one field every `finding` event's detail reliably
    carries (`orchestrator.py`: `False` while still a hunt-phase candidate,
    `True`/absent-implies-False once the 7-Question Gate has run and
    promoted it) -- it IS the review-gate state this view renders, not a
    stand-in for it. A candidate (`confirmed` falsy) gets a visibly
    different badge style, glyph AND label from a gate-passed finding --
    three independent signals, none of which is color alone (see
    `theme.badge`'s own "never color without a glyph" rule)."""
    vclass = str(d.get("vuln_class") or d.get("class") or "?")
    host = str(d.get("host") or "-")
    severity = str(d.get("severity") or _NA)
    passed = bool(d.get("confirmed"))
    if passed:
        style, glyph, label = "gate_passed", "✓", "7Q aprovado"
    else:
        style, glyph, label = "gate_pending", "◌", "7Q candidato (não revisado)"
    return FindingRow(
        vuln_class=vclass, host=host, severity=severity,
        gate_label=label, gate_passed=passed,
        badge_style=style, badge_glyph=glyph, raw=d,
    )


def _popup_content_for(row: FindingRow) -> PopupContent:
    """What `open_detail()` shows for one row. Evidence/PoC/scope-audit
    are read straight off the row's raw finding dict -- see the module
    docstring's KNOWN DATA GAP note on why these are legitimately absent
    for every finding emitted by the orchestrator today. `""` is folded
    into "absent" (`or None`) the same way the orchestrator's own
    `sd.confirm({..., "evidence": ""})` call already treats an empty
    string as "nothing here" -- this view does not invent a distinction
    between "empty" and "missing" that the data itself does not make."""
    d = row.raw
    return PopupContent(
        title=f"{row.vuln_class} · {row.host}",
        gate_label=row.gate_label,
        gate_passed=row.gate_passed,
        gate_evidence=_gate_evidence_from(d),
        evidence=(d.get("evidence") or None),
        poc_path=(d.get("poc") or None),
        scope_audit=(d.get("scope_audit") or None),
    )


def _gate_evidence_from(d: dict) -> list[GateEvidence]:
    """Per-question attribution, read from `d["gate_evidence"]`: a list of
    `{"question": str, "evidence": str}`. NOTE: NO emit site writes this
    key today -- see the TELEMETRY GAP note in the module docstring. It is
    the shape a future emit must produce; until then this returns `[]`,
    which `render_popup_text` renders as the named telemetry gap, never as
    "no questions satisfied". Malformed entries are skipped, not guessed."""
    raw = d.get("gate_evidence")
    if not isinstance(raw, list):
        return []
    out: list[GateEvidence] = []
    for item in raw:
        if isinstance(item, dict) and item.get("question"):
            out.append(GateEvidence(str(item["question"]), str(item.get("evidence") or "")))
    return out


class FindingsView(Widget):
    """The list + its popup. `update(state)` rebuilds the loaded rows from
    `state.findings`; `open_detail(index)`/`close_detail()` drive the
    popup; `on_escape()` is this view's one layer of the cockpit's layered
    `esc` (see `app.py` for where it is slotted into the app-wide chain)."""

    def __init__(self, *, name: str | None = None, id: str | None = None,
                 classes: str | None = None) -> None:
        super().__init__(name=name, id=id, classes=classes)
        self._rows: list[FindingRow] = []
        self._shown: list[FindingRow] = []
        self._popup_open = False
        self._open_row: FindingRow | None = None
        self._app_quit_requested = False

    def compose(self) -> ComposeResult:
        yield OptionList(id="findings-list")
        yield Static(id="findings-footer")
        yield Popup(id="findings-popup")

    def on_mount(self) -> None:
        self._sync_list()

    # -- keyboard surface (driven by app.py's bindings) ---------------------

    def focus_list(self) -> None:
        try:
            self.query_one("#findings-list", OptionList).focus()
        except NoMatches:
            pass

    # -- popup state (the properties app.py / tests read) --------------------

    @property
    def popup_open(self) -> bool:
        return self._popup_open

    @property
    def list_dimmed(self) -> bool:
        """The list dims exactly while the popup is open -- one flag
        drives both, so the two can never read as disagreeing with each
        other (a dimmed list with no popup, or a lit list with a popup
        open, would both be the display-contradicts-itself defect this
        branch keeps catching)."""
        return self._popup_open

    @property
    def app_quit_requested(self) -> bool:
        """Set by `on_escape()` once there is nothing left THIS view can
        dismiss (no popup open). This view has no handle on the real
        `App` when exercised standalone (as the tests do) -- `app.py` is
        what actually calls `self.app.exit()`'s moral equivalent on this
        signal; see `app.py::action_close_direct_form`'s findings-view
        branch for where that happens."""
        return self._app_quit_requested

    def row_at(self, index: int | None) -> FindingRow | None:
        rows = self.visible_rows()
        if index is None or not 0 <= index < len(rows):
            return None
        return rows[index]

    def open_detail(self, index: int) -> None:
        """Open the popup over row `index` (into `visible_rows()` -- the
        same indexing `OptionList.OptionSelected.option_index` uses, so
        `app.py`'s selection handler can pass it straight through)."""
        row = self.row_at(index)
        if row is None:
            return
        self._popup_open = True
        self._open_row = row
        self._app_quit_requested = False
        content = _popup_content_for(row)
        try:
            self.query_one(Popup).open(content)
        except NoMatches:
            pass
        try:
            self.query_one("#findings-list", OptionList).set_class(True, "dimmed")
        except NoMatches:
            pass

    def close_detail(self) -> None:
        self._popup_open = False
        self._open_row = None
        try:
            self.query_one(Popup).close()
        except NoMatches:
            pass
        try:
            self.query_one("#findings-list", OptionList).set_class(False, "dimmed")
        except NoMatches:
            pass

    def on_escape(self) -> bool:
        """One `esc`'s worth of dismissal: a popup closes before anything
        else (never two layers collapsed into one keypress -- the same
        invariant `views/activity.py::leave_filter()` already establishes
        for its own layers). Returns True iff this call consumed the key
        (a popup was open and is now closed); with no popup open it
        reports nothing left to dismiss by setting `app_quit_requested`
        and returning False, which is this view's half of "esc closes the
        popup, then quits" -- the "then quits" half is `app.py`'s to
        enact, since this view is never the one holding the real App."""
        if self._popup_open:
            self.close_detail()
            self._app_quit_requested = False
            return True
        self._app_quit_requested = True
        return False

    # -- pure data path (the test seam; no Textual mount required) ---------

    def rows(self) -> list[FindingRow]:
        """Every loaded row (bounded by `RING_CAPACITY`), in order --
        mirrors `ActivityView.rows_for()`'s "pure, no mount required"
        seam, except there is no raw-events parameter to convert here:
        `update()` already built `self._rows` from `state.findings`."""
        return list(self._rows)

    def update(self, state) -> None:
        """Rebuild the loaded rows from `state.findings` (the most recent
        `RING_CAPACITY` of them). `state` is a required parameter, read
        directly for the same reason every other state-driven view in
        this cockpit is: a caller that forgets to pass it gets a loud
        `AttributeError` at the call site, never a view that quietly
        renders nothing."""
        findings = state.findings[-RING_CAPACITY:]
        # Reuse the row already built for the same finding dict (the
        # aggregator hands back the same dict objects tick after tick, the
        # same identity-based reuse `ActivityView.update()` relies on).
        prev = {id(r.raw): r for r in self._rows}
        rows: list[FindingRow] = []
        for f in findings:
            if isinstance(f, dict):
                rows.append(prev.get(id(f)) or _row_for(f))
        self._rows = rows
        # The display must not outlive the thing it describes: a popup whose
        # backing row has left the visible window (ring/page eviction, or a
        # history reset) is closed, never left describing an absent row.
        if self._popup_open and not any(r is self._open_row for r in self.visible_rows()):
            self.close_detail()
        self._refresh_view()

    def visible_rows(self) -> list[FindingRow]:
        """The loaded rows actually rendered -- the most recent
        `PAGE_LIMIT` of them, never more, regardless of how many are
        loaded."""
        return self._rows[-PAGE_LIMIT:]

    def hidden_count(self) -> int:
        """How many loaded rows the page limit is currently clipping. `0`
        means `visible_rows()` is showing every loaded row -- never claim
        a truncation that isn't real."""
        return max(0, len(self._rows) - PAGE_LIMIT)

    # -- rendering -----------------------------------------------------------

    def _line_for(self, row: FindingRow) -> Text:
        badge = theme.badge(row.badge_style, row.badge_glyph, row.gate_label)
        line = Text()
        line.append(f"{row.vuln_class}  {row.host}  severidade: {row.severity}  ")
        line.append_text(badge)
        return line

    def line_texts(self) -> list[Text]:
        return [self._line_for(r) for r in self.visible_rows()]

    def render_text(self) -> str:
        return "\n".join(t.plain for t in self.line_texts())

    def _markup_for(self, row: FindingRow) -> str:
        """Markup string for the real mounted `OptionList` -- built the
        same way `ActivityView._markup_for` is (a raw Rich `Text`'s
        `"$accent"`-style token crashes `Static`'s markup parser; only
        Textual's own `"[$token]...[/]"` string syntax resolves it)."""
        badge = theme.badge(row.badge_style, row.badge_glyph, row.gate_label)
        prefix = f"{row.vuln_class}  {row.host}  severidade: {row.severity}  "
        plain_badge = _escape_markup(badge.plain)
        badge_markup = f"[{badge.style}]{plain_badge}[/]" if badge.style else plain_badge
        return f"{_escape_markup(prefix)}{badge_markup}"

    def _prompt_for(self, row: FindingRow) -> Option:
        return Option(self._markup_for(row))

    def _refresh_view(self) -> None:
        self._sync_list()
        try:
            footer = self.query_one("#findings-footer", Static)
        except NoMatches:
            return
        hidden = self.hidden_count()
        text = f"[{len(self._rows)}]"
        if hidden:
            text += f"  … +{hidden} linha(s)"
        if not self._rows:
            text += "  (sem achados)"
        footer.update(_escape_markup(text))

    def _sync_list(self) -> None:
        """APPEND new rows at the end, EVICT old ones from the front --
        never `clear_options()` + rebuild -- so the highlighted row and
        the scroll position survive a refresh. Mirrors
        `ActivityView._sync_list()`'s diff-by-identity approach exactly;
        see that method's docstring for the reasoning behind each step."""
        target = self.visible_rows()
        try:
            ol = self.query_one("#findings-list", OptionList)
        except NoMatches:
            self._shown = []
            return
        shown = self._shown
        hl = ol.highlighted
        selected = shown[hl] if hl is not None and hl < len(shown) else None

        if not shown:
            evict, new = 0, target
        elif not target:
            return self._rebuild(ol, target, selected)
        else:
            first = next((i for i, r in enumerate(shown) if r is target[0]), None)
            common = shown[first:] if first is not None else []
            if (first is None or len(common) > len(target)
                    or any(a is not b for a, b in zip(common, target))):
                return self._rebuild(ol, target, selected)
            evict, new = first, target[len(common):]
        if not evict and not new:
            return

        at_end = ol.scroll_y >= ol.max_scroll_y
        scroll_y = ol.scroll_y
        for _ in range(evict):
            ol.remove_option_at_index(0)
        if new:
            ol.add_options([self._prompt_for(r) for r in new])
        self._shown = list(target)
        if selected is not None and evict:
            moved = hl - evict
            ol.highlighted = moved if moved >= 0 else None
        self._restore_scroll(ol, at_end, max(0, scroll_y - evict))

    def _rebuild(self, ol: OptionList, target: list[FindingRow],
                 selected: FindingRow | None) -> None:
        ol.clear_options()
        ol.add_options([self._prompt_for(r) for r in target])
        self._shown = list(target)
        if selected is not None:
            keep = next((i for i, r in enumerate(target) if r is selected), None)
            if keep is not None:
                ol.highlighted = keep
        self._restore_scroll(ol, True, 0)

    def _restore_scroll(self, ol: OptionList, follow_tail: bool, y: int) -> None:
        def apply() -> None:
            if follow_tail:
                ol.scroll_end(animate=False)
            else:
                ol.scroll_to(y=y, animate=False)
        self.call_after_refresh(apply)
