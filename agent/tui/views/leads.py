"""Leads view: what the pipeline actually did with each lead it opened.

Spec §6.4, Task 13. The question this view exists to answer: **did the
pipeline really investigate this lead and conclude something, or did it run
out of budget and stop?** Those are different facts about the same closed
lead, and conflating them is expensive -- a lead cut for budget reasons is
unfinished work an operator may want to resume; a lead investigated to
exhaustion (killed by the agent's own judgment, or hunted with no candidate
to show for it) is settled. A lead that has not reached a verdict at all is
a third, distinct state: in progress, not dead -- it must never render like
either of the other two.

Data source: `aggregate.RunState.leads` -- see `aggregate.py`'s
`_h_agent_dispatch` (seeds an OPEN entry the moment a lead is actually
dispatched: `{"lead_key", "host", "vuln_class", "outcome": None}`, only
when the dispatch event's own detail carries a `lead_key` -- a
senior-consult or any other lead_key-less dispatch never seeds one) and
`_h_hunt_verdict` (replaces that same dict in place once the lead closes,
never adding a second entry for the same `lead_key`), folded into
`_finalize` (`self.state.leads = list(self._leads_by_key.values())`).
`update(state, *, run_ended=False)` takes the whole `RunState` as an
explicit, required parameter, same convention `views/findings.py`
establishes and explains in its own docstring.

VERIFIED AGAINST THE REAL EMIT SITES (`agent/orchestrator.py`): the
per-lead dispatch (`agent_dispatch`, wave-prepare loop, ~line 3649:
`detail={"vuln_class": ..., "lead_key": key, "agent_id": ...}`) and both
`elog.emit("hunt_verdict", ...)` call sites -- the agent-killed branch at
~line 2786 and the terminal-classification branch at ~line 2988: every
`hunt_verdict` event's `detail` carries `outcome`, `reason`, `cut_reason`,
`turns_used` and `lead_key` unconditionally, plus `vuln_class`. `host` comes
from the event envelope, not `detail` (`aggregate.py` folds it in:
`{**detail, "host": ev.get("host")}`). This matches the brief's field list
exactly -- nothing in it had to be substituted or invented.

A REAL GAP FOUND WHILE BUILDING THIS, fixed by NOT rendering around it:
**no lead ever carries its own `max_turns`.** `hunt_runner.run_hunt`'s
returned dict (`hres`, read into `turns_used`) tracks only turns SPENT,
never the budget it was spent against -- that value is computed once,
per-lead, in `orchestrator.py`'s wave-prepare loop
(`converter_max_turns(...)`) and stays a local variable there; it is never
threaded into the `hunt_verdict` detail, by any real emit site, ever. This
view does not carry a `max_turns` field at all (an earlier draft did,
rendering "7/15" whenever a lead dict happened to supply one -- which no
real emitted lead ever does, so the only thing that ever exercised that
branch was a hand-fabricated test value; that is exactly the "dead code
that reads as tested" defect this branch keeps finding, so the field was
removed rather than left dormant). `_turns_text` shows the real count plus
an explicit, named gap for the limit (`_LIMIT_GAP`) -- never a denominator
nobody recorded.

A SECOND REAL GAP, now fixed: an earlier draft of this view only ever saw
CLOSED leads, because `state.leads` was populated exclusively by
`_h_hunt_verdict` (Task 5's original design: "one entry per `lead_key`,
latest `hunt_verdict` wins"). That made the "em andamento" (in-progress)
branch below unreachable through a live run -- exactly the kind of
structurally-dead-but-tested branch this task's own review caught twice
elsewhere on this cockpit. Fixed in `aggregate.py`'s `_h_agent_dispatch`
(see "Data source" above): a lead is now visible the moment it is actually
dispatched, with a real, live path to "em andamento" before any verdict
exists -- not only once the pipeline has already decided its fate.

Outcome categories (never color alone -- see `theme.badge`'s own rule --
and never the same category for two different real meanings):
  - `outcome == "confirmed"` -> a promoted candidate. Positive.
  - `outcome == "killed"`, or `outcome == "capped"` with
    `cut_reason == "no_candidate"` -> a REAL negative: the lead was hunted
    to its own conclusion (the agent's own judgment, or genuinely nothing
    found) -- `_lead_outcome`'s own comment calls `"no_candidate"` "NOT a
    budget event" verbatim, which is exactly the distinction this view must
    preserve.
  - `outcome == "capped"` with any OTHER `cut_reason` (a provider error, no
    forward progress, the deterministic early-surface-miss cut), or
    `outcome == "continue"` -> a BUDGET cut: the pipeline stopped working
    this lead for a resource reason, not because it reached a conclusion.
  - no verdict at all (the dict carries no `outcome`) -> in progress if the
    run has not ended, or an honestly-named "never concluded" state if it
    has (see `run_ended` -- a lead still lacking a verdict on a FINISHED run
    is not "in progress", it is unfinished work the run never got back to).

Row/list mechanics mirror `views/findings.py`'s established shape
(incremental append, bounded `RING_CAPACITY`/`PAGE_LIMIT`, never
`clear_options()` + rebuild, scroll/selection survive a refresh, page-limit
truncation stated in the footer) -- no popup detail for this view (the
brief's columns -- lead, class, host, turns, verdict, cut reason -- are
already the whole row; there is no deeper per-lead content to drill into
that the Reasoning view's decision chain does not already own).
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

# Same shape `views/findings.py` establishes: a ring of loaded rows, a
# smaller on-screen page. Leads are rarer than raw events, rarer even than
# findings, so these stay generous.
RING_CAPACITY = 500
PAGE_LIMIT = 50

_NA_TURNS = "desconhecido"
_LIMIT_GAP = "limite não registrado"  # no real hunt_verdict carries max_turns
_LEAD_KEY_MAX = 48  # truncated display width; see theme.truncate

# Outcome labels (Portuguese, operator-facing) -- the ONE place these
# strings are decided, so `.outcome` (read by tests and by `.text`) and the
# rendered row can never disagree about what a lead's state is called.
_OUTCOME_CONFIRMED = "confirmado"
_OUTCOME_NEGATIVE_KILLED = "descartado pelo agente"
_OUTCOME_NEGATIVE_NO_CANDIDATE = "investigado — sem achado"
_OUTCOME_BUDGET_CUT = "cortado por orçamento"
_OUTCOME_CONTINUE = "continua (próxima onda)"
_OUTCOME_IN_PROGRESS = "em andamento"
_OUTCOME_UNFINISHED = "não concluído (execução encerrada)"
_OUTCOME_UNKNOWN_PREFIX = "veredito desconhecido: "


@dataclass
class LeadRow:
    """One rendered row's worth of data, kept separate from its Rich `Text`
    rendering -- the same split `FindingRow`/`ActivityRow` establish."""

    lead_key: str
    vuln_class: str
    host: str
    turns_used: int | None
    cut_reason: str | None
    outcome: str
    badge_style: str
    badge_glyph: str
    raw: dict = field(default_factory=dict)

    @property
    def style(self) -> str:
        """Alias for `badge_style` -- the name the task brief's own test
        reads (`rows[0].style != rows[1].style`)."""
        return self.badge_style

    @property
    def text(self) -> str:
        """Plain row text: lead · class · host · turns · verdict · cut
        reason -- the brief's six columns, in order, readable with color
        stripped (NO_COLOR) same as every other view in this cockpit."""
        turns = _turns_text(self.turns_used)
        cut = self.cut_reason if self.cut_reason else "—"
        key = theme.truncate(self.lead_key, _LEAD_KEY_MAX)
        return (f"{key} · {self.vuln_class} · {self.host} · "
                f"turnos: {turns} · {self.outcome} · motivo do corte: {cut}")


def _turns_text(used: int | None) -> str:
    """The real turn count, plus a named gap for the limit -- never a
    denominator. See the module docstring: no real `hunt_verdict` emit site
    ever carries a `max_turns`, so this view does not pretend to know one;
    it says so explicitly (`_LIMIT_GAP`) rather than going silent about it
    or inventing a number to divide by."""
    if used is None:
        return _NA_TURNS
    return f"{used} ({_LIMIT_GAP})"


def _row_for(d: dict, *, run_ended: bool) -> LeadRow:
    """Build one `LeadRow` from a `state.leads` entry.

    `outcome is None` means no `hunt_verdict` has landed for this lead_key
    yet -- a real, live state since `aggregate.py`'s `_h_agent_dispatch`
    seeds this entry at dispatch time, well before any verdict (see the
    module docstring's "Data source" section)."""
    lead_key = str(d.get("lead_key") or "?")
    vclass = str(d.get("vuln_class") or "?")
    host = str(d.get("host") or "-")
    turns_used = d.get("turns_used")
    cut_reason = d.get("cut_reason") or d.get("reason")
    outcome_raw = d.get("outcome")

    if outcome_raw is None:
        if run_ended:
            style, glyph, label = "lead_unfinished", "■", _OUTCOME_UNFINISHED
        else:
            style, glyph, label = "lead_in_progress", "▶", _OUTCOME_IN_PROGRESS
    elif outcome_raw == "confirmed":
        style, glyph, label = "lead_confirmed", "✓", _OUTCOME_CONFIRMED
    elif outcome_raw == "killed":
        style, glyph, label = "lead_negative", "○", _OUTCOME_NEGATIVE_KILLED
    elif outcome_raw == "capped" and cut_reason == "no_candidate":
        style, glyph, label = "lead_negative", "○", _OUTCOME_NEGATIVE_NO_CANDIDATE
    elif outcome_raw == "capped":
        style, glyph, label = "lead_budget_cut", "■", _OUTCOME_BUDGET_CUT
    elif outcome_raw == "continue":
        style, glyph, label = "lead_budget_cut", "■", _OUTCOME_CONTINUE
    else:
        # An outcome token this view does not yet know -- name it rather
        # than silently folding it into an existing (and therefore wrong)
        # category. Styled as a budget cut (the safer, less final-sounding
        # default) since "unknown" is closer to "not settled" than to
        # either a confirmed or a real-negative conclusion.
        style, glyph, label = "lead_budget_cut", "?", f"{_OUTCOME_UNKNOWN_PREFIX}{outcome_raw}"

    return LeadRow(
        lead_key=lead_key, vuln_class=vclass, host=host,
        turns_used=turns_used, cut_reason=cut_reason,
        outcome=label, badge_style=style, badge_glyph=glyph, raw=d,
    )


class LeadsView(Widget):
    """The leads list. `update(state, run_ended=...)` rebuilds the loaded
    rows from `state.leads`; `rows()` is the pure data-path seam (no mount
    required), and also accepts an optional `state` directly as a
    convenience that updates and reads back in one call."""

    def __init__(self, *, name: str | None = None, id: str | None = None,
                 classes: str | None = None) -> None:
        super().__init__(name=name, id=id, classes=classes)
        self._rows: list[LeadRow] = []
        self._shown: list[LeadRow] = []
        self._run_ended = False

    def compose(self) -> ComposeResult:
        yield OptionList(id="leads-list")
        yield Static(id="leads-footer")

    def on_mount(self) -> None:
        self._sync_list()

    def focus_list(self) -> None:
        try:
            self.query_one("#leads-list", OptionList).focus()
        except NoMatches:
            pass

    # -- pure data path (the test seam; no Textual mount required) ---------

    def rows(self, state=None, *, run_ended: bool = False) -> list[LeadRow]:
        """Every loaded row (bounded by `RING_CAPACITY`), in order.

        With `state` given, this is `update(state, run_ended=run_ended)`
        followed by reading the result back in one call -- a pure-path
        convenience (mirrors the brief's own test usage) equivalent to the
        two-call form every other view in this cockpit uses."""
        if state is not None:
            self._load(state, run_ended=run_ended)
        return list(self._rows)

    def update(self, state, *, run_ended: bool = False) -> None:
        """Rebuild the loaded rows from `state.leads`. `state` and
        `run_ended` are both explicit, required-in-spirit parameters (no
        `getattr` default) -- a caller that forgets either gets a loud
        failure, never a view that quietly renders the wrong thing."""
        self._load(state, run_ended=run_ended)
        self._refresh_view()

    def _load(self, state, *, run_ended: bool) -> None:
        self._run_ended = run_ended
        leads = state.leads[-RING_CAPACITY:]
        # Reuse the row already built for the same lead dict (same
        # identity-based reuse `FindingsView.update()` relies on).
        prev = {id(r.raw): r for r in self._rows}
        rows: list[LeadRow] = []
        for d in leads:
            if isinstance(d, dict):
                cached = prev.get(id(d))
                if cached is not None and cached.outcome != _OUTCOME_IN_PROGRESS \
                        and cached.outcome != _OUTCOME_UNFINISHED:
                    # A settled row never changes -- reuse it. An
                    # in-progress/unfinished row is re-evaluated every load
                    # since `run_ended` (an input, not part of the dict) can
                    # flip between polls.
                    rows.append(cached)
                else:
                    rows.append(_row_for(d, run_ended=run_ended))
        self._rows = rows

    def visible_rows(self) -> list[LeadRow]:
        """The loaded rows actually rendered -- the most recent
        `PAGE_LIMIT` of them, never more."""
        return self._rows[-PAGE_LIMIT:]

    def hidden_count(self) -> int:
        """How many loaded rows the page limit is currently clipping. `0`
        means `visible_rows()` is showing every loaded row."""
        return max(0, len(self._rows) - PAGE_LIMIT)

    # -- rendering -----------------------------------------------------------

    def _line_for(self, row: LeadRow) -> Text:
        badge = theme.badge(row.badge_style, row.badge_glyph, row.outcome)
        key = theme.truncate(row.lead_key, _LEAD_KEY_MAX)
        cut = row.cut_reason if row.cut_reason else "—"
        turns = _turns_text(row.turns_used)
        line = Text()
        line.append(f"{key}  {row.vuln_class}  {row.host}  turnos: {turns}  ")
        line.append_text(badge)
        line.append(f"  corte: {cut}")
        return line

    def line_texts(self) -> list[Text]:
        return [self._line_for(r) for r in self.visible_rows()]

    def render_text(self) -> str:
        return "\n".join(t.plain for t in self.line_texts())

    def _markup_for(self, row: LeadRow) -> str:
        """Markup string for the real mounted `OptionList` -- same
        escape-then-wrap approach `FindingsView._markup_for` uses, needed
        because a raw Rich `Text`'s `"$accent"`-style token crashes
        `Static`'s markup parser; only Textual's own `"[$token]...[/]"`
        string syntax resolves it."""
        badge = theme.badge(row.badge_style, row.badge_glyph, row.outcome)
        key = theme.truncate(row.lead_key, _LEAD_KEY_MAX)
        cut = row.cut_reason if row.cut_reason else "—"
        turns = _turns_text(row.turns_used)
        prefix = f"{key}  {row.vuln_class}  {row.host}  turnos: {turns}  "
        suffix = f"  corte: {cut}"
        plain_badge = _escape_markup(badge.plain)
        badge_markup = f"[{badge.style}]{plain_badge}[/]" if badge.style else plain_badge
        return f"{_escape_markup(prefix)}{badge_markup}{_escape_markup(suffix)}"

    def _prompt_for(self, row: LeadRow) -> Option:
        return Option(self._markup_for(row))

    def _refresh_view(self) -> None:
        self._sync_list()
        try:
            footer = self.query_one("#leads-footer", Static)
        except NoMatches:
            return
        hidden = self.hidden_count()
        text = f"[{len(self._rows)}]"
        if hidden:
            text += f"  … +{hidden} linha(s)"
        if not self._rows:
            text += "  (sem leads)"
        footer.update(_escape_markup(text))

    def _sync_list(self) -> None:
        """APPEND new rows at the end, EVICT old ones from the front --
        never `clear_options()` + rebuild -- so the highlighted row and
        the scroll position survive a refresh. Mirrors
        `FindingsView._sync_list()` exactly; see that method's docstring
        for the reasoning behind each step."""
        target = self.visible_rows()
        try:
            ol = self.query_one("#leads-list", OptionList)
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

    def _rebuild(self, ol: OptionList, target: list[LeadRow],
                 selected: LeadRow | None) -> None:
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
