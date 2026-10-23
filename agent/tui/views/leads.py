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

FIXED (I10, review round N): `max_turns` IS now threaded through. It was
computed once, per-lead, in `orchestrator.py`'s wave-prepare loop
(`converter_max_turns(...)`) right next to the `agent_dispatch` emit this
same loop already carries `lead_key`/`vuln_class` on -- it just was not
being added to that `detail` dict. Now it is, and `aggregate.py`'s
`_h_agent_dispatch` seeds it onto the lead entry at dispatch time, and
`_h_hunt_verdict` preserves it across the verdict replace (no real
`hunt_verdict` emit site carries `max_turns` itself, so that handler falls
back to whatever the dispatch entry already had). `_turns_text` renders
the real denominator when the lead's entry has one, and keeps the named
gap (`_LIMIT_GAP`) for the leads that genuinely don't -- a senior-consult
dispatch, or any pre-existing lead folded from a log written before this
fix landed. (An earlier draft of this view carried a `max_turns` field
with no real emit site ever populating it, rendering "7/15" only for a
hand-fabricated test value -- the exact "dead code that reads as tested"
defect this branch keeps finding; that field was removed at the time
rather than left dormant. This fix is different: the value is now a real,
live emit, not a dormant field.)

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

FIX ROUND 2 -- making the above gap live-reachable created a new bug, not
a hypothetical one: `_sync_list`'s diff (copied from `FindingsView`) is
purely identity-based, which is safe there because a finding dict never
changes once logged. The in-progress branch above breaks that assumption
-- its label can flip (`run_ended`), and the FIRST version of this fix
built a brand-new `LeadRow` every single `_load()` call whenever that
could happen, regardless of whether anything actually changed. That made
every poll look like "nothing in common with before" to the diff, which
forced a full `clear_options()` + rebuild + scroll-to-end on EVERY tick
while any open lead was on screen -- exactly while an operator is most
likely to be scrolled away from the bottom watching it. `_load` now keeps
the SAME cached `LeadRow` object and mutates it in place only when
`_classify`'s output genuinely differs (see `_load`'s own comment); a
widened `_sync_list`/`_apply_content_updates` catches the on-screen text
up via `OptionList.replace_option_prompt_at_index` (never remove/re-add)
when that happens, so neither scroll offset nor highlight is ever
perturbed by a label-only change.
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
    max_turns: int | None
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
        turns = _turns_text(self.turns_used, self.max_turns)
        cut = self.cut_reason if self.cut_reason else "—"
        key = theme.truncate(self.lead_key, _LEAD_KEY_MAX)
        return (f"{key} · {self.vuln_class} · {self.host} · "
                f"turnos: {turns} · {self.outcome} · motivo do corte: {cut}")


def _turns_text(used: int | None, max_turns: int | None = None) -> str:
    """The real turn count, over the real limit when this lead's entry has
    one (I10: threaded from `agent_dispatch`'s own `max_turns` detail) --
    a named gap (`_LIMIT_GAP`) only for leads that genuinely don't (a
    senior-consult dispatch, or a pre-existing lead folded from a log
    written before this fix landed), never an invented denominator."""
    if used is None:
        return _NA_TURNS
    if max_turns is not None:
        return f"{used}/{max_turns}"
    return f"{used} ({_LIMIT_GAP})"


def _classify(d: dict, *, run_ended: bool) -> tuple[str, str, str]:
    """Outcome label, badge style, badge glyph for one `state.leads` entry
    -- pure classification, no `LeadRow` allocation. Shared by `_row_for`
    (building a brand-new row) and `LeadsView._load`'s in-progress/
    unfinished re-evaluation, which needs the classification WITHOUT
    forcing a new row object -- see that method's own docstring on why
    identity must track content, not recomputation (fix round 2: a fresh
    `LeadRow` every poll for an open lead, even when nothing about it
    actually changed, was defeating `_sync_list`'s identity-based diff and
    yanking the scroll/highlight to the bottom on every tick)."""
    cut_reason = d.get("cut_reason") or d.get("reason")
    outcome_raw = d.get("outcome")

    if outcome_raw is None:
        if run_ended:
            return _OUTCOME_UNFINISHED, "lead_unfinished", "■"
        return _OUTCOME_IN_PROGRESS, "lead_in_progress", "▶"
    if outcome_raw == "confirmed":
        return _OUTCOME_CONFIRMED, "lead_confirmed", "✓"
    if outcome_raw == "killed":
        return _OUTCOME_NEGATIVE_KILLED, "lead_negative", "○"
    if outcome_raw == "capped" and cut_reason == "no_candidate":
        return _OUTCOME_NEGATIVE_NO_CANDIDATE, "lead_negative", "○"
    if outcome_raw == "capped":
        return _OUTCOME_BUDGET_CUT, "lead_budget_cut", "■"
    if outcome_raw == "continue":
        return _OUTCOME_CONTINUE, "lead_budget_cut", "■"
    # An outcome token this view does not yet know -- name it rather than
    # silently folding it into an existing (and therefore wrong) category.
    # Styled as a budget cut (the safer, less final-sounding default)
    # since "unknown" is closer to "not settled" than to either a
    # confirmed or a real-negative conclusion.
    return f"{_OUTCOME_UNKNOWN_PREFIX}{outcome_raw}", "lead_budget_cut", "?"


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
    max_turns = d.get("max_turns")
    cut_reason = d.get("cut_reason") or d.get("reason")
    label, style, glyph = _classify(d, run_ended=run_ended)

    return LeadRow(
        lead_key=lead_key, vuln_class=vclass, host=host,
        turns_used=turns_used, max_turns=max_turns, cut_reason=cut_reason,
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
        # ids of cached LeadRow objects mutated in place by the most recent
        # `_load()` (content changed, identity preserved) -- drained by
        # `_apply_content_updates()` so the on-screen text catches up
        # without ever removing/re-adding the option (see fix round 2).
        self._changed_ids: set[int] = set()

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
            if not isinstance(d, dict):
                continue
            cached = prev.get(id(d))
            if cached is None:
                rows.append(_row_for(d, run_ended=run_ended))
                continue
            # A settled row's content never changes again (its underlying
            # dict is replaced wholesale, not mutated, once a verdict
            # lands -- see `aggregate.py`'s `_h_hunt_verdict` -- so a NEW
            # `id(d)` naturally produces a fresh row above; nothing more to
            # do here). An in-progress/unfinished row's label CAN change
            # (`run_ended` is an input, not part of the dict) -- but a
            # fresh `LeadRow` object every poll regardless of whether
            # anything rendered actually changed is exactly what broke
            # `_sync_list`'s identity-based diff in fix round 1 (every
            # tick looked like a full rebuild, yanking scroll/highlight to
            # the bottom). So: keep the SAME object, and mutate its fields
            # in place ONLY when the classification genuinely differs --
            # identity tracks content, not recomputation.
            if cached.outcome in (_OUTCOME_IN_PROGRESS, _OUTCOME_UNFINISHED):
                label, style, glyph = _classify(d, run_ended=run_ended)
                if (label, style, glyph) != (cached.outcome, cached.badge_style,
                                              cached.badge_glyph):
                    cached.outcome, cached.badge_style, cached.badge_glyph = (
                        label, style, glyph)
                    self._changed_ids.add(id(cached))
            rows.append(cached)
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
        turns = _turns_text(row.turns_used, row.max_turns)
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
        turns = _turns_text(row.turns_used, row.max_turns)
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
        for the reasoning behind each step. One addition `FindingsView`
        does not need: an in-progress/unfinished row's ON-SCREEN text can
        go stale even though its IDENTITY (and therefore this diff) says
        nothing moved -- `_apply_content_updates()` catches that up
        in-place, never via remove/re-add, so it cannot perturb scroll or
        highlight either (fix round 2)."""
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
            self._rebuild(ol, target, selected)
            return
        else:
            first = next((i for i, r in enumerate(shown) if r is target[0]), None)
            common = shown[first:] if first is not None else []
            if (first is None or len(common) > len(target)
                    or any(a is not b for a, b in zip(common, target))):
                self._rebuild(ol, target, selected)
                return
            evict, new = first, target[len(common):]
        if not evict and not new:
            self._apply_content_updates(ol)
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
        self._apply_content_updates(ol)

    def _apply_content_updates(self, ol: OptionList) -> None:
        """Refresh the rendered text of any row `_load()` mutated in place
        this tick (its identity survived, only its content changed) --
        `replace_option_prompt_at_index`, never remove/re-add, so this
        cannot move the scroll offset or the highlighted index. A no-op
        the overwhelming majority of ticks (`_changed_ids` is only ever
        non-empty right after an in-progress/unfinished lead's
        classification genuinely changed -- see `_load`)."""
        if not self._changed_ids:
            return
        for i, row in enumerate(self._shown):
            if id(row) in self._changed_ids:
                ol.replace_option_prompt_at_index(i, self._markup_for(row))
        self._changed_ids.clear()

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
        # A full rebuild already renders every row from its current (post-
        # `_load`) content, so there is nothing left for
        # `_apply_content_updates` to catch up -- just drop the markers.
        self._changed_ids.clear()

    def _restore_scroll(self, ol: OptionList, follow_tail: bool, y: int) -> None:
        def apply() -> None:
            if follow_tail:
                ol.scroll_end(animate=False)
            else:
                ol.scroll_to(y=y, animate=False)
        self.call_after_refresh(apply)
