"""Activity view: the unified feed of every event type.

Spec §6.1, Task 8. The old cockpit rendered 3 of the run's 58 distinct event
types (`tool_run`, `reasoning`, `finding`); everything else — battery
verdicts, scope-gate denials, the reason a lead died, loop detection,
degraded tools — was written to `events.jsonl` and never shown. This view
is the one that stops throwing that away: **every** event type renders a
row, one line each: time · agent · type badge · target · result. A type
with no dedicated renderer still gets a readable row via `_describe_generic`
— it must never vanish, because more types will be added after this
branch ships and the default path is the one that keeps them visible.

Data source note: `aggregate.RunState` folds the event stream into derived
counters by design (see `aggregate.py`'s own module docstring — it exists
specifically so nothing downstream has to re-scan the raw log per tick).
This view is the one place in the cockpit that genuinely needs the raw
events themselves (spec §6.1: "a line per event"), so `update()`/`rows_for()`
take the raw event list as an explicit, required parameter — never read off
`RunState` through a defensive `getattr`. An earlier version of this module
read `state.events` via `getattr(state, "events", None) or []`; that made a
caller who forgot to feed the view fail silently (an empty, "quiet run"
feed, indistinguishable from a run with nothing happening — exactly the
confusion this cockpit exists to remove, and the same failure shape
CLAUDE.md's wiring checklist warns about: a shipped, tested feature wired
to nothing). `app.py` now feeds this view a bounded slice of its own raw
event ring (`CockpitApp.events`, built in Task 7) on every tick the Activity
view is visible — see `CockpitApp._refresh_activity()`. A caller that
forgets to pass `events` gets a loud `TypeError` at the call site instead of
a feed that renders nothing and reports no error.

Two independent caps, never confused with each other:
  - `RING_CAPACITY` — how many of the most recent events this view ever
    turns into `ActivityRow` objects. A 19,000-event log must never
    materialize in full; only the most recent slice is converted, which is
    also the only slice an operator watching a live run cares about.
  - `PAGE_LIMIT` — how many rows `visible_rows()` ever returns for render,
    taken from the most recent end of the (optionally filtered) loaded set.
Both limits are visible on screen, never silent: `filter_badge()` reports
`[matched/loaded]` against the loaded count (not the full log), and
`hidden_count()` is the number of matched rows the page limit is currently
clipping — the footer renders it as `… +N linha(s)`, the same convention
`widgets/roster.py` already uses for its own clipped rows.

Color discipline: `theme.badge()` is the only call site that applies a
style, and it colors only the type badge — never the whole line. The
in-row filter-match highlight is a separate, non-color style (`"reverse"`),
applied only to the matched substring, so "color only the badge" and
"the highlight is additive, not a second color" both stay true at once.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from rich.markup import escape as _escape_markup
from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.css.query import NoMatches
from textual.widget import Widget
from textual.widgets import Input, OptionList, Static
from textual.widgets.option_list import Option

from amaterasu.agent.tui import theme

# How many of the most recent events ever become ActivityRow objects. Bounds
# memory independently of PAGE_LIMIT -- a page-limit-respecting render over
# an unbounded row list would still have paid to build the unbounded list.
RING_CAPACITY = 500

# Never render more than this many rows at once, no matter how many loaded
# rows match the filter -- the hard "a 19k-event log never materializes in
# full" guarantee, enforced at the render boundary.
PAGE_LIMIT = 50

_AGENT_COL = 22


@dataclass
class ActivityRow:
    """One rendered line's worth of data, kept separately from its Rich
    `Text` rendering so `rows_for()` stays a plain, Textual-free function
    (the test seam `Roster.render_text()` established the same split)."""

    ts: str
    agent: str
    type: str
    target: str
    result: str
    badge_style: str
    badge_glyph: str
    raw: dict = field(default_factory=dict)

    def searchable(self) -> str:
        return f"{self.ts} {self.agent} {self.type} {self.target} {self.result}".lower()


def _fmt_time(raw: object) -> str:
    """`"HH:MM:SS"` out of an ISO-ish `ts`, or the raw value verbatim if it
    doesn't look like one -- never raises, never blanks the row."""
    if not isinstance(raw, str) or len(raw) < 19:
        return str(raw) if raw else "--:--:--"
    return raw[11:19]


def _fallback_text(detail: dict, host: str) -> str:
    if not detail:
        return "(sem detalhe)"
    parts = [f"{k}={detail[k]}" for k in sorted(detail)[:3]]
    return ", ".join(parts) if parts else "(sem detalhe)"


def _markup_from_spans(plain: str, spans: list[tuple[int, int, str]]) -> str:
    """Textual markup for `plain`, with each `(start, end, style)` in
    `spans` applied over its range. Slices `plain` at every span boundary
    and, for each slice, joins the styles of every span covering it
    (space-separated, Rich/Textual's own syntax for combining style
    tokens) -- so two spans that overlap (badge color + filter highlight)
    both survive instead of one clobbering the other. Escapes everything
    that isn't already markup syntax; a slice covered by no span is just
    escaped plain text."""
    if not spans:
        return _escape_markup(plain)
    points = sorted({0, len(plain)} | {p for s, e, _ in spans for p in (s, e)})
    parts: list[str] = []
    for a, b in zip(points, points[1:]):
        if a >= b:
            continue
        styles = [st for s, e, st in spans if s <= a < e]
        seg = _escape_markup(plain[a:b])
        parts.append(f"[{' '.join(styles)}]{seg}[/]" if styles else seg)
    return "".join(parts)


# -- per-event-type describers --------------------------------------------
# Each returns (badge_style, badge_glyph, target, result). `badge_style`
# must be a name in `theme.STYLES` -- `theme.badge()` raises otherwise,
# which is deliberate (see theme.py): a silent fallback to an unstyled
# badge here would be indistinguishable from a real NO_COLOR result.

def _d_tool_run(ev: dict, detail: dict, host: str) -> tuple[str, str, str, str]:
    target = detail.get("target") or detail.get("tool") or host
    return ("phase_running", "▸", target,
            f"tool={detail.get('tool', '?')} exit={detail.get('exit', '?')}")


def _d_finding(ev: dict, detail: dict, host: str) -> tuple[str, str, str, str]:
    vclass = detail.get("vuln_class", detail.get("class", "?"))
    summary = str(detail.get("summary", detail.get("title", "")))[:60]
    return ("finding_confirmed", "✓", host, f"{vclass}: {summary}")


def _d_hunt_verdict(ev: dict, detail: dict, host: str) -> tuple[str, str, str, str]:
    outcome = detail.get("outcome", "?")
    style = {"confirmed": "finding_confirmed", "capped": "evidence_weak"}.get(
        outcome, "phase_done")
    return (style, "⚑", detail.get("lead_key", host), f"outcome={outcome}")


def _d_policy_deny(ev: dict, detail: dict, host: str) -> tuple[str, str, str, str]:
    return ("gate_denied", "✗", host,
            detail.get("reason", detail.get("action", "denied")))


def _d_battery_oracle(ev: dict, detail: dict, host: str) -> tuple[str, str, str, str]:
    tier = detail.get("tier", "?")
    style = {"strong": "evidence_strong", "weak": "evidence_weak"}.get(tier, "phase_done")
    target = detail.get("scenario", detail.get("class", host))
    return (style, "⚗", target, f"tier={tier}")


def _d_loop_detected(ev: dict, detail: dict, host: str) -> tuple[str, str, str, str]:
    return ("phase_blocked", "⟲", host, detail.get("kind", "loop"))


def _d_human_needed(ev: dict, detail: dict, host: str) -> tuple[str, str, str, str]:
    return ("phase_blocked", "⚠", host,
            detail.get("reason", detail.get("summary", "human needed")))


def _d_tool_degraded(ev: dict, detail: dict, host: str) -> tuple[str, str, str, str]:
    return ("phase_blocked", "⚠", detail.get("tool", host), "degraded")


def _d_lead_unreachable(ev: dict, detail: dict, host: str) -> tuple[str, str, str, str]:
    return ("evidence_weak", "⊘", detail.get("lead_key", host),
            detail.get("reason", "unreachable"))


def _d_agent_dispatch(ev: dict, detail: dict, host: str) -> tuple[str, str, str, str]:
    return ("agent_starting", "◎", detail.get("agent_id", host), "dispatched")


def _d_llm_call_start(ev: dict, detail: dict, host: str) -> tuple[str, str, str, str]:
    return ("agent_thinking", "◉", host, "llm call started")


def _d_llm_call(ev: dict, detail: dict, host: str) -> tuple[str, str, str, str]:
    cost = detail.get("cost_usd")
    result = f"cost=${cost:.4f}" if isinstance(cost, (int, float)) else "llm call"
    return ("phase_done", "◉", host, result)


def _d_llm_call_aborted(ev: dict, detail: dict, host: str) -> tuple[str, str, str, str]:
    return ("agent_stalled", "✕", host, detail.get("reason", "aborted"))


def _d_phase_change(ev: dict, detail: dict, host: str) -> tuple[str, str, str, str]:
    return ("phase_running", "➜", host, f"-> {detail.get('new', '?')}")


def _d_subsystem(ev: dict, detail: dict, host: str) -> tuple[str, str, str, str]:
    return ("phase_done", "⚙", detail.get("name", host), "subsystem event")


def _d_budget_alloc(ev: dict, detail: dict, host: str) -> tuple[str, str, str, str]:
    return ("phase_done", "$", detail.get("host", host), f"share={detail.get('share', '?')}")


def _d_budget_reclaim(ev: dict, detail: dict, host: str) -> tuple[str, str, str, str]:
    return ("phase_done", "↺", host, f"amount={detail.get('amount', '?')}")


def _d_host_abandoned(ev: dict, detail: dict, host: str) -> tuple[str, str, str, str]:
    return ("phase_blocked", "⛔", detail.get("host", host),
            detail.get("reason", "abandoned"))


def _d_pivot(ev: dict, detail: dict, host: str) -> tuple[str, str, str, str]:
    return ("evidence_weak", "↪", detail.get("lead_key", host), "pivot")


def _d_session_start(ev: dict, detail: dict, host: str) -> tuple[str, str, str, str]:
    return ("phase_running", "●", host, "session start")


# type -> describer. Not every one of the run's 58 types has an entry here
# (see `_describe_generic` below) -- this covers the types `aggregate.py`
# itself special-cases plus the three the old cockpit already showed.
_DESCRIBERS: dict[str, Callable[[dict, dict, str], tuple[str, str, str, str]]] = {
    "tool_run": _d_tool_run,
    "tool_call": _d_tool_run,
    "finding": _d_finding,
    "hunt_verdict": _d_hunt_verdict,
    "policy_deny": _d_policy_deny,
    "battery_oracle": _d_battery_oracle,
    "loop_detected": _d_loop_detected,
    "human_needed": _d_human_needed,
    "tool_degraded": _d_tool_degraded,
    "lead_unreachable": _d_lead_unreachable,
    "agent_dispatch": _d_agent_dispatch,
    "llm_call_start": _d_llm_call_start,
    "llm_call": _d_llm_call,
    "llm_call_aborted": _d_llm_call_aborted,
    "phase_change": _d_phase_change,
    "subsystem": _d_subsystem,
    "budget_alloc": _d_budget_alloc,
    "budget_reclaim": _d_budget_reclaim,
    "host_abandoned": _d_host_abandoned,
    "pivot": _d_pivot,
    "session_start": _d_session_start,
}


def _describe_generic(ev: dict, detail: dict, host: str) -> tuple[str, str, str, str]:
    """The fallback every unmodelled event type gets. `phase_done` is the
    theme's muted/neutral role (deliberately not an alarm color -- an
    unknown type is not inherently bad news); the glyph is a plain bullet.
    The result column surfaces the first few `detail` keys so a reader
    still learns *something* concrete about the event, never a blank row."""
    return ("phase_done", "•", host, _fallback_text(detail, host))


def _describe(ev: dict) -> tuple[str, str, str, str]:
    detail = ev.get("detail") or {}
    host = ev.get("host") or "-"
    fn = _DESCRIBERS.get(ev.get("type") or "")
    if fn is not None:
        return fn(ev, detail, host)
    return _describe_generic(ev, detail, host)


def _row_for(ev: dict) -> ActivityRow:
    style, glyph, target, result = _describe(ev)
    agent = ev.get("agent_id") or ev.get("host") or "-"
    return ActivityRow(
        ts=_fmt_time(ev.get("ts")),
        agent=agent,
        type=ev.get("type") or "?",
        target=str(target),
        result=str(result),
        badge_style=style,
        badge_glyph=glyph,
        raw=ev,
    )


class ActivityView(Widget):
    """The feed. `update(state)` rebuilds the loaded rows from `state`'s
    (possibly absent) raw `events`; `set_filter(text)` narrows what
    `visible_rows()`/`line_texts()` show without touching the loaded set.
    """

    def __init__(
        self,
        *,
        name: str | None = None,
        id: str | None = None,
        classes: str | None = None,
    ) -> None:
        super().__init__(name=name, id=id, classes=classes)
        self._rows: list[ActivityRow] = []
        self._filter_text: str = ""
        # The rows currently mounted in the OptionList, in order, and the
        # filter text their markup was built with. `_sync_list()` diffs the
        # next `visible_rows()` against these to append/evict incrementally.
        self._shown: list[ActivityRow] = []
        self._shown_filter: str = ""

    def compose(self) -> ComposeResult:
        yield Input(placeholder="/ filtra", id="activity-filter")
        yield OptionList(id="activity-list")
        yield Static(id="activity-footer")

    def on_mount(self) -> None:
        # Rows fed before the children were composed were not mounted yet.
        self._sync_list()

    # -- keyboard surface (driven by app.py's bindings) -----------------------

    def focus_list(self) -> None:
        try:
            self.query_one("#activity-list", OptionList).focus()
        except NoMatches:
            pass

    def focus_filter(self) -> None:
        try:
            self.query_one("#activity-filter", Input).focus()
        except NoMatches:
            pass

    def leave_filter(self) -> bool:
        """One `esc`'s worth of backing out of the filter; True if it
        consumed the key. Two distinct layers, dismissed one per call:
        (1) the input has focus -> hand focus back to the list, filter text
        stays applied (so the operator can select among the matches);
        (2) the list has focus but a filter is still applied -> clear it."""
        try:
            box = self.query_one("#activity-filter", Input)
        except NoMatches:
            return False
        if box.has_focus:
            self.focus_list()
            return True
        if self._filter_text:
            self.set_filter("")  # also empties the input box
            return True
        return False

    @on(Input.Changed, "#activity-filter")
    def _filter_changed(self, event: Input.Changed) -> None:
        event.stop()
        self.set_filter(event.value)

    # -- selection ------------------------------------------------------------

    def row_at(self, index: int | None) -> ActivityRow | None:
        if index is None or not 0 <= index < len(self._shown):
            return None
        return self._shown[index]

    def selected_row(self) -> ActivityRow | None:
        try:
            return self.row_at(self.query_one("#activity-list", OptionList).highlighted)
        except NoMatches:
            return None

    # -- pure data path (the test seam; no Textual mount required) ---------

    def rows_for(self, events: list[dict]) -> list[ActivityRow]:
        """Every event in `events`, converted to a row, in order. `events`
        is a required parameter, not read off any state object -- a caller
        that forgets to pass it gets a `TypeError` at the call site, never
        a view that quietly renders nothing. Pure: never mutates `self`,
        never caps -- the caller's own `events` is already whatever slice
        it wants rendered. `update()` is what applies `RING_CAPACITY`."""
        return [_row_for(ev) for ev in events if isinstance(ev, dict)]

    def update(self, events: list[dict]) -> None:
        """Rebuild the loaded rows from `events` (most recent
        `RING_CAPACITY` of them). `events` is required -- see the module
        docstring on why this is an explicit parameter, not a defensive
        `getattr` on some state object."""
        recent = events[-RING_CAPACITY:]
        # Reuse the row already built for the same event dict (the app's ring
        # hands back the same objects tick after tick): row identity is what
        # `_sync_list()` diffs on, and it avoids rebuilding ~500 rows a tick.
        prev = {id(r.raw): r for r in self._rows}
        rows: list[ActivityRow] = []
        for ev in recent:
            if isinstance(ev, dict):
                rows.append(prev.get(id(ev)) or _row_for(ev))
        self._rows = rows
        self._refresh_view()

    def set_filter(self, text: str) -> None:
        self._filter_text = text or ""
        try:
            box = self.query_one("#activity-filter", Input)
            if box.value != self._filter_text:
                box.value = self._filter_text
        except NoMatches:
            pass
        self._refresh_view()

    # -- filter / paging -----------------------------------------------------

    def _matched_rows(self) -> list[ActivityRow]:
        if not self._filter_text:
            return list(self._rows)
        needle = self._filter_text.lower()
        return [r for r in self._rows if needle in r.searchable()]

    def visible_rows(self) -> list[ActivityRow]:
        """The matched rows actually rendered -- the most recent
        `PAGE_LIMIT` of them, never more, regardless of how many loaded
        rows matched."""
        matched = self._matched_rows()
        return matched[-PAGE_LIMIT:]

    def filter_badge(self) -> str:
        """`[matched/loaded]` -- `loaded` is `len(self._rows)` (bounded by
        `RING_CAPACITY`), never the full on-disk event count, so this
        number stays honest about what this view actually holds."""
        return f"[{len(self._matched_rows())}/{len(self._rows)}]"

    def filter_style(self) -> str:
        """`theme.STYLES` role for the filter input. A filter with text but
        zero matches must look dead -- `input_empty` (muted) -- rather than
        reading like an empty run; a filter with matches (or no filter at
        all) reads as a normal/active input."""
        if self._filter_text and not self._matched_rows():
            return "input_empty"
        return "input_active"

    def hidden_count(self) -> int:
        """How many MATCHED rows the page limit is currently clipping.
        `0` means `visible_rows()` is showing everything that matched --
        never claim a truncation that isn't real."""
        return max(0, len(self._matched_rows()) - PAGE_LIMIT)

    # -- rendering -------------------------------------------------------------

    def _line_for(self, row: ActivityRow) -> Text:
        badge = theme.badge(row.badge_style, row.badge_glyph, row.type)
        line = Text()
        line.append(f"{row.ts} ")
        line.append(f"{row.agent:<{_AGENT_COL}} ")
        line.append_text(badge)
        line.append(f"  {row.target}  {row.result}")
        if self._filter_text:
            plain = line.plain
            idx = plain.lower().find(self._filter_text.lower())
            if idx != -1:
                line.stylize("reverse", idx, idx + len(self._filter_text))
        return line

    def line_texts(self) -> list[Text]:
        """`Text` objects for the currently visible rows -- the test seam
        for the color/highlight-span assertions (mirrors
        `Roster.render_text()`'s "no running app required" shape, but keeps
        the `Text` objects rather than flattening to `str` since the spans
        themselves are what the color-discipline tests pin)."""
        return [self._line_for(r) for r in self.visible_rows()]

    def render_text(self) -> str:
        return "\n".join(t.plain for t in self.line_texts())

    def _markup_for(self, row: ActivityRow) -> str:
        """Textual markup for one row, for the real mounted `Static`.

        NOT built from `_line_for`'s `rich.Text` -- `Static.update()` given
        a prebuilt `Text` whose style is a raw `"$accent"`-style token
        crashes (`MissingStyle: '$accent' is not a valid color`): Rich's own
        `Style.parse()` has no notion of a Textual CSS variable. Only
        Textual's own markup-STRING parser (`"[$token]...[/]"`) resolves
        `$token` against the active theme -- the same constraint
        `widgets/roster.py` already works around for the same reason. This
        builds that markup string directly: badge color and the filter
        highlight are each a span over the row's plain text, composed by
        slicing at every span boundary and joining whichever styles cover
        each slice (handles the two spans overlapping, e.g. a filter match
        landing inside the badge text, without losing either style)."""
        badge = theme.badge(row.badge_style, row.badge_glyph, row.type)
        prefix = f"{row.ts} {row.agent:<{_AGENT_COL}} "
        plain = f"{prefix}{badge.plain}  {row.target}  {row.result}"
        spans: list[tuple[int, int, str]] = []
        if badge.style:
            spans.append((len(prefix), len(prefix) + len(badge.plain), badge.style))
        if self._filter_text:
            idx = plain.lower().find(self._filter_text.lower())
            if idx != -1:
                spans.append((idx, idx + len(self._filter_text), "reverse"))
        return _markup_from_spans(plain, spans)

    def _prompt_for(self, row: ActivityRow) -> Option:
        return Option(self._markup_for(row))

    def _refresh_view(self) -> None:
        self._sync_list()
        try:
            box = self.query_one("#activity-filter", Input)
            footer = self.query_one("#activity-footer", Static)
        except NoMatches:
            return
        dead = self.filter_style() == "input_empty"
        box.set_class(dead, "input-empty")
        # `[m/l]` must be escaped: unescaped, Textual's markup parser reads
        # it as a tag and the badge silently vanishes from the screen.
        label = self.filter_badge()
        if dead:
            b = theme.badge("input_empty", "\u2205", label)  # glyph: never color alone
            text = f"[{b.style}]{_escape_markup(b.plain)}[/]" if b.style else _escape_markup(b.plain)
        else:
            text = _escape_markup(label)
        hidden = self.hidden_count()
        if hidden:
            text += f"  \u2026 +{hidden} linha(s)"
        if not self._rows:
            text += "  (sem eventos)"
        footer.update(text)

    # -- incremental list sync ---------------------------------------------------

    def _sync_list(self) -> None:
        """Make the mounted `OptionList` show `visible_rows()` -- by
        APPENDING new rows at the end and EVICTING old ones from the front,
        never `clear_options()` + rebuild on a refresh. That is what lets
        the highlighted row and the scroll position survive a tick.

        The one case that does rebuild is a filter change (every row's
        markup changes: the match highlight moves) or a window that no
        longer overlaps what is mounted (e.g. history reset). Even then the
        highlighted row is re-selected by identity if it is still shown."""
        target = self.visible_rows()
        try:
            ol = self.query_one("#activity-list", OptionList)
        except NoMatches:
            self._shown, self._shown_filter = [], self._filter_text
            return
        shown = self._shown
        hl = ol.highlighted
        selected = shown[hl] if hl is not None and hl < len(shown) else None

        if self._filter_text != self._shown_filter:
            return self._rebuild(ol, target, selected)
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
            # remove_option_at_index() leaves `highlighted` numerically
            # unchanged, so it would now point `evict` rows too late.
            moved = hl - evict
            ol.highlighted = moved if moved >= 0 else None
        self._restore_scroll(ol, at_end, max(0, scroll_y - evict))

    def _rebuild(self, ol: OptionList, target: list[ActivityRow],
                 selected: ActivityRow | None) -> None:
        ol.clear_options()
        ol.add_options([self._prompt_for(r) for r in target])
        self._shown, self._shown_filter = list(target), self._filter_text
        if selected is not None:
            keep = next((i for i, r in enumerate(target) if r is selected), None)
            if keep is not None:
                ol.highlighted = keep
        self._restore_scroll(ol, True, 0)

    def _restore_scroll(self, ol: OptionList, follow_tail: bool, y: int) -> None:
        """Runs after the layout pass that knows the new content height.
        Following the tail when the operator was already at the bottom keeps
        the newest event in view; otherwise hold the same content in place
        (`y` already accounts for rows evicted above the viewport)."""
        def apply() -> None:
            if follow_tail:
                ol.scroll_end(animate=False)
            else:
                ol.scroll_to(y=y, animate=False)
        self.call_after_refresh(apply)
