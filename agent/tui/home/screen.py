"""The Home screen: the cockpit's no-arg entry point.

Task 4 of `docs/superpowers/plans/2026-10-24-tui-home-screen.md`. Composes
Task 1's derived `Brief` (`home.brief`), Task 2's fail-closed `LaunchPlan`
builder (`home.launch`) and `picker.scan_targets`/`is_sandbox_apex` into one
interactive screen. This module holds NO launch-safety logic of its own --
every decision about what is safe to spawn already lives in `home.launch`
(the fail-closed preflight) and `home.brief` (what the facts say); this
module only renders what those return and, on an explicit confirm, hands
`plan.argv` to `spawn_fn` verbatim. The one gate this module itself owns is
procedural, not a safety judgment: `launch.is_launchable(plan)` AND a
keypress on an open confirm card, both required before `spawn_fn` is ever
called -- see `_confirm_card` below, and the Review Focus in the plan
("Nothing spawns without an explicit confirm on a card that shows the exact
argv. One keypress must never start traffic.").

**Deliberate simplifications, named so a reviewer can judge them rather
than discover them:**

- Every row's status/glyph/headline comes from a full
  `brief.brief_for_target()` call (one real read of that target's
  `state.json`/`events.jsonl`), computed per `apex` on mount, on `r`, AND
  on a periodic background tick (`_tick_brief`, Task 6 -- see
  `_recompute_briefs`) so a run that wedges while Home stays open does not
  freeze at its last-known status. `brief.py`'s own docstring describes a
  leaner "bulk path" (`build_brief` called directly per
  `picker.scan_targets` row, skipping the second read `brief_for_target`
  does) for a caller that renders every row on every tick; this screen
  uses the full, provably-correct wrapper throughout rather than
  hand-rolling a second, partial-information read path (which would have
  no `events` list to classify health/blockers from, and would misreport
  "nunca executado" for a target `scan_targets` already proved has a real
  `state.json`). Fine for the handful of local targets this screen lists;
  worth revisiting if that count grows large.
- `home.motion.spinner_frame` is the one piece of real motion this screen
  wires in: every row whose `Brief.status` is live (`_LIVE_STATUSES`) gets
  a trailing frame computed fresh on every render from `self.clock()` and
  `self.env`, with no staged/mount-relative state to go stale -- a
  `TERM=dumb`/`NO_COLOR`/`AMATERASU_TUI_REDUCED_MOTION` environment always
  gets the static resting frame (see `render_list_text`), a
  motion-enabled one varies with the clock. `motion.breathe` and
  `motion.reveal_rows` (a staged row-reveal animation) were deleted
  (Task 8 KILL) rather than kept unwired: with an injected, frozen `clock`
  (the hermetic-test discipline every other module here uses), elapsed
  time never advances, so a reveal gated on it would never leave 0 rows
  shown -- exactly the "stale/blank" failure this plan's own tests
  forbid -- and wiring either safely would need a timer loop whose only
  real justification (the staged reveal) is invisible at this screen's
  typical 2-10 row scale.

Every operator key is handled by a single `on_key` -- there is no
Textual-focusable input anywhere on this screen (no `OptionList`/`Input`),
so nothing else can steal a keypress before this method sees it. A
confirm card, once open, swallows every key itself (`enter` confirms,
`escape`/`q` closes it, a key from `_phase_key`'s vocabulary toggles a
phase while the `phases` card is open, up/down cycles the highlighted row
while the `tool` card is open) -- this is the "one layer" `esc`/`q` closes
per README.md; a second `esc`/`q` with no card open quits the app.
"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Callable, Mapping, Sequence

from rich.markup import escape as _escape_markup
from textual import events
from textual.app import App, ComposeResult, ScreenStackError
from textual.containers import Horizontal, Vertical
from textual.css.query import NoMatches
from textual.widgets import Header, Static

from amaterasu.agent import config, runlock
from amaterasu.agent.tui import liveness, picker, theme
from amaterasu.agent.tui.home import brief as home_brief
from amaterasu.agent.tui.home import launch as home_launch
from amaterasu.agent.tui.home import motion
from amaterasu.agent.tui.home import spawn as home_spawn
from amaterasu.agent.tui.home.launch import LaunchPlan

# Keys that select one of `home_launch.selectable_phases()` while the
# `phases` card is open: digits 1..9 for the first nine phases, then
# lowercase letters a..z for any phase past the ninth. `config.PHASES` has
# grown past 9 tokens (11 today) -- a purely-digit vocabulary left
# `validate`/`report` named on the card but unreachable by any key
# (see `test_every_selectable_phase_is_reachable_by_a_card_key`, which pins
# this against `config.PHASES` growing further). `_phase_key`/
# `_phase_index_for_key` are the single source of truth for this mapping so
# the card text and the key handler can never drift apart again.
_PHASE_DIGIT_KEYS = tuple(str(d) for d in range(1, 10))
_PHASE_LETTER_KEYS = tuple(chr(ord("a") + i) for i in range(26))


def _phase_key(index: int) -> str | None:
    """The single keypress that toggles `selectable_phases()[index]`, or
    `None` once both the digit and letter vocabularies are exhausted (not
    expected at today's 11-phase scale, but this refuses to alias two
    phases onto one key rather than silently doing so)."""
    if index < 0:
        return None
    if index < len(_PHASE_DIGIT_KEYS):
        return _PHASE_DIGIT_KEYS[index]
    letter_index = index - len(_PHASE_DIGIT_KEYS)
    if letter_index < len(_PHASE_LETTER_KEYS):
        return _PHASE_LETTER_KEYS[letter_index]
    return None


def _phase_index_for_key(key: str) -> int | None:
    """Inverse of `_phase_key`, bounded to however many phases actually
    exist -- a letter past the real phase count must not resolve to a
    phantom index."""
    n = len(home_launch.selectable_phases())
    if key in _PHASE_DIGIT_KEYS:
        idx = _PHASE_DIGIT_KEYS.index(key)
    elif key in _PHASE_LETTER_KEYS:
        idx = len(_PHASE_DIGIT_KEYS) + _PHASE_LETTER_KEYS.index(key)
    else:
        return None
    return idx if idx < n else None


# Status values `liveness.compute_status` can return that mean "something
# is actually happening right now" -- the only rows a spinner frame is
# drawn next to. `stalled`/`inactive` never get a frame: a spinner on a
# dead run is exactly the kind of lie `liveness.py` exists to prevent.
_LIVE_STATUSES = frozenset({"active", "thinking", "starting"})


def render_list_text(
    rows: Sequence[dict], briefs: dict, selected_index: int,
    *, now: float = 0.0, env: Mapping[str, str] | None = None,
) -> str:
    """Pure: one line per row -- glyph + apex + phase + liveness badge
    (`liveness.STATUS_LABELS`), the selected row marked with a leading
    `>`. A row with no cached `Brief` yet (should not happen post-rescan,
    but never raises if it does) shows `?` rather than crashing the
    render.

    A row whose status is "live" (`_LIVE_STATUSES`) also gets a trailing
    `motion.spinner_frame(now, env=env)` -- the one piece of real motion
    this screen wires in (see the module docstring for why a staged
    row-reveal animation was deleted rather than left unwired). The frame
    is a pure function of `now`/`env` read fresh on every render, so it
    genuinely differs between a `TERM=dumb`/`NO_COLOR` environment (always
    the static resting frame) and a motion-enabled one (varies with the
    clock), with no staged/mount-relative state to go stale.

    A row whose apex is `picker.is_sandbox_apex` carries a leading
    `SANDBOX` marker (Task 8 survivor 3) -- a live apex never does.
    Deliberately plain text, no brackets/markup punctuation, and not a
    colored badge: the whole list is one `Static` widget rendered from a
    single multi-line string, and `_render_list` escapes the WHOLE result
    as one blob (`rich.markup.escape`, guarding an operator-controlled
    apex name from corrupting the render -- see
    `test_markup_in_apex_name_does_not_break_render`) -- a marker built
    from `[`/`]` would come back out of that escape as a literal
    backslash-bracket pair.
    Styling just this marker would need either a per-row widget (a real
    layout change this task does not make) or switching the whole return
    type to `rich.text.Text` with per-substring escaping, which the audit
    flagged as the other valid shape but a larger blast radius for the
    same requirement ("a sandbox apex is visibly marked"). A plain
    `SANDBOX` word next to the glyph is legible without color; revisit if
    an operator reports it is not."""
    lines: list[str] = []
    for i, row in enumerate(rows):
        apex = str(row.get("apex", ""))
        b = briefs.get(apex)
        glyph = b.glyph if b is not None else "?"
        status_label = (
            liveness.STATUS_LABELS.get(b.status, b.status) if b is not None else "?"
        )
        phase = str(row.get("phase") or "?")
        marker = ">" if i == selected_index else " "
        sandbox_tag = "SANDBOX " if picker.is_sandbox_apex(apex) else ""
        line = f"{marker} {glyph} {sandbox_tag}{apex}  fase:{phase}  {status_label}"
        if b is not None and b.status in _LIVE_STATUSES:
            line += f"  {motion.spinner_frame(now, env=env)}"
        lines.append(line)
    return "\n".join(lines)


def render_brief_text(brief: home_brief.Brief) -> str:
    """Pure: the selected target's brief, as the right pane shows it --
    headline, at most 4 facts, the next move, then any blockers. Every
    piece is already-derived text from `home.brief`; this function adds no
    new claim of its own."""
    lines = [brief.headline]
    for fact in brief.facts:
        lines.append(f"• {fact}")
    lines.append(f"→ {brief.next_move}")
    for blocker in brief.blockers:
        lines.append(f"⚠ {blocker}")
    return "\n".join(lines)


def render_card_text(
    plan: LaunchPlan, *, phase_selection: Sequence[str] = (),
    tool_rows: Sequence[dict] = (), tool_index: int = 0,
) -> str:
    """Pure: the confirm card's whole body -- `plan.summary`, the EXACT
    argv (or the refusal reason, naming it, when `plan.refusal` is set),
    every warning, and, for a `phases` plan, the live phase picker (what
    is selected so far and which key picks which phase -- derived from
    `home_launch.selectable_phases()` and `_phase_key`, never a hand-typed
    range, so a phase added to `config.PHASES` later cannot go silently
    missing OR advertise a key that does not exist); or, for a `tool`
    plan, the tool catalog with the currently highlighted row marked (the
    row `plan` was actually built from -- `argv:` above is always that
    exact row's spawnable command, confirm flag included when it needs
    one, never a different row than what this list highlights)."""
    lines = [f"[{plan.kind}] {plan.summary}"]
    if plan.refusal is not None:
        lines.append(f"recusado: {plan.refusal}")
    else:
        lines.append("argv: " + " ".join(plan.argv))
    if plan.kind in ("hunt", "phases"):
        # Task 9: the one `launch._extra_opts` flag this screen reaches.
        # "--crawl" in plan.argv (not a separate self._extra read) so this
        # line can never say something the argv above does not already
        # show.
        crawl_state = "ativado" if "--crawl" in plan.argv else "desativado"
        lines.append(f"--crawl: {crawl_state} (c alterna)")
    if plan.kind == "phases":
        chosen = ", ".join(phase_selection) if phase_selection else "nenhuma fase selecionada"
        lines.append(f"fases selecionadas: {chosen}")
        phases = home_launch.selectable_phases()
        catalog = ", ".join(
            f"{_phase_key(i) or '?'}={p}" for i, p in enumerate(phases)
        )
        lines.append(f"teclas alternam: {catalog}")
    if plan.kind == "tool":
        if tool_rows:
            lines.append("ferramentas (↑↓ escolhe):")
            for i, row in enumerate(tool_rows):
                marker = ">" if i == tool_index else " "
                name = str(row.get("name") or "?")
                tag = " [confirma]" if row.get("needs_confirm") else ""
                lines.append(f"{marker} {name}{tag}")
        else:
            lines.append("nenhuma ferramenta no catálogo")
        if plan.needs_confirm_flag:
            armed = "--confirm" in plan.argv
            lines.append("--confirm: armado (c)" if armed else
                         "--confirm: não armado -- pressione c para armar")
    for warning in plan.warnings:
        lines.append(f"aviso: {warning}")
    lines.append("↵ confirma  —  esc cancela")
    return "\n".join(lines)


_EMPTY_STATE_TEXT = (
    "nenhum alvo em targets/ ainda — pressione n para iniciar uma hunt"
)
_HINT_BAR_TEXT = (
    "↑↓ navegar · ↵ anexar/lançar · n nova hunt · "
    "p fases · t ferramenta · r rescan · q/esc sair"
)

# Task 6: the brief must not freeze while Home is open. `_rescan` (mount, or
# `r`) pins `now` once; with no timer, a run that wedges AFTER that scan
# keeps rendering its last-known phase/status forever, until the operator
# happens to press `r` -- the exact "wedged run reads as healthy" failure
# the Task 6 brief ruling existed to kill, one layer up, through a frozen
# RENDER instead of a fabricated anchor. Two separate cadences, both reread
# with a fresh `self.clock()` on every tick (never a cached `now`):
# - `_LIST_TICK_S`: the cockpit's own existing poll cadence (`app.py`'s
#   `POLL_INTERVAL`) -- re-renders the list only, so the spinner on a LIVE
#   row actually spins. Skipped entirely when `motion.motion_enabled` is
#   False (TERM=dumb/NO_COLOR/reduced-motion) -- nothing to animate there.
# - `_BRIEF_TICK_S`: a slower cadence that re-derives every row's `Brief`
#   via `brief_for_target` with a fresh `now` -- this is what lets a wedged
#   run's glyph flip to `stalled` with no keypress. Always scheduled, even
#   under TERM=dumb, as the one low-frequency refresh that keeps the
#   STATIC render honest without an operator-visible animation.
# Neither tick disturbs an OPEN confirm card -- the operator's attention is
# on the card's frozen plan/argv, not the background list.
_LIST_TICK_S = 0.3
_BRIEF_TICK_S = 3.0


class HomeApp(App):
    """The Home screen. `selected_apex`/`launched` are read by `__main__`
    after `run()` returns, the same contract shape
    `picker.TargetPickerApp.selected_apex` already established:
    `selected_apex` set + `launched is None` means "attach to this target,
    read-only -- it is either already running, or it has run before and
    `_activate` is reopening it for reading rather than offering a fresh
    launch" (Task 5 fix round 2, Findings 2/4/6: a FINISHED run is a valid
    attach target, not only a live one -- see `_activate` and
    `picker.has_run_history`); both set means "I just confirmed this launch
    plan, spawn it and then attach"; neither set means cancel."""

    CSS_PATH = "home.tcss"

    def __init__(
        self,
        *,
        targets_dir: Path | None = None,
        spawn_fn: Callable[[list[str]], object] | None = None,
        is_running_fn: Callable[[Path], bool] | None = None,
        clock: Callable[[], float] | None = None,
        env: Mapping[str, str] | None = None,
        registry_fn: Callable[[], list[dict]] | None = None,
    ) -> None:
        super().__init__()
        self.targets_dir = Path(targets_dir) if targets_dir else config.TARGETS_DIR
        self.spawn_fn = spawn_fn or home_spawn.default_spawn
        self.is_running_fn = is_running_fn or runlock.is_running
        self.clock = clock or time.time
        self.env = env
        self.registry_fn = registry_fn

        self.selected_apex: str | None = None
        self.launched: LaunchPlan | None = None
        # Set by `_confirm_card` for a `kind="tool"` plan, from whatever
        # `self.spawn_fn` attached to its return value -- `None` when the
        # plan wasn't a tool, or the injected `spawn_fn` didn't attach one
        # (a test double, or a pre-Finding-8 caller). `__main__.main` reads
        # this back to tell the operator where the tool's output landed.
        self.tool_log_path: Path | None = None
        # The reason the log above is `None` (or landed at a FALLBACK path,
        # not the one the card showed) when `self.spawn_fn` is
        # `home_spawn.default_spawn` and its own log setup degraded --
        # `None` means either no log was ever wanted (a hunt/phases launch)
        # or it was opened exactly where expected. `__main__.main` surfaces
        # this to the operator rather than silently losing it.
        self.tool_log_error: str | None = None

        self._rows: list[dict] = []
        self._briefs: dict[str, home_brief.Brief] = {}
        self._index = 0

        self._card_kind: str | None = None
        self._card_plan: LaunchPlan | None = None
        self._phase_selection: list[str] = []
        # Task 9: the one `launch._extra_opts` flag reachable from this
        # screen -- see `_toggle_crawl`. Reset fresh on every hunt/phases
        # card open, same discipline as `_phase_selection`.
        self._extra: dict = {}
        self._tool_rows: list[dict] = []
        self._tool_index = 0
        self._tool_name: str | None = None
        # Task 10: a `needs_confirm` row's `--confirm` flag is NOT in the
        # plan `_refresh_tool_plan` builds until this is armed -- see
        # `_arm_tool_confirm`. Reset on every fresh tool-card open AND on
        # every row cycle (switching to a different, possibly MORE
        # dangerous, tool must re-require the explicit gesture).
        self._tool_confirm_armed = False

        # Task 6 -- set in `on_mount`; `None` until then, and `None`
        # permanently for `_list_timer` under a motion-disabled env (see
        # `_LIST_TICK_S`'s docstring above).
        self._list_timer = None
        self._brief_timer = None

    # -- compose ---------------------------------------------------------

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        yield Horizontal(
            Static(id="target-list"),
            Vertical(Static(id="brief"), id="brief-pane"),
            id="main-split",
        )
        yield Static(_EMPTY_STATE_TEXT, id="empty-state", classes="hidden")
        yield Static(id="confirm-card", classes="hidden")
        yield Static(_HINT_BAR_TEXT, id="hint-bar")

    def on_mount(self) -> None:
        self._rescan()
        self._apply_breakpoint(self.size.width)
        if motion.motion_enabled(self.env):
            self._list_timer = self.set_interval(_LIST_TICK_S, self._tick_list)
        self._brief_timer = self.set_interval(_BRIEF_TICK_S, self._tick_brief)

    def _tick_list(self) -> None:
        if self._card_plan is not None:
            return  # an open card owns the operator's attention, not the list
        self._render_list()

    def _tick_brief(self) -> None:
        if self._card_plan is not None:
            return
        self._recompute_briefs()
        self._render_list()
        self._render_brief()

    def _recompute_briefs(self) -> None:
        """One real read of every current row's `state.json`/`events.jsonl`
        with a FRESH `self.clock()` -- shared by `_rescan` (a fresh row
        list) and `_tick_brief` (the same rows, re-timed) so the two never
        drift into two different brief-derivation paths."""
        now = self.clock()
        self._briefs = {
            str(row["apex"]): home_brief.brief_for_target(
                str(row["apex"]), targets_dir=self.targets_dir, now=now,
                is_running_fn=self.is_running_fn,
            )
            for row in self._rows
        }

    def on_resize(self, event: events.Resize) -> None:
        self._apply_breakpoint(event.size.width)

    def _apply_breakpoint(self, width: int) -> None:
        bp = theme.breakpoint_for(width)
        try:
            screen = self.screen
        except ScreenStackError:
            return
        for cls in ("tiny", "narrow", "compact", "full", "wide"):
            screen.set_class(cls == bp, cls)

    # -- data: scan + per-target brief -----------------------------------

    def _selected_apex(self) -> str | None:
        if not self._rows:
            return None
        return str(self._rows[self._index].get("apex"))

    def _rescan(self) -> None:
        # One disk pass (`picker.scan_all`) partitions every target dir by
        # state.json READABILITY -- readable rows, plus everything else
        # (a never-run scaffold with program.txt/00-scope.md, Finding 7; or
        # a torn state.json that ran before but is unreadable right now,
        # Task 8 survivor 2 re-adjudicated). The two halves are disjoint BY
        # CONSTRUCTION (they come from the same per-apex branch in
        # `scan_all`, not two independently-written existence checks that
        # could drift back out of sync), so this union can never
        # double-list one apex.
        readable, not_readable = picker.scan_all(self.targets_dir)
        self._rows = readable + not_readable
        self._rows.sort(key=lambda r: str(r.get("apex") or ""))
        self._recompute_briefs()
        if self._index >= len(self._rows):
            self._index = max(0, len(self._rows) - 1)
        self._update_empty_state()
        self._render_list()
        self._render_brief()

    # -- rendering ---------------------------------------------------------

    def _update_empty_state(self) -> None:
        has_rows = bool(self._rows)
        try:
            self.query_one("#empty-state", Static).set_class(has_rows, "hidden")
        except NoMatches:
            pass
        try:
            self.query_one("#main-split").display = has_rows
        except NoMatches:
            pass

    def _render_list(self) -> None:
        try:
            widget = self.query_one("#target-list", Static)
        except NoMatches:
            return
        text = render_list_text(
            self._rows, self._briefs, self._index,
            now=self.clock(), env=self.env,
        )
        widget.update(_escape_markup(text))

    def _render_brief(self) -> None:
        try:
            widget = self.query_one("#brief", Static)
        except NoMatches:
            return
        apex = self._selected_apex()
        brief = self._briefs.get(apex) if apex is not None else None
        if brief is None:
            widget.update("")
            return
        widget.update(_escape_markup(render_brief_text(brief)))

    def _render_card(self) -> None:
        try:
            card = self.query_one("#confirm-card", Static)
        except NoMatches:
            return
        if self._card_plan is None:
            card.add_class("hidden")
            card.update("")
            return
        card.remove_class("hidden")
        card.update(
            _escape_markup(render_card_text(
                self._card_plan, phase_selection=self._phase_selection,
                tool_rows=self._tool_rows, tool_index=self._tool_index,
            ))
        )

    # -- selection / navigation --------------------------------------------

    def _move_selection(self, delta: int) -> None:
        if not self._rows:
            return
        self._index = (self._index + delta) % len(self._rows)
        self._render_list()
        self._render_brief()

    # -- cards: open / close / confirm --------------------------------------

    def _open_card(self, plan: LaunchPlan) -> None:
        self._card_kind = plan.kind
        self._card_plan = plan
        self._render_card()

    def _close_card(self) -> None:
        self._card_kind = None
        self._card_plan = None
        self._render_card()

    def _open_hunt_card(self) -> None:
        apex = self._selected_apex()
        if apex is None:
            # No target to launch at all -- the empty-state text tells the
            # operator to press `n`; this must name a real next step rather
            # than silently doing nothing (a fresh checkout or a cleaned
            # `targets/` must not dead-end the operator's very first
            # keypress on this screen).
            self._open_card(LaunchPlan(
                kind="hunt", argv=(), summary="nenhum alvo ainda",
                refusal=(
                    f"nenhum alvo em {self.targets_dir} ainda — crie um com "
                    "./scripts/new-program.sh <apex>, depois pressione n de novo"
                ),
            ))
            return
        # Opening fresh each time: a stale flag from a previous visit to
        # this card must never silently carry over onto a launch the
        # operator did not just choose (same discipline as
        # `_phase_selection` below).
        self._extra = {}
        apex_dir = Path(self.targets_dir) / apex
        plan = home_launch.plan_hunt(
            apex, targets_dir=self.targets_dir, extra=self._extra,
            is_running=self.is_running_fn(apex_dir),
        )
        self._open_card(plan)

    def _open_phase_card(self) -> None:
        apex = self._selected_apex()
        if apex is None:
            return
        # Opening fresh each time: a stale selection from a previous visit
        # to this card must never silently carry over and spawn phases the
        # operator did not just choose.
        self._phase_selection = []
        self._extra = {}
        apex_dir = Path(self.targets_dir) / apex
        plan = home_launch.plan_phases(
            apex, self._phase_selection, targets_dir=self.targets_dir,
            extra=self._extra, is_running=self.is_running_fn(apex_dir),
        )
        self._open_card(plan)

    def _toggle_phase(self, index: int) -> None:
        phases = home_launch.selectable_phases()
        if not (0 <= index < len(phases)):
            return
        name = phases[index]
        if name in self._phase_selection:
            self._phase_selection = [p for p in self._phase_selection if p != name]
        else:
            self._phase_selection = [*self._phase_selection, name]
        apex = self._selected_apex()
        if apex is None:
            return
        apex_dir = Path(self.targets_dir) / apex
        plan = home_launch.plan_phases(
            apex, self._phase_selection, targets_dir=self.targets_dir,
            extra=self._extra, is_running=self.is_running_fn(apex_dir),
        )
        self._open_card(plan)

    def _toggle_crawl(self) -> None:
        """Task 9: the single reachable flag off `launch._extra_opts`'
        allowlist -- `--crawl` is the highest-impact flag per the
        operator's own notes (deep authenticated endpoint harvest; a bare
        apex with no `--crawl` routinely surfaces zero auth_hunt work).
        `c` on an open `hunt`/`phases` card toggles it; the rebuilt plan's
        argv on screen is always exactly what would be spawned, same
        invariant `_refresh_tool_plan` already holds for a tool card."""
        if self._card_kind not in ("hunt", "phases"):
            return
        apex = self._selected_apex()
        if apex is None:
            return
        if self._extra.get("crawl"):
            self._extra = {k: v for k, v in self._extra.items() if k != "crawl"}
        else:
            self._extra = {**self._extra, "crawl": True}
        apex_dir = Path(self.targets_dir) / apex
        if self._card_kind == "hunt":
            plan = home_launch.plan_hunt(
                apex, targets_dir=self.targets_dir, extra=self._extra,
                is_running=self.is_running_fn(apex_dir),
            )
        else:
            plan = home_launch.plan_phases(
                apex, self._phase_selection, targets_dir=self.targets_dir,
                extra=self._extra, is_running=self.is_running_fn(apex_dir),
            )
        self._open_card(plan)

    def _default_tool_index(self, rows: Sequence[dict]) -> int:
        """Never auto-highlight a `needs_confirm` row when a plain one
        exists -- a `tool.yaml` reorder that puts an exploit/write tool at
        index 0 must not become the operator's default `t`-then-`enter`
        target."""
        for i, row in enumerate(rows):
            if not row.get("needs_confirm"):
                return i
        return 0

    def _open_tool_card(self) -> None:
        apex = self._selected_apex()
        if apex is None:
            return
        self._tool_rows = home_launch.launchable_tools(registry_fn=self.registry_fn)
        self._tool_index = self._default_tool_index(self._tool_rows)
        self._tool_confirm_armed = False
        self._refresh_tool_plan(apex)

    def _refresh_tool_plan(self, apex: str) -> None:
        """Build (and open) the plan for whichever row `_tool_index`
        currently highlights, with `confirm=self._tool_confirm_armed`
        (Task 10 -- NOT unconditionally `True`: a `needs_confirm` row's
        `--confirm` must not be in the argv the card shows until the
        operator takes the SECOND, explicit `c` gesture `_arm_tool_confirm`
        is -- `t` -> `down`*n -> `enter` firing an exploit tool's
        `--confirm` on one unsupervised keypress was exactly the bug this
        closes). `plan_tool` only appends `--confirm` when the row both
        needs it AND `confirm` is True, so the argv this renders is still
        byte-identical to the argv `_confirm_card` spawns -- there is no
        separate confirm-time rebuild that could diverge from what the
        card showed, same invariant as before this fix."""
        if not self._tool_rows:
            self._tool_name = None
            self._open_card(LaunchPlan(
                kind="tool", argv=(), summary="nenhuma ferramenta no catálogo",
                refusal="catálogo de ferramentas vazio",
            ))
            return
        row = self._tool_rows[self._tool_index]
        name = str(row.get("name") or "")
        self._tool_name = name or None
        apex_dir = Path(self.targets_dir) / apex
        plan = home_launch.plan_tool(
            name, apex=apex, target=None, targets_dir=self.targets_dir,
            registry_fn=self.registry_fn, confirm=self._tool_confirm_armed,
            is_running=self.is_running_fn(apex_dir),
        )
        self._open_card(plan)

    def _cycle_tool(self, delta: int) -> None:
        if not self._tool_rows:
            return
        apex = self._selected_apex()
        if apex is None:
            return
        self._tool_index = (self._tool_index + delta) % len(self._tool_rows)
        self._tool_confirm_armed = False
        self._refresh_tool_plan(apex)

    def _arm_tool_confirm(self) -> None:
        """Task 10: the second, explicit gesture a `needs_confirm` tool row
        requires before `--confirm` enters the plan's argv at all. A plain
        `enter` on a still-unarmed row is handled by `_confirm_card`'s own
        refusal (naming this key), never a silent spawn."""
        apex = self._selected_apex()
        if apex is None:
            return
        self._tool_confirm_armed = True
        self._refresh_tool_plan(apex)

    def _rebuild_card_plan_if_now_running(self, plan: LaunchPlan) -> LaunchPlan:
        """Close the confirm-time `is_running` TOCTOU (C5): the "already
        running" refusal was previously evaluated only at card-OPEN time
        (`_open_hunt_card`/`_open_phase_card`/`_refresh_tool_plan`) and never
        re-read here, at the single `spawn_fn` call site -- so a second
        orchestrator/tool could grab the apex's runlock in the gap between
        the card opening and the operator's `enter`. `agent/runlock.acquire`
        (F13, Stage 5 correction round) is now the atomic, real backstop
        inside `orchestrator.run()` itself -- a second spawn that slips past
        THIS re-check still gets refused there, with no window left for
        either side to clobber the other's lock. This re-check exists so
        the operator sees that refusal as the Home screen's own launch-time
        message, rather than a spawned-but-immediately-dead child whose
        `SystemExit` the TUI never shows. Re-derive the plan through the SAME
        `home_launch.plan_*` builder that produced it, with a FRESH
        `is_running_fn` read, so a newly-running apex gets `launch`'s own
        refusal text rather than a hand-rolled string here -- never spawns
        a stale plan built against a world that has since changed."""
        apex = self._selected_apex()
        if apex is None or plan.kind not in ("hunt", "phases", "tool"):
            return plan
        apex_dir = Path(self.targets_dir) / apex
        if not self.is_running_fn(apex_dir):
            return plan  # nothing changed -- the plan already on screen still holds
        if plan.kind == "hunt":
            return home_launch.plan_hunt(
                apex, targets_dir=self.targets_dir, extra=self._extra, is_running=True)
        if plan.kind == "phases":
            return home_launch.plan_phases(
                apex, self._phase_selection, targets_dir=self.targets_dir,
                extra=self._extra, is_running=True)
        # kind == "tool"
        name = self._tool_name or ""
        return home_launch.plan_tool(
            name, apex=apex, target=None, targets_dir=self.targets_dir,
            registry_fn=self.registry_fn, confirm=self._tool_confirm_armed,
            is_running=True)

    def _confirm_card(self) -> None:
        plan = self._card_plan
        if plan is None:
            return
        plan = self._rebuild_card_plan_if_now_running(plan)
        if not home_launch.is_launchable(plan):
            # Either the card already named a refusal, or the re-check above
            # just discovered one -- either way, nothing to spawn. Show the
            # (possibly just-rebuilt) refusal and stay open.
            self._card_plan = plan
            self._render_card()
            return
        if plan.kind == "tool" and plan.needs_confirm_flag and "--confirm" not in plan.argv:
            # Task 10: a needs_confirm row's plan is LAUNCHABLE (no
            # plan.refusal -- `plan_tool` itself never refuses on a missing
            # `--confirm`, by design: the unarmed argv IS the honest
            # preview), but this screen's own gate requires the second,
            # explicit `c` gesture before it will actually spawn one. Name
            # it rather than silently spawning the tool WITHOUT --confirm
            # (which the runner would separately reject anyway, but with
            # no explanation on THIS card).
            self._card_plan = LaunchPlan(
                kind="tool", argv=(), summary=plan.summary, warnings=plan.warnings,
                refusal=(f"'{self._tool_name}' precisa de --confirm -- pressione c "
                         "para armar, depois ↵ de novo"))
            self._render_card()
            return
        try:
            proc = self.spawn_fn(list(plan.argv))
        except OSError as exc:
            # Task 8 survivor 1: a spawn failure (log-path setup inside
            # `home.spawn.default_spawn`, or `Popen` itself) must never
            # unwind out of `on_key` and kill the whole TUI. The card stays
            # open naming the failure; `launched`/`selected_apex` stay
            # UNSET so `__main__.main` can never attach a cockpit to a run
            # that never started.
            self._card_plan = LaunchPlan(
                kind=plan.kind, argv=(), summary=plan.summary, warnings=plan.warnings,
                refusal=f"spawn falhou: {exc}")
            self._render_card()
            return
        self.tool_log_path = getattr(proc, "tool_log_path", None)
        self.tool_log_error = getattr(proc, "log_setup_error", None)
        self.launched = plan
        self.selected_apex = self._selected_apex()
        self._close_card()
        self.exit()

    def _activate(self) -> None:
        apex = self._selected_apex()
        if apex is None:
            return
        apex_dir = Path(self.targets_dir) / apex
        if self.is_running_fn(apex_dir) or picker.has_run_history(apex_dir):
            # Already running, or has run before (a real `state.json`/
            # `events.jsonl` on disk): attach read-only. Findings 2/4/6 --
            # a finished run with no live pidfile previously fell through
            # to `_open_hunt_card`, whose only confirmable action is a
            # BRAND NEW hunt (fresh attack traffic) against a target the
            # operator may only want to read; `n` stays the one key that
            # always means "launch", so it's still reachable for that.
            self.selected_apex = apex
            self.exit()
            return
        self._open_hunt_card()

    # -- keys ---------------------------------------------------------------

    async def on_key(self, event: events.Key) -> None:
        key = event.key
        if self._card_kind is not None:
            event.stop()
            event.prevent_default()
            if key == "enter":
                self._confirm_card()
            elif key == "escape":
                self._close_card()
            elif self._card_kind == "phases" and _phase_index_for_key(key) is not None:
                self._toggle_phase(_phase_index_for_key(key))
            elif self._card_kind == "tool" and key in ("up", "down"):
                self._cycle_tool(-1 if key == "up" else 1)
            elif key == "q":
                # README.md: "q/escape close an open card (one layer), or
                # quit with none open" -- only reached once the phase-letter
                # check above has already had first refusal, so a future
                # `config.PHASES` growth past 26 letters that makes "q" a
                # real phase key keeps that meaning instead of this one.
                self._close_card()
            elif key == "c" and self._card_kind in ("hunt", "phases"):
                # Task 9: same future-growth precedence as "q" above -- only
                # reached once the phase-letter check already had first
                # refusal of "c" (today, out of range for 11 phases).
                self._toggle_crawl()
            elif key == "c" and self._card_kind == "tool":
                # Task 10: the second, explicit gesture a needs_confirm
                # tool row requires before --confirm enters the argv.
                self._arm_tool_confirm()
            return

        if key in ("up", "down"):
            event.stop()
            event.prevent_default()
            self._move_selection(-1 if key == "up" else 1)
        elif key == "enter":
            event.stop()
            event.prevent_default()
            self._activate()
        elif key == "n":
            event.stop()
            event.prevent_default()
            self._open_hunt_card()
        elif key == "p":
            event.stop()
            event.prevent_default()
            self._open_phase_card()
        elif key == "t":
            event.stop()
            event.prevent_default()
            self._open_tool_card()
        elif key == "r":
            event.stop()
            event.prevent_default()
            self._rescan()
        elif key in ("q", "escape"):
            event.stop()
            event.prevent_default()
            self.selected_apex = None
            self.launched = None
            self.exit()
