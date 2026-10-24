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
  `state.json`/`events.jsonl`), computed once per `apex` on mount/rescan
  and cached in `self._briefs`. `brief.py`'s own docstring describes a
  leaner "bulk path" (`build_brief` called directly per
  `picker.scan_targets` row, skipping the second read `brief_for_target`
  does) for a caller that renders every row on every tick; this screen
  does neither -- it re-scans only on mount and on `r`, so the full,
  provably-correct wrapper is used throughout rather than hand-rolling a
  second, partial-information read path (which would have no `events`
  list to classify health/blockers from, and would misreport "nunca
  executado" for a target `scan_targets` already proved has a real
  `state.json`). Fine for the handful of local targets this screen lists;
  worth revisiting if that count grows large.
- No animation is wired from `home.motion` here. The plan allows this
  explicitly ("Animation is optional, never load-bearing") and no test in
  this task's own list exercises a mid-animation frame on the Home screen
  itself (only the dumb-terminal/no-color case, which this satisfies
  vacuously by never animating at all). A staged `reveal_rows` tied to a
  real timer was considered and rejected: with an injected, frozen `clock`
  (the hermetic-test discipline every other module here uses), elapsed
  time never advances, so a reveal gated on it would never leave 0 rows
  shown -- exactly the "stale/blank" failure this plan's own tests forbid.
  Wiring it safely needs a wall-clock-independent timer loop that no test
  in this task asks for; left as a follow-up rather than guessed at.

Every operator key is handled by a single `on_key` -- there is no
Textual-focusable input anywhere on this screen (no `OptionList`/`Input`),
so nothing else can steal a keypress before this method sees it. A
confirm card, once open, swallows every key itself (`enter` confirms,
`escape` closes it, a digit toggles a phase while the `phases` card is
open) -- this is the "one layer" `esc` closes per the plan; a second
`esc` with no card open quits the app.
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
from amaterasu.agent.tui.home.launch import LaunchPlan

# Keys 1..9 select one of `home_launch.selectable_phases()` while the
# `phases` card is open -- `config.PHASES` has fewer than 10 tokens today,
# and a 10th would simply be unreachable by a digit key here (named on the
# card itself, never silently dropped -- see `render_card_text`).
_PHASE_DIGIT_KEYS = tuple(str(d) for d in range(1, 10))


def render_list_text(rows: Sequence[dict], briefs: dict, selected_index: int) -> str:
    """Pure: one line per row -- glyph + apex + phase + liveness badge
    (`liveness.STATUS_LABELS`), the selected row marked with a leading
    `>`. A row with no cached `Brief` yet (should not happen post-rescan,
    but never raises if it does) shows `?` rather than crashing the
    render."""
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
        lines.append(f"{marker} {glyph} {apex}  fase:{phase}  {status_label}")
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
    plan: LaunchPlan, *, phase_selection: Sequence[str] = ()
) -> str:
    """Pure: the confirm card's whole body -- `plan.summary`, the EXACT
    argv (or the refusal reason, naming it, when `plan.refusal` is set),
    every warning, and, for a `phases` plan, the live phase picker (what
    is selected so far and which digit key picks which phase -- derived
    from `home_launch.selectable_phases()`, never a hand-typed list, so a
    phase added to `config.PHASES` later cannot go silently missing from
    this card)."""
    lines = [f"[{plan.kind}] {plan.summary}"]
    if plan.refusal is not None:
        lines.append(f"recusado: {plan.refusal}")
    else:
        lines.append("argv: " + " ".join(plan.argv))
    if plan.kind == "phases":
        chosen = ", ".join(phase_selection) if phase_selection else "nenhuma fase selecionada"
        lines.append(f"fases selecionadas: {chosen}")
        phases = home_launch.selectable_phases()
        catalog = ", ".join(f"{i + 1}={p}" for i, p in enumerate(phases))
        lines.append(f"teclas 1-{len(phases)} alternam: {catalog}")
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


def _default_spawn(argv: list[str]):  # pragma: no cover - real detached process
    import subprocess

    return subprocess.Popen(argv, start_new_session=True)


class HomeApp(App):
    """The Home screen. `selected_apex`/`launched` are read by `__main__`
    after `run()` returns, the same contract shape
    `picker.TargetPickerApp.selected_apex` already established:
    `selected_apex` set + `launched is None` means "attach to this
    already-running target"; both set means "I just confirmed this launch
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
        self.spawn_fn = spawn_fn or _default_spawn
        self.is_running_fn = is_running_fn or runlock.is_running
        self.clock = clock or time.time
        self.env = env
        self.registry_fn = registry_fn

        self.selected_apex: str | None = None
        self.launched: LaunchPlan | None = None

        self._rows: list[dict] = []
        self._briefs: dict[str, home_brief.Brief] = {}
        self._index = 0

        self._card_kind: str | None = None
        self._card_plan: LaunchPlan | None = None
        self._phase_selection: list[str] = []
        self._tool_name: str | None = None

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
        self._rows = picker.scan_targets(self.targets_dir)
        now = self.clock()
        self._briefs = {
            str(row["apex"]): home_brief.brief_for_target(
                str(row["apex"]), targets_dir=self.targets_dir, now=now,
                is_running_fn=self.is_running_fn,
            )
            for row in self._rows
        }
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
        text = render_list_text(self._rows, self._briefs, self._index)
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
            _escape_markup(render_card_text(self._card_plan, phase_selection=self._phase_selection))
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
            return
        plan = home_launch.plan_hunt(apex, targets_dir=self.targets_dir)
        self._open_card(plan)

    def _open_phase_card(self) -> None:
        apex = self._selected_apex()
        if apex is None:
            return
        # Opening fresh each time: a stale selection from a previous visit
        # to this card must never silently carry over and spawn phases the
        # operator did not just choose.
        self._phase_selection = []
        plan = home_launch.plan_phases(apex, self._phase_selection, targets_dir=self.targets_dir)
        self._open_card(plan)

    def _toggle_phase(self, digit: str) -> None:
        phases = home_launch.selectable_phases()
        idx = int(digit) - 1
        if not (0 <= idx < len(phases)):
            return
        name = phases[idx]
        if name in self._phase_selection:
            self._phase_selection = [p for p in self._phase_selection if p != name]
        else:
            self._phase_selection = [*self._phase_selection, name]
        apex = self._selected_apex()
        if apex is None:
            return
        plan = home_launch.plan_phases(apex, self._phase_selection, targets_dir=self.targets_dir)
        self._open_card(plan)

    def _open_tool_card(self) -> None:
        apex = self._selected_apex()
        if apex is None:
            return
        tools = home_launch.launchable_tools(registry_fn=self.registry_fn)
        name = str(tools[0].get("name")) if tools else ""
        self._tool_name = name or None
        plan = home_launch.plan_tool(
            name, apex=apex, target=None, targets_dir=self.targets_dir,
            registry_fn=self.registry_fn, confirm=False,
        )
        self._open_card(plan)

    def _confirm_card(self) -> None:
        plan = self._card_plan
        if plan is None:
            return
        if plan.kind == "tool" and plan.needs_confirm_flag:
            # The keypress that confirms THIS card is the operator's
            # explicit confirmation CLAUDE.md requires before `--confirm`
            # is ever appended -- never defaulted on, never implied by the
            # card merely having been opened.
            apex = self._selected_apex()
            if apex is None:
                return
            plan = home_launch.plan_tool(
                self._tool_name or "", apex=apex, target=None,
                targets_dir=self.targets_dir, registry_fn=self.registry_fn,
                confirm=True,
            )
        if not home_launch.is_launchable(plan):
            # The card already names the refusal; nothing to spawn. Stays
            # open so the operator can see why (e.g. select a phase first).
            return
        self.spawn_fn(list(plan.argv))
        self.launched = plan
        self.selected_apex = self._selected_apex()
        self._close_card()
        self.exit()

    def _activate(self) -> None:
        apex = self._selected_apex()
        if apex is None:
            return
        apex_dir = Path(self.targets_dir) / apex
        if self.is_running_fn(apex_dir):
            # Already running: attach, never spawn a second orchestrator
            # for the same apex.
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
            elif self._card_kind == "phases" and key in _PHASE_DIGIT_KEYS:
                self._toggle_phase(key)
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
