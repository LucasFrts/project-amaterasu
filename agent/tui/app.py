"""Live cockpit TUI for an amaterasu hunt run.

Attaches read-only (plus the existing pause/resume/direct controls — no new
state store) to a run's `targets/<apex>/` directory and tails its
`events.jsonl`. This module is the shell: compose, the poll worker, key
bindings and view switching. Everything that renders is a widget —
`widgets/chrome.py` (phase strip + spinner + thinking line + banners),
`widgets/roster.py` (the always-visible host/agent liveness roster — G1:
the operator must see a stalled agent without pressing anything) and
`widgets/statusbar.py` (the fixed three-zone status line). State comes from
`aggregate.Aggregator`, folded incrementally — the poll path never re-parses
the whole event log or recomputes the whole cost report on a tick (that was
105.8ms of every 300ms tick on a real run; see `agent/tui/README.md`).

See `agent/tui/README.md` for what each view shows and the keybindings.
"""
from __future__ import annotations

import itertools
import json
import re
import time
from collections import deque
from pathlib import Path

from rich.markup import escape as _escape_markup
from textual import on, work
from textual.app import App, ComposeResult, ScreenStackError
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.css.query import NoMatches
from textual.widgets import (
    ContentSwitcher,
    DataTable,
    Input,
    Label,
    OptionList,
    Static,
)

from amaterasu.agent import config
from amaterasu.agent.notify import format_alert
from amaterasu.agent.tui import controls, theme
from amaterasu.agent.tui.aggregate import Aggregator, RunState, load_snapshot
from amaterasu.agent.tui.chat import (
    DEFAULT_MODEL as _CHAT_DEFAULT_MODEL,
    Answer,
    ChatSession,
    ChatState,
    ProposedAction,
    execute_confirmed_action,
    log_action,
    resolve_chat_provider,
)
from amaterasu.agent.tui.datasource import EventSource
from amaterasu.agent.tui.liveness import RUN_ENDED_SILENCE_S, STATUS_LABELS, compute_status
from amaterasu.agent.tui.thinking import compose_thinking
from amaterasu.agent.tui.views.activity import ActivityView
from amaterasu.agent.tui.views.activity import RING_CAPACITY as ACTIVITY_VIEW_RING_CAPACITY
from amaterasu.agent.tui.views.cost import CostView
from amaterasu.agent.tui.views.findings import FindingsView
from amaterasu.agent.tui.views.health import HealthView
from amaterasu.agent.tui.views.leads import LeadsView
from amaterasu.agent.tui.views.reasoning import ReasoningView, lane_width_for_terminal, render_chain_text
from amaterasu.agent.tui.views.reasoning import RING_CAPACITY as REASONING_VIEW_RING_CAPACITY
from amaterasu.agent.tui.widgets.chrome import Chrome, _fmt_phase_strip
from amaterasu.agent.tui.widgets.confirm import ConfirmModal
from amaterasu.agent.tui.widgets.credentials import (
    CredentialsModal, is_credentials_actionable)
from amaterasu.agent.tui.widgets.roster import Roster
from amaterasu.agent.tui.widgets.statusbar import StatusBar

# Re-exported for the pre-existing test that imports it from this module
# (test_app_smoke.py:test_phase_strip_lists_config_phases) — the canonical
# implementation now lives in widgets/chrome.py, which is also the phase
# strip's new home per CLAUDE.md's wiring checklist item 5.
_fmt_phase_strip = _fmt_phase_strip

# Bound how many events the cockpit keeps in memory — this is a live tail,
# not a historian; `h` (reset_full) re-reads from byte 0 if the operator
# wants the whole run, but the in-process ring still caps retention.
RING_CAPACITY = 2000

# On-screen cap for the incrementally-appended Thinking line buffer.
# (Activity and Findings each own their own row model and their own cap --
# ActivityView.RING_CAPACITY / views.findings.RING_CAPACITY, respectively.)
THINKING_CAP = 100

POLL_INTERVAL = 0.3  # seconds — within the 250-500ms band the brief asks for.
RESIZE_DEBOUNCE = 0.05  # seconds — ~50ms, per the brief.

_BANNER_TYPES = ("human_needed", "finding")

_SHOW_VIEW_RE = re.compile(r"show_view\('([^']+)'\)")


def _numbered_view_bindings(bindings) -> dict[str, str]:
    """{key: view_id} for every single-digit-keyed `show_view(...)` entry
    in `bindings` (an iterable of `Binding`s). Derived from `BINDINGS`
    itself -- the real routing table action dispatch follows -- instead
    of a hand-maintained duplicate (`VIEW_KEYS`, removed) that could and
    did drift silently out of sync with it (I3: the hint said "1-7 vista"
    while an 8th numbered view, Health, was already live on key "8"; the
    guard tests compared the duplicate to itself, so they passed
    regardless)."""
    out: dict[str, str] = {}
    for b in bindings:
        m = _SHOW_VIEW_RE.match(b.action)
        if b.key.isdigit() and m:
            out[b.key] = m.group(1)
    return out


def _alert_message_for(new_events: list[dict]) -> str | None:
    """Banner text for the most recent alert-worthy event in a poll batch, else None.
    Every human_needed shows a banner (critical or not); confirmed findings too.
    Routine events never do. Desktop paging is a separate, stricter gate (notify).

    NOT wired into the live poll path any more (Task 18) -- this was the
    exact transient-line-the-next-record-overwrites behavior that task
    replaced: a confirmed finding now raises `Chrome`'s own persistent
    banner (`Chrome.on_state()`, called from `_refresh_chrome()`), a
    critical `human_needed` opens the credentials modal
    (`_maybe_open_human_needed_modal()`), and a non-critical `human_needed`
    or an unconfirmed `finding` candidate alerts nowhere at all -- matching
    `agent.notify`'s policy (desktop paging is critical-`human_needed` or
    confirmed-`finding` only; everything else is TUI-only, and this task
    narrows the TUI banner to the same bar). Kept only because
    `test_app_smoke.py` still exercises it directly as a pure formatting
    helper; it is otherwise dead code in this module."""
    message = None
    for ev in new_events:
        etype = ev.get("type")
        if etype not in _BANNER_TYPES:
            continue
        title, body = format_alert(etype, ev.get("host"), ev.get("detail") or {})
        message = f"{title}: {body}"
    return message


class CockpitApp(App):
    """Textual app attached to one live (or finished) hunt run."""

    CSS_PATH = "cockpit.tcss"

    # Descriptions are Portuguese throughout — not just for the (now
    # removed) default `Footer`, but because Textual's own command palette
    # (^p, `ENABLE_COMMAND_PALETTE`) surfaces these same strings
    # independently of any widget this module composes, so they are
    # operator-facing regardless. "thinking-view" (key "2") is labelled
    # "Detalhe", not "Thinking" — it is a stale name from the pre-rebuild
    # cockpit; this view now shows the raw event/evidence a row was
    # expanded from (see `_activity_selected`/`_reasoning_selected`), not a
    # dedicated "thinking" stream (that content lives in the Reasoning view).
    BINDINGS = [
        Binding("1", "show_view('activity-view')", "Atividade"),
        Binding("2", "show_view('thinking-view')", "Detalhe"),
        Binding("3", "show_view('findings-view')", "Achados"),
        Binding("4", "show_view('hosts-view')", "Hosts"),
        Binding("5", "show_view('cost-view')", "Custo"),
        Binding("6", "show_view('reasoning-view')", "Raciocínio"),
        Binding("7", "show_view('leads-view')", "Leads"),
        Binding("8", "show_view('health-view')", "Saúde"),
        Binding("slash", "focus_filter", "Filtrar"),
        Binding("t", "cycle_reasoning_mode", "Modo", show=False),
        Binding("f", "toggle_reasoning_agent_filter", "Filtro agente", show=False),
        Binding("i", "open_chat", "Perguntar", show=False),
        # Next lead's decision chain (wraps); only live while a chain is open.
        Binding("n", "next_chain_lead", "Próx. lead", show=False),
        # Confirms a chat-proposed action (Task 17). priority=True so it
        # reaches the app even while an Input (e.g. the chat input itself)
        # holds focus -- but `check_action` below only lets it through
        # while a card is actually pending, so every OTHER Input's own
        # enter-to-submit behavior (chat question, direct form,
        # credentials fields) is completely unaffected: with no pending
        # action, `check_action` returns False and the key falls through
        # to the focused widget exactly as if this binding didn't exist.
        Binding("enter", "confirm_pending_action", "Confirmar", show=False, priority=True),
        # Acknowledges the persistent confirmed-finding banner (Task 18).
        # Harmless when no alert is up (`Chrome.acknowledge()` is a no-op
        # in that case) -- same "safe to press any time" posture as every
        # other single-letter binding in this list.
        Binding("a", "acknowledge_alert", "Confirmar achado", show=False),
        Binding("p", "pause_run", "Pausar"),
        Binding("r", "resume_run", "Retomar"),
        Binding("d", "toggle_direct_form", "Direto"),
        Binding("h", "toggle_history", "Histórico completo"),
        # Only live (see `check_action`) while the Health view's own
        # `humano` section has a critical, still-actionable `human_needed`
        # on record and the run has not ended -- the one capability the
        # deleted web dashboard had that this cockpit lacked (spec §6.7).
        Binding("c", "open_credentials_modal", "Credenciais", show=False),
        # Swimlane pan. The brief's own vocabulary is "h"/"l", but "h" is
        # already the global "Full history" binding above -- a single
        # `BindingsMap` collapses same-key entries by last-wins per key, it
        # does not dispatch by `check_action` the way distinct keys do (see
        # `Screen.active_bindings`), so reusing "h" here would silently
        # shadow "Full history" everywhere, not just on this view. "["/"]"
        # pan back/forward instead; only active on the Reasoning view in
        # "lanes" mode (`check_action`).
        Binding("left_square_bracket", "pan_reasoning_lanes(60)", "Rolar ←", show=False),
        Binding("right_square_bracket", "pan_reasoning_lanes(-60)", "Rolar →", show=False),
        # priority=True: Screen's own `tab` (focus_next) would otherwise win.
        # check_action() disables it everywhere except the narrow breakpoint.
        Binding("tab", "toggle_roster_overlay", "Painel", show=False, priority=True),
        # I4: the spec's own status-bar mock ends in "? ajuda", but no key
        # ever surfaced one -- 11 bindings in this list are show=False,
        # and the status bar only ever carries a handful. Not priority:
        # same convention every other plain single-letter binding here
        # already follows, so "?" still types normally into a focused
        # Input (chat question, direct form, credentials field) instead
        # of popping the overlay out from under the operator.
        Binding("question_mark", "toggle_help", "Ajuda", show=False),
        Binding("escape", "close_direct_form", "Fechar formulário", show=False),
        Binding("q", "quit", "Sair"),
    ]

    # Derived from BINDINGS itself (I3) -- `BINDINGS` is a plain local name
    # here, still in the class body, so this never needs BINDINGS to be
    # fully-qualified or the class to already be built. A view added or
    # removed above (as Task 13's "leads-view", key "7", or Health's own
    # later key "8" did) can no longer leave the status-bar hint or its
    # own guard tests advertising a stale range -- both now read the same
    # routing table action dispatch follows, so they cannot drift from it
    # OR from each other.
    _VIEW_KEYS = _numbered_view_bindings(BINDINGS)
    _VIEW_RANGE_HINT = f"1-{len(_VIEW_KEYS)} vista" if _VIEW_KEYS else ""
    # Short on purpose: the status bar's right zone never truncates (see
    # widgets/statusbar.py), so a verbose hint string would permanently
    # starve the center zone's budget on any realistic terminal width.
    _STATUS_HINTS = f"{_VIEW_RANGE_HINT}  p pausa  r retoma  d dirige  h hist  q sai"
    # Not folded into _STATUS_HINTS: the right zone never truncates (see
    # widgets/statusbar.py), so a longer hint string permanently starves
    # the center zone's budget on every width, not just narrow ones -- it
    # already broke test_stalled_agent_visible_without_navigating's
    # 80-column default the first time this was tried. `/` to filter is
    # Activity-view-local and discoverable from the filter placeholder
    # itself ("/ filtra").
    # Context-swapped hint set for the narrow breakpoint (40-60 cols), the
    # only width where the roster is hidden and `tab` opens it as an
    # overlay. Kept shorter than _STATUS_HINTS since the bar is at its
    # narrowest here.
    _STATUS_HINTS_NARROW = f"tab roster  {_VIEW_RANGE_HINT}  q sai"
    # Swapped in while a decision chain is open in the Detail pane (`n`
    # only means anything there), so the key is advertised exactly when it
    # works.
    _STATUS_HINTS_CHAIN = f"n próx lead  {_VIEW_RANGE_HINT}  q sai"

    def __init__(self, apex: str, *, targets_dir: Path | None = None,
                 provider=None) -> None:
        super().__init__()
        self.apex = apex
        self.apex_dir = Path(targets_dir) / apex if targets_dir else config.TARGETS_DIR / apex
        self.events_path = self.apex_dir / "events.jsonl"
        # The chat panel's OWN usage ledger (Task 16) -- NEVER `events_path`
        # itself. `provider` is injected (tests pass a `FakeProvider`,
        # always paired with the generic `chat.DEFAULT_MODEL`); when it is
        # `None` (the real run), the provider AND its matching model tier
        # are resolved together, lazily, from `config.DEFAULT_PROVIDER` --
        # see `chat.resolve_chat_provider()` -- so the header the operator
        # reads always describes the provider this run is actually
        # configured to use, never a pinned one that quietly diverges from
        # it. `self._chat_model` stays `None` until that resolution runs
        # (or is set alongside an injected `provider`, below).
        self.cockpit_log_path = self.apex_dir / "cockpit.jsonl"
        self._chat_provider = provider
        # An injected provider (tests) is always paired with the generic
        # cheap-tier label -- it's a test double, so there's no "real
        # provider" to pair it against. `None` means "not yet resolved";
        # `_run_chat_ask` resolves both together on first real use.
        self._chat_model: str | None = _CHAT_DEFAULT_MODEL if provider is not None else None
        # lead_key of the decision chain shown in the Detail pane, or None
        # when it shows anything else. Drives `n` and the hint swap.
        self._chain_lead: str | None = None
        # Critical human_needed records the modal has already surfaced
        # (by event id), so a re-folded history (`h`) cannot reopen it.
        self._surfaced_human_needed: set = set()
        # Task 17: the chat-proposed action currently on the confirm card,
        # or `None` -- the one bit of state `action_confirm_pending_action`
        # and `check_action` both read.
        self._pending_action: ProposedAction | None = None
        # "pausa pendente": `pause_wait` is only CHECKED at phase
        # boundaries (a hunt wave can run for minutes), so a confirmed
        # pause does not take effect the instant `controls.pause()`
        # returns. `_pause_pending` is set the moment a pause is sent and
        # cleared only once a real `"paused"` event lands (emitted by
        # `copilot_control.pause_wait`'s own `emit_fn` the instant the
        # orchestrator actually blocks) -- never on a timer, never
        # optimistically. `_pause_wait_phase` names the boundary it's
        # waiting for, so the status bar never just says "paused" (a
        # claim the data does not yet support) nor sits silent (which
        # would read as "nothing happened").
        self._pause_pending: bool = False
        self._pause_wait_phase: str | None = None
        # Task 17 fix: serializes chat `propose()` calls -- one request
        # in flight at a time, so a second question submitted before the
        # first resolves can never race it for `_pending_action` (which
        # would silently discard the first proposal with no `_log_action`
        # record of the drop). Set the instant a question is accepted;
        # cleared, unconditionally, the instant its answer is applied.
        self._chat_inflight: bool = False
        self.source = EventSource(self.events_path)
        self.events: deque[dict] = deque(maxlen=RING_CAPACITY)
        self._thinking_lines: deque[str] = deque(maxlen=THINKING_CAP)

        self.aggregator: Aggregator | None = None
        self.state: RunState = RunState.empty()
        self._agg_source: EventSource | None = None
        self._last_thinking_text = "idle"
        self._stalled_count = 0
        # I8: nothing in this module (or RunState) populates the wide-
        # breakpoint context panel yet -- spec §11's target theory /
        # current lead / blockers content has no aggregate.py source to
        # read today. Rather than reserve 40 columns + a border for a
        # permanently blank panel, its display is gated on this string
        # being non-empty; it stays "" (and the panel stays hidden) until
        # a real content source exists to set it.
        self._context_panel_text = ""

        self._width = 80
        self._bp = "compact"
        self._resize_timer = None
        self._pending_width = self._width

    # -- layout ------------------------------------------------------------

    def compose(self) -> ComposeResult:
        # No default `Header`/`Footer`: both are replaced by this
        # cockpit's own chrome. `Header` showed only "CockpitApp" + a
        # clock, strictly less useful than `Chrome`'s meta line (apex,
        # elapsed, cost, findings) and phase strip. `Footer` listed every
        # binding's `description` in English — operator-facing chrome
        # must be Portuguese (see BINDINGS above), and it would just
        # duplicate `StatusBar`'s own right-zone hint string
        # (`_STATUS_HINTS`), which is already Portuguese and already
        # width-aware (never truncates). Keeping both widgets and
        # re-translating `Footer` would leave two chrome systems saying
        # the same thing, one of them redundant on every render.
        yield Chrome(id="chrome", width=self._width)
        with Horizontal(id="main-split"):
            yield Roster(id="roster")
            with Vertical(id="content"):
                with ContentSwitcher(initial="activity-view", id="views"):
                    yield ActivityView(id="activity-view")
                    # markup=False: this pane renders three kinds of
                    # remote/model-influenced text verbatim (reasoning
                    # `summary`, a raw event's `json.dumps`, a raw evidence
                    # file) -- none of it is ever meant to carry Rich
                    # markup, and an unmatched bracket in any of them (e.g.
                    # an endpoint path like "[id]") must not raise.
                    yield VerticalScroll(Static(id="thinking-body", markup=False), id="thinking-view")
                    yield FindingsView(id="findings-view")
                    yield DataTable(id="hosts-view")
                    yield CostView(id="cost-view")
                    yield ReasoningView(id="reasoning-view")
                    yield LeadsView(id="leads-view")
                    yield HealthView(id="health-view")
                    # The decision chain owns its OWN surface. It used to
                    # borrow #thinking-body, which `_append_thinking`
                    # rewrites on every reasoning event: on a live run the
                    # chain vanished while `_chain_lead` (and the `n` hint)
                    # stayed set.
                    yield VerticalScroll(Static(id="chain-body"), id="chain-view")
            with Vertical(id="context-panel"):
                yield Static("", id="context-panel-body")
        yield StatusBar(id="statusbar", width=self._width)
        yield Static(
            "terminal muito estreito — redimensione para ao menos 40 colunas",
            id="message-only",
        )
        with Vertical(id="roster-overlay", classes="hidden"):
            yield Label("Hosts/Agentes")
            with VerticalScroll(id="roster-overlay-scroll"):
                yield Static(id="roster-overlay-body")
            yield Static(id="roster-overlay-footer")
        with Vertical(id="direct-form", classes="hidden"):
            yield Label("Dirigir a caça (seed_host obrigatório)")
            yield Input(placeholder="seed_host (obrigatório)", id="direct-host", disabled=True)
            yield Input(placeholder="vuln_class (opcional)", id="direct-vuln", disabled=True)
            yield Input(placeholder="hint (opcional)", id="direct-hint", disabled=True)
        # The topmost transient layer (see `action_close_direct_form`'s
        # layering comment) -- a direct response to a critical
        # `human_needed` alarm, so it takes priority over every other
        # overlay, including the direct form.
        with Vertical(id="cred-modal", classes="hidden"):
            yield CredentialsModal(id="credentials-modal")
        # The TOPMOST transient layer of all (Task 17) -- a chat-proposed
        # action card, opened the instant a proposal with a valid v1
        # action arrives. See `action_close_direct_form`'s layering
        # comment for the full order and why it sits above even the
        # credentials modal.
        with Vertical(id="confirm-modal", classes="hidden"):
            yield ConfirmModal(id="confirm-modal-widget")
        # The help overlay (I4) -- purely informational, no side effect on
        # anything else on screen, so it is checked FIRST in
        # `action_close_direct_form`'s layering (topmost, even above the
        # confirm card): opening/closing it can never interfere with a
        # pending action or any other transient layer's own state.
        with Vertical(id="help-overlay", classes="hidden"):
            yield VerticalScroll(Static(id="help-overlay-body", markup=False))
        # No `yield Footer()` — see the comment above `Chrome` in this method.

    def on_mount(self) -> None:
        self.query_one("#hosts-view", DataTable).add_columns("host", "fase", "saúde")
        self._load_initial_state()
        self._apply_breakpoint(self.size.width)
        self._poll()
        self.set_interval(POLL_INTERVAL, self._poll)
        # Keys 1-5/p/r/d/h/q must reach the app bindings, never a form field.
        self.query_one("#activity-view", ActivityView).focus_list()

    def on_unmount(self) -> None:
        # Cancel a still-pending resize debounce so it never fires after the
        # screen stack is gone (see the `ScreenStackError` guard in
        # `_apply_breakpoint`) -- belt-and-suspenders, the guard alone is
        # enough to not crash, but there is no reason to let a dead timer
        # fire at all once the app is going away.
        if self._resize_timer is not None:
            self._resize_timer.stop()

    # -- initial state / aggregator wiring -----------------------------------

    def _load_initial_state(self) -> None:
        agg = load_snapshot(self.apex, targets_dir=self.apex_dir.parent)
        if agg is None:
            agg = Aggregator()
            agg.cold_fold(self.events_path)
            # I7: wire up the snapshot half of the spec (previously dead --
            # save_snapshot() had no production caller, so load_snapshot()
            # above always returned None and every attach paid the full
            # cold fold). This is exactly the state save_snapshot requires
            # ("a cold_fold with no apply() since"); best-effort -- a
            # snapshot write failure only costs a slower NEXT attach, never
            # this one, so it must not block mounting on it.
            try:
                agg.save_snapshot()
            except Exception:
                pass
        self.aggregator = agg
        self.state = agg.state
        self._agg_source = self._make_agg_source()
        self._refresh_chrome()
        self._refresh_roster()
        self._render_statusbar()

    def _make_agg_source(self) -> EventSource:
        """A tail cursor that continues exactly where the aggregator's last
        full fold (or a loaded snapshot) left off. `datasource.EventSource`
        has no public "resume at a given offset" constructor (it is kept
        unchanged per the brief) — this pokes the same private `_last_size`
        that `EventSource.reset_full()` already manipulates from the
        outside, so a second full pass over the file is never needed just
        to start tailing where the fold stopped."""
        src = EventSource(self.events_path, from_session_start=False)
        src._last_size = self.aggregator._folded_offset or 0
        return src

    # -- polling (off the UI thread) -------------------------------------------

    @work(exclusive=True, thread=True)
    def _poll(self) -> None:
        ring_events = self.source.poll()
        agg_events = self._agg_source.poll() if self._agg_source else []
        self.call_from_thread(self._apply_poll_result, ring_events, agg_events)

    def _apply_poll_result(self, ring_events: list[dict], agg_events: list[dict]) -> None:
        """Runs on the UI thread (via `call_from_thread`). Folds only the
        newly-tailed events — never `telemetry.parse_events` or
        `cost_report.analyze_run` — and routes redraws to the visible view."""
        if ring_events:
            self.events.extend(ring_events)
        if agg_events:
            self.aggregator.apply(agg_events)
            self.state = self.aggregator.state

        if ring_events:
            self._last_thinking_text = compose_thinking(
                ring_events, phase=self.state.phase or None)
            # "pausa pendente" clears only on a REAL `"paused"` event --
            # `copilot_control.pause_wait`'s own `emit_fn`, fired the
            # instant a phase boundary actually blocks -- never on a
            # timer and never just because SOME event arrived. See
            # `_set_pause_pending`'s docstring for why this must not be
            # optimistic.
            if self._pause_pending and any(ev.get("type") == "paused" for ev in ring_events):
                self._pause_pending = False
                self._pause_wait_phase = None

        self._refresh_chrome()
        self._refresh_roster()
        self._render_statusbar()

        if ring_events:
            # Task 18: critical human_needed opens the credentials modal
            # (never a banner); the confirmed-finding banner itself is
            # raised by `_refresh_chrome()` -> `Chrome.on_state()` above,
            # off the full current `self.state.findings`, not off this
            # one poll batch -- so a confirmed finding already on record
            # when the cockpit first attaches is caught too, not only one
            # that arrives after.
            self._maybe_open_human_needed_modal(ring_events)
            self._append_thinking(ring_events)

        current = self.query_one("#views", ContentSwitcher).current
        if current == "activity-view" and ring_events:
            # Tick only the visible view (spec §9 item 4) -- Activity's own
            # update() is cheap (bounded by ACTIVITY_VIEW_RING_CAPACITY), but
            # there is still no reason to pay it while another view is on
            # screen.
            self._refresh_activity()
        elif current in ("hosts-view", "reasoning-view", "leads-view", "health-view"):
            # Unconditional, unlike the ring-event-gated views above. General
            # rule (got wrong twice now): ANY view that renders LIVENESS
            # refreshes on elapsed wall-clock time, never only on event
            # arrival -- an agent crosses the stall threshold by going
            # silent, so a view gated on `ring_events` keeps showing it as
            # healthy for as long as nothing new arrives, which is exactly
            # the window it is actually stalled in. Hosts already got this
            # right; Reasoning's swimlane is the purest case of it in the
            # whole cockpit -- the "■═══" bar growing with ZERO new events
            # is the feature (spec: "visible as geometry without reading a
            # word"), so gating it on `ring_events` (as first shipped, a
            # straight copy of Activity/Cost's pattern) disabled the one
            # thing this mode exists to show. Leads joins this group for the
            # same reason: its in-progress/unfinished distinction is a
            # `run_ended` (liveness) read too (see `views/leads.py`'s GAP #2
            # -- dormant today, since no real lead ever lacks a verdict in
            # `state.leads`, but the rule is "any view that COULD render
            # liveness", not "only once it demonstrably does").
            if current == "hosts-view":
                self._refresh_hosts()
            elif current == "leads-view":
                self._refresh_leads()
            elif current == "health-view":
                # Same reasoning as Leads above: Health's own `travados`
                # section is a `compute_status` read too (Task 14), so it
                # must refresh on elapsed wall-clock time, not only when a
                # new event lands.
                self._refresh_health()
            else:
                self._refresh_reasoning()
        elif current == "chain-view":
            # The open chain is built from Reasoning's cached events, which
            # only refresh while Reasoning is visible -- keep the cache and
            # the rendered chain current while the chain is up, so a live
            # lead's chain fills in as its events arrive.
            self._refresh_reasoning()
            self._rerender_chain()
        elif current == "cost-view" and agg_events:
            self._refresh_cost()
        elif current == "findings-view" and agg_events:
            self._refresh_findings()

    # -- chrome / roster / status bar ------------------------------------------

    def _run_end_evidence(self) -> str | None:
        """How we know the run is over: `"known"` (a `session_end` event is
        on record and no `session_start` has followed it), `"inferred"`
        (no end marker, but every host/agent timestamp is older than
        `RUN_ENDED_SILENCE_S` -- a run that died without saying goodbye),
        or `None` (still live, or too early to say). Known beats inferred:
        an explicit end marker is checked first and needs no silence at
        all, and the banner says which one it is so the operator can tell
        what the cockpit knows from what it guesses.

        A terminal phase (`report`) is deliberately NOT treated as end
        evidence: a run hung inside `report` is a real stall the operator
        must see as one, and reading it as "ended" would hide exactly that.
        `session_end` is the only unambiguous marker the orchestrator
        writes (`orchestrator.py`: `elog.emit("session_end", ...)`).

        The inferred branch reads the LIVE entity state (`self.state.hosts`/
        `agents`), never `RunState.last_event_ts` (the fold's own
        file-level bookkeeping, used for Chrome's duration field) -- an
        entity's timestamps are the one place a caller can legitimately
        update liveness without a full re-fold (tests do this), and the
        folded field would go stale the moment that happens. It also never
        calls `compute_status`, so it cannot form a dependency cycle with
        `compute_status`'s `run_ended` parameter."""
        if self.state.session_ended:
            return "known"
        now = time.time()
        newest: float | None = None
        for store in (self.state.hosts, self.state.agents):
            for ent in store.values():
                for t in (ent.last_event_ts, ent.spawned_ts):
                    if t is not None and (newest is None or t > newest):
                        newest = t
        if newest is None:
            return None
        return "inferred" if (now - newest) > RUN_ENDED_SILENCE_S else None

    def _run_ended(self) -> bool:
        """The ONE answer to "has this run ended", read by every view that
        renders liveness (Chrome banner, Roster, Hosts table, Reasoning's
        tree/lanes/narration) so no two views can ever disagree about it --
        an operator who sees a finished run in the roster and `■ travado`
        after pressing `6` cannot tell which screen is lying, and stops
        trusting both."""
        return self._run_end_evidence() is not None

    def _is_running(self) -> bool:
        now = time.time()
        run_ended = self._run_ended()
        for store in (self.state.hosts, self.state.agents):
            for ent in store.values():
                status, _ = compute_status(ent, now, run_ended=run_ended)
                if status in ("active", "thinking", "starting"):
                    return True
        return False

    def _refresh_chrome(self) -> None:
        running = self._is_running()
        try:
            chrome = self.query_one(Chrome)
        except NoMatches:
            return
        chrome.update(
            self.state, running=running, thinking=self._last_thinking_text,
            apex=self.apex, end_evidence=self._run_end_evidence())
        # Task 18: the confirmed-finding alert is re-derived from the WHOLE
        # current `state.findings` every time chrome refreshes (not just
        # off a freshly-polled batch) -- so a confirmed finding already on
        # record the moment the cockpit attaches raises the banner too,
        # and `Chrome.on_state()`'s own count-vs-acked comparison makes a
        # repeat call here (every tick, whether or not anything changed) a
        # safe no-op once the operator has acknowledged it.
        chrome.on_state(self.state)

    def _maybe_open_human_needed_modal(self, new_events: list[dict]) -> None:
        """Task 18, third trigger: a `human_needed` record marked critical
        opens the credentials modal -- the actionable response this
        cockpit already built for exactly this alarm (`c` /
        `action_open_credentials_modal`, gated on `HealthView.
        has_actionable_human_needed`) -- instead of the old one-line
        banner the next record silently overwrote, leaving the job
        blocked with no visible reason. Fires on NEWLY-tailed events only
        (`new_events`, never the whole history), and never on a finished
        run (nothing is actionable once the job has ended). Does not
        reopen/clobber an already-open modal -- a second critical arriving
        while the operator is mid-response to the first must not blow
        away what they have already typed.

        Still gated on `severity == "critical"` alone for every reason EXCEPT
        the ones `is_credentials_actionable` says are not (Task 6 review
        finding 1, Task 8 round 2): a critical `human_needed` whose remedy is
        proven NOT "type a username/password" -- e.g. `mcp_bridge.py`'s
        `arsenal_mcp_required_but_absent` or `provider.py`'s
        `mcp_bridge_unavailable` -- must never steal the screen with this
        form; it still renders as a badged Health line via the normal
        aggregate/health path, just without the modal and without the
        `has_actionable_human_needed` 'c' hint (see `health.py::_build_humano`).
        `is_credentials_actionable` checks the record's own `detail["remedy"]`
        first, falling back to `credentials.NOT_CREDENTIALS_REASONS` (a
        denylist, not an allowlist) only for a record with no `remedy` --
        see `credentials.py`'s own comment for why a denylist (an allowlist
        would silently stop opening the modal for any reason not yet
        enumerated there, including `test_alerts.py`'s own synthetic
        'captcha' case)."""
        if self._run_ended():
            return
        # Novelty is decided by record identity, never by "this arrived in
        # the batch": `action_toggle_history` rewinds the tail cursor, so
        # the next batch is the WHOLE history, and a record the operator
        # already handled must not reopen the modal. (`Chrome` gets the
        # same property from re-deriving its count off `state.findings`.)
        fresh = False
        for ev in new_events:
            if ev.get("type") != "human_needed":
                continue
            detail = ev.get("detail") or {}
            if detail.get("severity") != "critical":
                continue
            if not is_credentials_actionable(detail):
                continue
            key = ev.get("id") or (ev.get("ts"), ev.get("host"), detail.get("reason"))
            if key in self._surfaced_human_needed:
                continue
            self._surfaced_human_needed.add(key)
            fresh = True
        # One modal per batch on purpose: several new criticals share the
        # same credentials modal and the same remedy, so opening it once
        # (not once per record) is intended.
        if not fresh:
            return
        try:
            already_open = "hidden" not in self.query_one("#cred-modal").classes
        except NoMatches:
            return
        if not already_open:
            self.action_open_credentials_modal()

    def action_acknowledge_alert(self) -> None:
        try:
            self.query_one(Chrome).acknowledge()
        except NoMatches:
            pass

    def _refresh_roster(self) -> None:
        try:
            roster = self.query_one(Roster)
        except NoMatches:
            return
        roster.update(self.state, run_ended=self._run_ended())
        self._stalled_count = roster.stalled_count
        try:
            self.query_one("#roster-overlay-body", Static).update(roster.markup_text)
            overlay_scroll = self.query_one("#roster-overlay-scroll")
            overlay_footer = self.query_one("#roster-overlay-footer", Static)
        except NoMatches:
            return
        hidden = Roster.hidden_row_count(len(roster.markup_text.split("\n")),
                                          overlay_scroll.size.height)
        overlay_footer.update(f"… +{hidden} linha(s) — role para ver" if hidden else "")

    def _render_statusbar(self) -> None:
        try:
            bar = self.query_one(StatusBar)
        except NoMatches:
            return
        left = f"● {self.state.phase or 'idle'}"
        if self._pause_pending:
            # Highest priority, over stall count and the thinking line:
            # a pause has been SENT but not yet taken effect (`pause_wait`
            # only checks at phase boundaries, and a hunt wave can run for
            # minutes) -- the bar must say so explicitly, naming the
            # boundary it is waiting for, rather than staying silent
            # (which reads as "nothing happened") or claiming "pausado"
            # (a state the data does not yet support).
            center = f"pausa pendente — aguardando fim de {self._pause_wait_phase or self.state.phase or '?'}"
        elif self._stalled_count:
            unidade = "travado" if self._stalled_count == 1 else "travados"
            center = f"{self._stalled_count} {unidade}"
        elif self.state.event_count == 0:
            center = "aguardando eventos"
        else:
            center = self._last_thinking_text
        hints = self._STATUS_HINTS_NARROW if self._bp == "narrow" else self._STATUS_HINTS
        if self._chain_open():
            hints = self._STATUS_HINTS_CHAIN
        bar.update(left=left, center=center, right=hints)

    # -- incremental content views ----------------------------------------------

    def _refresh_activity(self) -> None:
        """Feed `ActivityView` the most recent
        `ACTIVITY_VIEW_RING_CAPACITY` events out of `self.events` (the raw,
        all-type ring Task 7 built). `self.events` is a `deque` that can
        hold up to `RING_CAPACITY` (2000) entries; a `deque` has no slice
        support, and `list(self.events)` would copy the WHOLE ring every
        tick just to throw most of it away. `itertools.islice` over
        `reversed(self.events)` instead walks only the `ACTIVITY_VIEW_
        RING_CAPACITY` (500) most recent entries from the right end -- the
        bounded slice the wiring is required to pass, never a full copy."""
        try:
            view = self.query_one("#activity-view", ActivityView)
        except NoMatches:
            return
        recent = list(itertools.islice(reversed(self.events), ACTIVITY_VIEW_RING_CAPACITY))
        recent.reverse()
        view.update(recent)

    def _append_thinking(self, new_events: list[dict]) -> None:
        added = False
        for ev in new_events:
            if ev.get("type") != "reasoning":
                continue
            detail = ev.get("detail") or {}
            self._thinking_lines.append(
                f"[{ev.get('ts', '?')}] {ev.get('host') or '-'}: {detail.get('summary', '')}")
            added = True
        if not added:
            return
        self.query_one("#thinking-body", Static).update(
            "\n".join(self._thinking_lines) if self._thinking_lines
            else "(nenhum evento de raciocínio registrado)")

    def _refresh_findings(self) -> None:
        """Feed `FindingsView` the current `self.state` (`RunState`
        carries `findings` already folded by the aggregator — see
        `views/findings.py`'s module docstring for why this view takes
        the whole state rather than a raw event slice, unlike Activity)."""
        try:
            view = self.query_one("#findings-view", FindingsView)
        except NoMatches:
            return
        view.update(self.state)

    def _refresh_leads(self) -> None:
        """Feed `LeadsView` the current `self.state` plus the same single
        `run_ended` answer every liveness-rendering view reads (see
        `_run_ended`'s own docstring on why no two views may compute this
        independently)."""
        try:
            view = self.query_one("#leads-view", LeadsView)
        except NoMatches:
            return
        view.update(self.state, run_ended=self._run_ended())

    def _refresh_health(self) -> None:
        """Feed `HealthView` the current `self.state` plus the same
        single `run_ended` answer every liveness-rendering view reads
        (see `_refresh_leads` above, same convention)."""
        try:
            view = self.query_one("#health-view", HealthView)
        except NoMatches:
            return
        view.update(self.state, run_ended=self._run_ended())

    def _refresh_hosts(self) -> None:
        table = self.query_one("#hosts-view", DataTable)
        table.clear()
        now = time.time()
        run_ended = self._run_ended()
        for host_id in sorted(self.state.hosts):
            ent = self.state.hosts[host_id]
            status, ctx = compute_status(ent, now, run_ended=run_ended)
            # Portuguese word, never the raw English status token. An
            # entity that is inactive because the RUN ended (its context
            # says "encerrado ...") reads "encerrado", not the generic
            # "inativo" an entity that finished on its own gets.
            label = ("encerrado" if status == "inactive" and ctx.startswith("encerrado")
                     else STATUS_LABELS[status])
            table.add_row(host_id, ent.phase, label)

    def _refresh_cost(self) -> None:
        """Feed `CostView` the current `self.state`. No `run_ended`: its
        quantities are running totals, identical live or final. Replaces the old
        inline pane that labelled `len(cost.top_calls)` "llm calls" (a
        capped top-10 slice, not the real count) and discarded 9 other
        already-computed `CostState` fields -- see `views/cost.py`."""
        try:
            view = self.query_one("#cost-view", CostView)
        except NoMatches:
            return
        view.update(self.state)

    def _refresh_reasoning(self) -> None:
        """Feed `ReasoningView` the most recent `REASONING_VIEW_RING_CAPACITY`
        raw events out of `self.events` -- same bounded-slice reasoning as
        `_refresh_activity()` (a `deque` has no slice support; walking
        `reversed(self.events)` via `itertools.islice` avoids copying the
        whole ring just to discard most of it). `width` scales the
        swimlane's time window to the real terminal (`self._width`) instead
        of the module's `DEFAULT_LANE_WIDTH` fallback -- see
        `lane_width_for_terminal`."""
        try:
            view = self.query_one("#reasoning-view", ReasoningView)
        except NoMatches:
            return
        recent = list(itertools.islice(reversed(self.events), REASONING_VIEW_RING_CAPACITY))
        recent.reverse()
        evidence = self._run_end_evidence()
        view.update(
            recent, width=lane_width_for_terminal(self._width),
            run_ended=evidence is not None, run_end_known=evidence == "known")

    # -- responsive breakpoints -------------------------------------------------

    def on_resize(self, event) -> None:
        self._pending_width = event.size.width
        if self._resize_timer is not None:
            self._resize_timer.stop()
        self._resize_timer = self.set_timer(RESIZE_DEBOUNCE, self._debounced_resize)

    def _debounced_resize(self) -> None:
        self._apply_breakpoint(self._pending_width)

    def _apply_breakpoint(self, width: int) -> None:
        self._width = width
        bp = theme.breakpoint_for(width)
        self._bp = bp
        try:
            screen = self.screen
        except ScreenStackError:
            # The debounce timer (`RESIZE_DEBOUNCE` after `on_resize`) can
            # still be pending when the app is torn down mid-test (or on a
            # real quit) -- the chrome/status-bar height fix below made an
            # extra resize pass fire during initial layout settling on some
            # terminal sizes, which is enough to outlive a short-lived test
            # app's screen stack. Nothing left to restyle once there is no
            # screen; bail out quietly rather than letting the pending
            # timer crash an otherwise-finished run.
            return
        for cls in ("tiny", "narrow", "compact", "full", "wide"):
            screen.set_class(cls == bp, cls)
        if bp != "narrow":
            # Leaving the narrow band (e.g. resizing up past 60 columns) must
            # not strand an open overlay on top of the now-inline roster, and
            # returning to narrow later should start closed.
            try:
                self.query_one("#roster-overlay").add_class("hidden")
            except NoMatches:
                pass
        try:
            self.query_one("#message-only", Static).display = (bp == "tiny")
        except NoMatches:
            pass
        try:
            # I8: never show the panel blank -- see the field's own
            # comment in __init__.
            self.query_one("#context-panel").display = (
                bp == "wide" and bool(self._context_panel_text)
            )
        except NoMatches:
            pass
        try:
            self.query_one("#roster").styles.width = theme.roster_width(width)
        except NoMatches:
            pass
        try:
            chrome = self.query_one(Chrome)
        except NoMatches:
            chrome = None
        if chrome is not None:
            chrome.width_hint = width
            self._refresh_chrome()
        try:
            bar = self.query_one(StatusBar)
        except NoMatches:
            bar = None
        if bar is not None:
            bar.width_hint = width
            self._render_statusbar()
        try:
            if self.query_one("#views", ContentSwitcher).current == "reasoning-view":
                self._refresh_reasoning()
        except NoMatches:
            pass

    # -- actions -------------------------------------------------------------

    def action_show_view(self, view_id: str) -> None:
        self.query_one("#views", ContentSwitcher).current = view_id
        if view_id == "activity-view":
            self._refresh_activity()
        elif view_id == "hosts-view":
            self._refresh_hosts()
        elif view_id == "cost-view":
            self._refresh_cost()
        elif view_id == "reasoning-view":
            self._refresh_reasoning()
        elif view_id == "findings-view":
            self._refresh_findings()
        elif view_id == "leads-view":
            self._refresh_leads()
        elif view_id == "health-view":
            self._refresh_health()
        self._focus_view(view_id)

    def _focus_view(self, view_id: str) -> None:
        """(Re)focus the widget `view_id`'s content actually wants focus,
        right after a view switch.

        GENERAL bug, not Reasoning-specific (first framed too narrowly in
        this module's own history: fixed only for `reasoning-view`, then
        caught on review reproducing it identically by switching to Hosts
        with Reasoning never involved at all). `ContentSwitcher.current`
        only toggles CSS `display`; it does not touch the focus chain. The
        widget that had focus before the switch (typically Activity's
        `#activity-list` OptionList, or its `#activity-filter` Input once
        `/` has been pressed) stops being displayed, and Textual's own
        focus-reassignment -- triggered once, at the moment that widget
        blurs -- picks "the next focusable widget in DOM order" with no
        regard for `display: none`, which on this screen is always
        `#activity-filter` (the first focusable widget composed). An
        `Input` then swallows every single-key binding ("1".."6", "p",
        "r", "d", "t", "[", "]", ...) as typed text instead of letting it
        reach the app-level action. Confirmed empirically (see Task 9's
        fix-round-1 report) that the steal is exactly one reassignment at
        switch time, not a recurring idle re-grab: explicitly (re)focusing
        here, once, is enough and it sticks."""
        try:
            if view_id == "activity-view":
                self.query_one("#activity-view", ActivityView).focus_list()
            elif view_id == "hosts-view":
                self.query_one("#hosts-view", DataTable).focus()
            elif view_id == "findings-view":
                self.query_one("#findings-view", FindingsView).focus_list()
            elif view_id == "leads-view":
                self.query_one("#leads-view", LeadsView).focus_list()
            elif view_id == "reasoning-view":
                self.query_one("#reasoning-view", ReasoningView).focus_list()
            else:
                # thinking-view / cost-view / health-view: plain text bodies,
                # nothing meaningful to focus -- clearing focus explicitly still
                # prevents the steal (confirmed empirically: an explicit
                # `set_focus(None)` sticks exactly like an explicit
                # `.focus()` call does).
                self.screen.set_focus(None)
        except NoMatches:
            pass

    def action_pause_run(self) -> None:
        controls.pause(self.apex_dir)
        self._set_pause_pending(True)
        self._set_error("")

    def action_resume_run(self) -> None:
        controls.resume(self.apex_dir)
        self._set_pause_pending(False)
        self._set_error("")

    def _set_pause_pending(self, pending: bool) -> None:
        self._pause_pending = pending
        self._pause_wait_phase = (self.state.phase or None) if pending else None
        self._render_statusbar()

    def action_toggle_history(self) -> None:
        # I9: the chat panel's own cost/answer counters are accumulated
        # ONLY by `_apply_chat_answer` (there is no `events.jsonl` event
        # for a chat answer, so no re-fold of the file can ever recover
        # them) -- carry them across the fresh Aggregator, or `h` would
        # silently reset "N respostas" back to zero mid-session.
        prior_chat_cost_usd = (self.aggregator.state.cost.chat_cost_usd
                                if self.aggregator is not None else None)
        prior_chat_answers = (self.aggregator.state.cost.chat_answers
                               if self.aggregator is not None else 0)
        self.source.reset_full()
        self.events.clear()
        self._thinking_lines.clear()
        self.query_one("#activity-view", ActivityView).update([])
        self.aggregator = Aggregator()
        self.aggregator.cold_fold(self.events_path)
        # I7: this re-fold is the other exact "cold fold with no apply()
        # since" state save_snapshot requires -- see _load_initial_state's
        # own comment. Best-effort for the same reason.
        try:
            self.aggregator.save_snapshot()
        except Exception:
            pass
        self.aggregator.state.cost.chat_cost_usd = prior_chat_cost_usd
        self.aggregator.state.cost.chat_answers = prior_chat_answers
        self.state = self.aggregator.state
        self._refresh_findings()
        self._refresh_leads()
        self._agg_source = self._make_agg_source()
        self._poll()

    def _set_direct_form(self, show: bool) -> None:
        form = self.query_one("#direct-form")
        form.set_class(not show, "hidden")
        for field_id in ("#direct-host", "#direct-vuln", "#direct-hint"):
            self.query_one(field_id, Input).disabled = not show
        if show:
            self.query_one("#direct-host", Input).focus()
        else:
            self.query_one("#activity-view", ActivityView).focus_list()

    def _set_credentials_modal(self, show: bool) -> None:
        self.query_one("#cred-modal").set_class(not show, "hidden")
        modal = self.query_one("#credentials-modal", CredentialsModal)
        if show:
            modal.open_for(self.apex_dir)
            modal.focus_first()
        else:
            self.screen.set_focus(None)

    def action_open_credentials_modal(self) -> None:
        # Topmost transient layer EXCEPT the confirm card (Task 17) --
        # opening it must not leave any OTHER transient layer up at the
        # same time, same invariant `action_toggle_direct_form` already
        # enforces for the direct form vs. the roster overlay. This is
        # the direction that was previously unguarded: `_open_confirm`
        # already hides `#cred-modal` on ITS way in, but nothing hid the
        # confirm card on CREDENTIALS's way in -- the exact shape of bug
        # this branch already shipped once (Task 7: `tab` was gated
        # against the direct form, but the form opened unconditionally,
        # so both could end up open at once). Here the stakes are higher
        # than that one: a pending confirm card EXECUTES on `↵`, so a
        # critical human_needed arriving while one is up must DECLINE it
        # outright, not merely hide it -- leaving it pending-but-hidden
        # would let it silently resurface and get confirmed well after
        # the operator last read the target it named.
        if "hidden" not in self.query_one("#confirm-modal").classes:
            self._close_confirm(
                refocus=False, decline_reason="substituída por alerta crítico")
        for overlay_id in ("#help-overlay", "#direct-form", "#roster-overlay"):
            try:
                self.query_one(overlay_id).add_class("hidden")
            except NoMatches:
                pass
        self._set_credentials_modal(True)

    @on(Input.Submitted, "#cred-A-username")
    @on(Input.Submitted, "#cred-A-password")
    @on(Input.Submitted, "#cred-A-note")
    @on(Input.Submitted, "#cred-B-username")
    @on(Input.Submitted, "#cred-B-password")
    @on(Input.Submitted, "#cred-B-note")
    def _submit_credentials_modal(self, event: Input.Submitted) -> None:
        # `creds` is collected straight off the mounted Input widgets and
        # handed to `submit()` -- never logged, never stashed on `self`,
        # never echoed anywhere but the modal's own fields and its own
        # static-message error line (see widgets/credentials.py's module
        # docstring: not telemetry).
        modal = self.query_one("#credentials-modal", CredentialsModal)
        problems = modal.submit_form()
        if problems:
            return
        self._set_credentials_modal(False)
        self._set_error("")

    def action_toggle_direct_form(self) -> None:
        show = "hidden" in self.query_one("#direct-form").classes
        if show:
            # Symmetric with `_apply_breakpoint`'s force-close on resize:
            # opening the direct form must not leave the roster overlay up
            # at the same time -- only one transient layer is ever open at
            # once (the same invariant `esc`'s layering already assumes).
            try:
                self.query_one("#roster-overlay").add_class("hidden")
            except NoMatches:
                pass
        self._set_direct_form(show)

    def action_toggle_help(self) -> None:
        """`?`: a live list of every binding that actually works RIGHT
        NOW (`Screen.active_bindings`, already `check_action`-filtered —
        a Reasoning-only key does not show up while, say, Findings is
        open), so this can never advertise a key that would then do
        nothing. Purely read-only; opening/closing it never touches any
        other overlay's state, which is why it is the topmost `esc`
        layer (see `action_close_direct_form` below)."""
        overlay = self.query_one("#help-overlay")
        opening = "hidden" in overlay.classes
        if opening:
            lines = [
                f"{key}  {ab.binding.description or ab.binding.action}"
                for key, ab in sorted(self.screen.active_bindings.items())
                if ab.enabled
            ]
            text = "\n".join(lines) if lines else "(nenhuma tecla ativa agora)"
            self.query_one("#help-overlay-body", Static).update(text)
        overlay.set_class(not opening, "hidden")

    def action_close_direct_form(self) -> None:
        # Layering, topmost first: the help overlay (I4) is purely
        # informational and never interferes with any other layer's own
        # state, so it is dismissed before even the confirm card. Next:
        # the chat-action confirm card (Task 17)
        # sits ABOVE even the credentials modal -- it is the most
        # recently surfaced, single-purpose overlay (a direct response to
        # the operator's OWN most recent chat question), so it is the
        # FIRST thing one `esc` dismisses. `esc` here means DECLINE: the
        # pending action is dropped, never executed -- same "back out of
        # the transient layer" meaning as every layer below, just with a
        # sharper consequence (a dropped proposal vs. a merely-closed
        # form). Full order, topmost first: help overlay, confirm card,
        # credentials modal, direct form, the Reasoning view's chat mode
        # (Task 16 -- `i`), roster overlay (narrow breakpoint), decision
        # chain / Findings popup (peers -- `ContentSwitcher` shows exactly
        # one at a time), Activity filter.
        if "hidden" not in self.query_one("#help-overlay").classes:
            self.query_one("#help-overlay").add_class("hidden")
            return
        if "hidden" not in self.query_one("#confirm-modal").classes:
            self._close_confirm(decline_reason="recusada pelo operador (esc)")
            return
        if "hidden" not in self.query_one("#cred-modal").classes:
            self._set_credentials_modal(False)
            return
        # Layering, topmost first: the direct form (it holds focus and input)
        # closes before the roster overlay does, so one `esc` never dismisses
        # two things at once. With the form already closed, `esc` closes an
        # open overlay -- the same "back out of the transient layer" meaning.
        if "hidden" not in self.query_one("#direct-form").classes:
            self._set_direct_form(False)
            return
        # Next layer: the Reasoning view's chat mode (Task 16). `esc` backs
        # out of it to "tree" -- the same "back out of the transient layer"
        # meaning as every layer above, even though chat is a MODE of
        # `ReasoningView` rather than its own overlay widget.
        if self._on_reasoning_view():
            rview = self.query_one("#reasoning-view", ReasoningView)
            if rview.mode == "chat":
                rview.mode = "tree"
                self._refresh_reasoning()
                return
        overlay = self.query_one("#roster-overlay")
        if self._bp == "narrow" and "hidden" not in overlay.classes:
            overlay.add_class("hidden")
            return
        # Next layer, peer to the decision chain: the Findings popup. Only
        # meaningful while Findings is the visible view (the chain and the
        # popup can never both be open -- `ContentSwitcher` shows exactly
        # one view at a time). `FindingsView.on_escape()` is Task 12's own
        # layered-escape contract ("esc closes the popup, then quits"):
        # with a popup open it closes it and consumes the key (return,
        # same as every other layer above); with no popup open it reports
        # nothing left for IT to dismiss, and this is the one view with no
        # further layer beneath it (unlike Activity's filter below), so
        # the "then quits" half is enacted here, not inside the view.
        if self.query_one("#views", ContentSwitcher).current == "findings-view":
            view = self.query_one("#findings-view", FindingsView)
            if view.on_escape():
                return
            self.action_quit()
            return
        # Lowest layer: the Activity filter. It is a mode of the view, not a
        # transient overlay, so it backs out LAST -- and in two steps of its
        # own (leave the input, then clear the applied filter), still one
        # layer per `esc`.
        if self.query_one("#views", ContentSwitcher).current == "activity-view":
            self.query_one("#activity-view", ActivityView).leave_filter()

    def action_focus_filter(self) -> None:
        self.query_one("#activity-view", ActivityView).focus_filter()

    def action_cycle_reasoning_mode(self) -> None:
        self.query_one("#reasoning-view", ReasoningView).cycle_mode()

    def action_pan_reasoning_lanes(self, delta_s: float) -> None:
        self.query_one("#reasoning-view", ReasoningView).pan(delta_s)

    def action_toggle_reasoning_agent_filter(self) -> None:
        self.query_one("#reasoning-view", ReasoningView).toggle_narrative_agent_filter()

    def action_open_chat(self) -> None:
        self.query_one("#reasoning-view", ReasoningView).open_chat()

    @on(Input.Submitted, "#reasoning-chat-input")
    def _submit_chat_question(self, event: Input.Submitted) -> None:
        question = event.value.strip()
        input_widget = self.query_one("#reasoning-chat-input", Input)
        input_widget.value = ""
        if not question:
            return
        if self._chat_inflight or self._pending_action is not None:
            # Serialized, not raced (Task 17 fix, widened on re-review):
            # locked for the WHOLE life of a proposal -- the provider
            # call AND the card still awaiting a decision -- not just the
            # request itself. The narrower lock (request-only) left a
            # window open: once an answer landed and the input
            # re-enabled, a second question while the first card was
            # still up could overwrite `_pending_action` unlogged, the
            # exact gap this task closed in `_open_confirm`/`_close_
            # confirm`, just reopened one step later. One proposal in
            # flight (request OR card) at a time; the input stays
            # disabled (see below / `_set_chat_input_enabled`) for the
            # duration, so this branch is a defensive backstop, not the
            # primary guard.
            return
        self._chat_inflight = True
        input_widget.disabled = True
        view = self.query_one("#reasoning-view", ReasoningView)
        idx = view.add_chat_question(question)
        focus_host, focus_agent = view.chat_focus()
        # Captured HERE, on the UI thread, not inside the worker below --
        # `query_one`/widget state is not safe to touch off the UI thread
        # (the same reason `_poll` only does file I/O in its own thread
        # and hands everything else to `call_from_thread`).
        events = view.cached_events()
        self._run_chat_ask(question, idx, events, focus_host, focus_agent)

    @work(thread=True)
    def _run_chat_ask(self, question: str, idx: int, events: list[dict],
                      focus_host, focus_agent) -> None:
        """Off the UI thread (same posture as `_poll`) -- a provider call
        can take real wall-clock seconds, and this must never freeze the
        rest of the cockpit while it waits."""
        # EVERY exit path reaches `_apply_chat_answer`, which is the only
        # place `_chat_inflight` is released: a raise out of provider
        # resolution (this repo deliberately makes its 402 path fail
        # loudly) or out of `propose()` must become a visible error row
        # and a usable input, never a flag stuck True with the chat
        # input disabled for the rest of the session.
        try:
            state = ChatState(events=events, focus_host=focus_host, focus_agent=focus_agent)
            provider = self._chat_provider
            model = self._chat_model
            if provider is None:
                # Resolved together, from THIS repo's own configuration --
                # see `chat.resolve_chat_provider()`'s own docstring for why
                # the pairing matters (a mismatched model id either breaks
                # the real provider or silently mislabels the header).
                provider, model = resolve_chat_provider()
                self._chat_provider = provider
                self._chat_model = model
            session = ChatSession(provider, state, model=model, log_path=self.cockpit_log_path)
            # `propose()`, not `ask()` (Task 17) -- the live chat panel now
            # also surfaces a `ProposedAction` card when the provider names
            # one; `ask()` stays unchanged and unaffected for any OTHER
            # caller that wants read-only Q&A with no action surface at all.
            answer = session.propose(question)
        except Exception as exc:
            answer = Answer(
                text="", error=f"falha ao consultar o painel de chat: {exc}")
        self.call_from_thread(self._apply_chat_answer, idx, answer)

    def _apply_chat_answer(self, idx: int, answer) -> None:
        # Cleared unconditionally, before any early return below -- a
        # request that landed with the Reasoning view no longer mounted
        # must still release the serialization lock, or no later
        # question could ever be submitted again.
        self._chat_inflight = False
        # With a card about to open, the input STAYS locked until the
        # operator resolves it (`_close_confirm` re-enables it) -- the
        # request lock alone left a window to ask a second question
        # while the first card was still up and overwrite it unlogged.
        if answer.action is None:
            self._set_chat_input_enabled(True)
        if self.aggregator is not None:
            # I9: the answer counter increments REGARDLESS of whether
            # this answer carried a cost -- under the default provider
            # the cheap tier is local ollama, whose llm_cost_usd(...)
            # returns None, so gating this whole block on
            # `answer.cost is not None` (as it used to be) made a real
            # session of answered questions read exactly like "no chat
            # ever happened".
            self.aggregator.state.cost.chat_answers += 1
            if answer.cost is not None:
                prior = self.aggregator.state.cost.chat_cost_usd or 0.0
                self.aggregator.state.cost.chat_cost_usd = prior + answer.cost
            self._refresh_cost()
        try:
            view = self.query_one("#reasoning-view", ReasoningView)
        except NoMatches:
            return
        view.set_chat_answer(idx, answer)
        if answer.action is not None:
            self._open_confirm(answer.action)

    def _open_confirm(self, action: ProposedAction) -> None:
        # Topmost transient layer -- see `action_close_direct_form`'s
        # layering comment for the full order. Opening it must not leave
        # any OTHER transient layer up at the same time, same invariant
        # every other overlay in this module already enforces. The
        # credentials modal gets the PROPER close (not a raw class
        # toggle) so it doesn't leave a stale focus reference behind --
        # same reasoning as `action_open_credentials_modal`'s own
        # symmetric guard against a confirm card left open underneath it.
        if "hidden" not in self.query_one("#cred-modal").classes:
            self._set_credentials_modal(False)
        for overlay_id in ("#help-overlay", "#direct-form", "#roster-overlay"):
            try:
                self.query_one(overlay_id).add_class("hidden")
            except NoMatches:
                pass
        # Build the card BEFORE mutating `_pending_action` (C2 fix): if
        # rendering `action`'s text raises, the state must still read as
        # "nothing pending" -- a raise AFTER `_pending_action` was already
        # set, with the modal still hidden, is unrecoverable (the confirm
        # key requires pending+visible, esc's first branch requires
        # visible, and the chat input is only re-enabled on an action-free
        # answer -- see `_apply_chat_answer` above).
        # ... and a raise must not leave the WIDGET half-opened either: it
        # assigns `self._action` before rendering, so an exception there used
        # to leave the card hidden and action-free from the app's point of
        # view but still holding a pending action internally, with the chat
        # input disabled and no visible layer for `esc` to close. Reset both
        # halves and give the operator the input back.
        try:
            self.query_one("#confirm-modal-widget", ConfirmModal).open_for(action)
        except Exception as exc:
            try:
                self.query_one("#confirm-modal-widget", ConfirmModal).close()
            except NoMatches:
                pass
            self._set_chat_input_enabled(True)
            log_action(self.cockpit_log_path, action, status="dropped",
                       reason=f"falha ao renderizar o cartão: {type(exc).__name__}")
            return
        if self._pending_action is not None:
            # Backstop: the input lock should make this unreachable, but
            # a proposal replaced by another must never vanish unrecorded.
            log_action(self.cockpit_log_path, self._pending_action,
                       status="superseded", reason="substituída por nova proposta")
        self._pending_action = action
        self.query_one("#confirm-modal").remove_class("hidden")
        # Defocus whatever had focus (typically the chat input the
        # operator just typed into) so a stray keypress goes nowhere
        # silently while the card is up.
        self.screen.set_focus(None)

    def _set_chat_input_enabled(self, enabled: bool) -> None:
        try:
            self.query_one("#reasoning-chat-input", Input).disabled = not enabled
        except NoMatches:
            pass

    def _close_confirm(self, *, refocus: bool = True,
                       decline_reason: str | None = None) -> None:
        # A card closed WITHOUT executing is a drop, and every action that
        # originated in chat is recorded -- including the ones the
        # operator (or a critical alarm) turned down. The executed path
        # is logged by `execute_confirmed_action` itself, so it passes no
        # `decline_reason`.
        if decline_reason is not None and self._pending_action is not None:
            log_action(self.cockpit_log_path, self._pending_action,
                       status="declined", reason=decline_reason)
        self._pending_action = None
        self.query_one("#confirm-modal-widget", ConfirmModal).close()
        self.query_one("#confirm-modal").add_class("hidden")
        if not self._chat_inflight:
            self._set_chat_input_enabled(True)
        if not refocus:
            return
        if self._on_reasoning_view():
            self.query_one("#reasoning-view", ReasoningView).focus_chat_input()
        else:
            self.screen.set_focus(None)

    def action_confirm_pending_action(self) -> None:
        modal = self.query_one("#confirm-modal-widget", ConfirmModal)
        action = modal.confirm()
        if action is None:
            return
        result = execute_confirmed_action(
            action, self.apex_dir, log_path=self.cockpit_log_path,
            run_ended=self._run_ended())
        self._close_confirm()
        status = result.get("status")
        if status == "executed":
            if action.kind == "pause":
                self._set_pause_pending(True)
            elif action.kind == "resume":
                self._set_pause_pending(False)
            self._set_error("")
        else:
            self._set_error(f"ação não executada ({status}): {result.get('reason', '')}")

    def _on_reasoning_view(self) -> bool:
        return self.query_one("#views", ContentSwitcher).current == "reasoning-view"

    def check_action(self, action: str, parameters: tuple) -> bool | None:
        if action == "confirm_pending_action":
            # `enter` only means "confirm the pending card" while one is
            # actually open -- with no card up, this returns False and
            # the key falls straight through to whatever widget has
            # focus (an Input's own normal enter-to-submit behavior).
            return (self._pending_action is not None
                    and "hidden" not in self.query_one("#confirm-modal").classes)
        if action == "focus_filter":
            # `/` only means "filter" on the Activity view, and never while
            # the direct form or the confirm card is open (its fields/card
            # own the keyboard).
            form_open = "hidden" not in self.query_one("#direct-form").classes
            confirm_open = "hidden" not in self.query_one("#confirm-modal").classes
            on_activity = self.query_one("#views", ContentSwitcher).current == "activity-view"
            return on_activity and not form_open and not confirm_open
        if action == "toggle_roster_overlay":
            # Only at the narrow breakpoint, and never while the direct form
            # or the confirm card is open (tab must keep moving between the
            # direct form's fields / must not fight the pending card).
            form_open = "hidden" not in self.query_one("#direct-form").classes
            confirm_open = "hidden" not in self.query_one("#confirm-modal").classes
            return self._bp == "narrow" and not form_open and not confirm_open
        if action == "cycle_reasoning_mode":
            # `t` only means "cycle mode" while Reasoning is the visible
            # view -- elsewhere it is not bound to anything at all.
            return self._on_reasoning_view()
        if action == "open_chat":
            # `i` only means "ask about this run" while Reasoning is the
            # visible view -- elsewhere it is not bound to anything.
            return self._on_reasoning_view()
        if action == "next_chain_lead":
            return self._chain_open()
        if action == "open_credentials_modal":
            # `c` only means "respond to the alarm" while there IS a
            # live, actionable critical human_needed on record (see
            # `views/health.py::HealthView.has_actionable_human_needed`)
            # -- elsewhere it is not bound to anything, exactly like every
            # other conditional binding in this list.
            view = self.query_one("#health-view", HealthView)
            return view.has_actionable_human_needed(self.state, run_ended=self._run_ended())
        if action == "pan_reasoning_lanes":
            # Pan only makes sense in the Reasoning view's "lanes" mode.
            if not self._on_reasoning_view():
                return False
            return self.query_one("#reasoning-view", ReasoningView).mode == "lanes"
        if action == "toggle_reasoning_agent_filter":
            # `f` only means "filter by agent" in the Reasoning view's
            # "narrative" mode -- elsewhere it is not bound to anything.
            if not self._on_reasoning_view():
                return False
            return self.query_one("#reasoning-view", ReasoningView).mode == "narrative"
        return True

    def action_toggle_roster_overlay(self) -> None:
        self.query_one("#roster-overlay").toggle_class("hidden")

    @on(Input.Submitted, "#direct-hint")
    def _submit_direct_form(self, event: Input.Submitted) -> None:
        self._send_direct()

    def _send_direct(self) -> None:
        host = self.query_one("#direct-host", Input).value.strip()
        vuln_class = self.query_one("#direct-vuln", Input).value.strip() or None
        hint = self.query_one("#direct-hint", Input).value.strip() or None
        try:
            controls.send_direction(self.apex_dir, seed_host=host,
                                     vuln_class=vuln_class, hint=hint)
        except ValueError as exc:
            self._set_error(f"direct failed: {exc}")
            return
        self._set_error("")
        for field_id in ("#direct-host", "#direct-vuln", "#direct-hint"):
            self.query_one(field_id, Input).value = ""
        self._set_direct_form(False)

    @on(OptionList.OptionSelected, "#activity-list")
    def _activity_selected(self, event: OptionList.OptionSelected) -> None:
        """`enter` on an Activity row: open the evidence file that row's
        event references. The ref is read off the selected row's own event,
        so there is no parallel list to drift out of step with the rows."""
        row = self.query_one("#activity-view", ActivityView).row_at(event.option_index)
        if row is None:
            return
        self._open_evidence((row.raw.get("detail") or {}).get("result_ref"))

    @on(OptionList.OptionSelected, "#findings-list")
    def _findings_selected(self, event: OptionList.OptionSelected) -> None:
        """`enter` on a finding row: open its popup detail (Task 12, spec
        §6.3). `option_index` is already the same index `FindingsView`
        indexes its own `visible_rows()` by, so it is passed straight
        through with no translation."""
        self.query_one("#findings-view", FindingsView).open_detail(event.option_index)

    @on(OptionList.OptionSelected, "#reasoning-list")
    def _reasoning_selected(self, event: OptionList.OptionSelected) -> None:
        """`enter` on a tree/lane row: open that agent's LEAD's decision
        chain (spec §6.2 (c), Task 11) -- sinal/teoria/aposta/ação/
        evidência/veredicto, in one reading, instead of one raw event at a
        time. Falls back to the raw event behind the row (the pre-Task-11
        behavior) when the row isn't tied to any lead at all (narrative
        mode's rows are event ids, not agent ids, and a tree/lane agent
        that never got far enough to own a `lead_key` has no chain to
        open) -- never a blank or crashed screen either way."""
        view = self.query_one("#reasoning-view", ReasoningView)
        node_id = view.node_id_at(event.option_index)
        if node_id is None:
            return
        if view.mode in ("tree", "lanes"):
            chain = view.chain_for_node(node_id)
            if chain is not None:
                self._show_chain(chain)
                return
        ev = view.raw_event_for(node_id)
        if ev is None:
            self._set_error("no raw event for this node")
            return
        self._chain_lead = None
        self.query_one("#thinking-body", Static).update(json.dumps(ev, indent=2, default=str))
        self.action_show_view("thinking-view")
        self._render_statusbar()

    def _show_chain(self, chain) -> None:
        # `render_chain_text` writes "[sinal]"-style stage labels as PLAIN
        # text -- without escaping, Textual's markup parser reads
        # "[veredicto]" as an (invalid) style tag and silently eats it, the
        # same class of bug the phase-strip markup fix (2026-10-23) caught.
        self._chain_lead = chain.lead_key
        self.query_one("#chain-body", Static).update(
            _escape_markup(render_chain_text(chain)))
        self.action_show_view("chain-view")
        self._render_statusbar()

    def _rerender_chain(self) -> None:
        if self._chain_lead is None:
            return
        view = self.query_one("#reasoning-view", ReasoningView)
        self.query_one("#chain-body", Static).update(
            _escape_markup(render_chain_text(view.chain_for_lead(self._chain_lead))))

    def _chain_open(self) -> bool:
        if self._chain_lead is None:
            return False
        try:
            return self.query_one("#views", ContentSwitcher).current == "chain-view"
        except NoMatches:
            return False

    def action_next_chain_lead(self) -> None:
        view = self.query_one("#reasoning-view", ReasoningView)
        nxt = view.next_lead_key(self._chain_lead)
        if nxt is not None:
            self._show_chain(view.chain_for_lead(nxt))

    def _open_evidence(self, ref: str | None) -> None:
        if not ref:
            self._set_error("no evidence file for this row")
            return
        root = self.apex_dir.resolve()
        path = (root / ref).resolve()
        if not path.is_relative_to(root):
            self._set_error("evidence path escapes the run directory")
            return
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            self._set_error(f"could not open evidence: {exc}")
            return
        self._chain_lead = None
        self.query_one("#thinking-body", Static).update(text)
        self.action_show_view("thinking-view")
        self._render_statusbar()

    def _set_error(self, message: str) -> None:
        banner = self.query_one("#error-banner", Static)
        banner.update(message)
        banner.set_class(not message, "hidden")
