"""Cost view: spend + loop-economy breakdown (spec §6.6, Task 15).

Fixes one bug that was on screen today and surfaces nine fields
`aggregate.py` already computes incrementally that the old pane discarded.

THE BUG (`app.py:238`'s `_refresh_cost`, now replaced): the old pane
rendered `len(cost.top_calls)` labelled "llm calls". `top_calls` is a
capped top-10 slice (`aggregate.py::Aggregator._finalize`, sorted by
`cost_usd` then `num_turns`, `[:10]`) -- a different quantity than "how
many LLM calls has this run made", wearing that label. This view renders
`cost.llm_calls` (the real incrementally-maintained running total,
`aggregate.py:324`) and never derives any count from `top_calls` -- in
fact this view never renders `top_calls` at all, so it cannot mislabel it.

THE NINE DISCARDED FIELDS, each with its own section below, and the exact
`CostState` field + real emit site behind every number on screen (verified
against `aggregate.py`'s handlers, not an invented shape -- see this
module's test file's own docstring for the full account):
  - `cost_by_phase` / `cost_by_host` -- TOTAL (not capped, not partial) per
    key: `cost_usd` (summed), `calls` (summed), `input_tokens` +
    `output_tokens` (summed). `_h_llm_call`.
  - `tool_frequency` -- TOTAL `count` + `duration_ms` per tool, both
    rendered (the old pane showed only `sorted(keys())`, discarding both
    numbers). `_h_tool_run`.
  - `battery` -- TOTAL counters: `sent`/`strong`/`weak`/
    `confirmed_via_gate`. `_h_battery_oracle` + `_h_subsystem`.
  - `loop_incidents` -- the full list (capped on screen, "+N mais" like
    every other view here), each with host/reason/consecutive/phase.
    `_h_loop_detected`.
  - `flows` -- TOTAL `recorded`/`cost_usd`/`stalled`. `_h_flow_record_stop`.
  - `budget["abandoned"]` -- the full list of `{host, reason}`, capped.
    `_h_host_abandoned`.
  - `capped_mid_investigation` -- the full list of lead_keys, capped.
    `_h_hunt_verdict` (only when `outcome == "capped"` and
    `cut_reason != "no_progress"` -- a budget cut mid-investigation, not a
    clean no-progress cutoff).
  - `phase_fanout` -- TOTAL dispatch count per phase. `_h_phase_change`.

CHAT COST: `CostState.chat_cost_usd`, its own separate line, never summed
into or derived from `cost_by_phase`/`cost_by_host`. As of Task 16,
`views/reasoning.py`'s "chat" mode IS the real "cockpit asks the model
about this run" feature (`agent/tui/chat.py::ChatSession`) -- but it feeds
this field directly from `app.py` (`_apply_chat_answer`), never through an
`aggregate.py` handler folding a run event: the chat panel's own usage is
written to `targets/<apex>/cockpit.jsonl`, never to the run's own
`events.jsonl`, so there is deliberately no event type here for any
aggregator handler to fold. A run the operator never questions still
renders `chat_cost_usd` as the NAMED, always-present line (default `None`
= rendered as the named gap "não medido", never a formatted zero)
specifically so that whenever that chat feature actually spends money,
that spend has its own place to land and can never be silently folded
into the pipeline's own cost the way the brief warns
against.

Rendering: one `Static` body inside a `VerticalScroll` (same "never
clear()+rebuild" posture as `views/health.py`, but even simpler here --
there is no per-row identity to lose; the whole body is one block of text
replaced in place on every `update()`, same convention
`widgets/roster.py::update()`/`render_text()` already use). `render_text()`
is the pure-data test seam that needs no mounted app at all.

Colour: `theme.badge()` only, one call per alarm-worthy line (a loop
incident, an abandoned host, a lead capped mid-investigation), via the
`_BADGE` registry below -- never a whole line, never without a glyph.
Plain totals (phase/host cost, tool frequency, battery, flows, fanout, the
llm-call count, the chat-cost line) carry no colour: they are not alarms,
just numbers.
"""
from __future__ import annotations

from rich.markup import escape as _escape_markup
from textual.app import ComposeResult
from textual.containers import VerticalScroll
from textual.css.query import NoMatches
from textual.widget import Widget
from textual.widgets import Static

from amaterasu.agent.tui import theme

# How many rendered lines a capped-on-screen list (loop incidents, abandoned
# hosts, mid-investigation cuts) shows before a named "+N mais" trailer --
# same page-limiting convention every other view in this cockpit uses.
_MAX_LINES_PER_SECTION = 20

# (style, glyph) for the one alarm-worthy line kind each section can carry.
# Parametrized so a new alarm kind is a registry entry, not a new badge call
# site -- `test_view_cost.py`'s own theme test (if added) would walk this
# the same way `views/health.py::SECTION_BADGE` is walked.
_BADGE: dict[str, tuple[str, str]] = {
    "loop": ("phase_blocked", "⟲"),
    "abandoned": ("lead_budget_cut", "■"),
    "capped": ("lead_budget_cut", "■"),
}


def _money(v: float | None) -> str:
    # `None` is "not computed", which must never read as a measured zero:
    # only an actual number is formatted as money (0.0 included).
    return "não medido" if v is None else f"${v:.4f}"


def _dur(ms: int | float | None) -> str:
    return "—" if ms is None else f"{ms / 1000:.1f}s"


def _trim(lines: list[str], badges: list[str | None]) -> tuple[list[str], list[str | None]]:
    if len(lines) <= _MAX_LINES_PER_SECTION:
        return lines, badges
    hidden = len(lines) - _MAX_LINES_PER_SECTION
    kept, kept_b = lines[:_MAX_LINES_PER_SECTION], badges[:_MAX_LINES_PER_SECTION]
    kept.append(f"… +{hidden} mais")
    kept_b.append(None)
    return kept, kept_b


class CostView(Widget):
    """Cost + loop-economy breakdown. `update(state)` is pure data -- no
    mounted app required -- so `render_text()` works standalone (the test
    seam `test_view_cost.py` uses throughout)."""

    DEFAULT_CSS = """
    CostView { height: 1fr; }
    CostView > #cost-scroll { height: 1fr; }
    """

    def __init__(self, *, name: str | None = None, id: str | None = None,
                 classes: str | None = None) -> None:
        super().__init__(name=name, id=id, classes=classes)
        self._lines: list[str] = []
        self.markup_text = ""

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="cost-scroll"):
            yield Static(id="cost-body")

    # -- build ---------------------------------------------------------------

    def update(self, state) -> None:
        # No `run_ended` parameter on purpose: every quantity here is a
        # running total that reads the same live or final, so there is
        # no live-versus-final distinction for this view to draw.
        cost = state.cost
        plain: list[str] = []
        # Parallel to `plain`: "header" for a bold section title, "" for a
        # blank separator, a `_BADGE` key for an alarm-worthy line, or
        # `None` for a plain body line. Carried alongside `plain` so
        # `_to_markup` never has to guess a line's role from its text.
        kinds: list[str | None] = []

        def line(text: str, badge_key: str | None = None) -> None:
            plain.append(text)
            kinds.append(badge_key)

        def emit(header: str) -> None:
            plain.append(header)
            kinds.append("header")

        def blank() -> None:
            plain.append("")
            kinds.append("")

        # -- geral: the bug fix + the separate chat-cost line ----------------
        emit("Geral")
        line(f"chamadas LLM (total real, não capped): {cost.llm_calls}")
        line(f"leads sem veredito: {cost.leads_without_verdict}")
        # I9: three distinct states, not two -- "no question asked yet"
        # and "N questions answered but the provider never reports a
        # cost" used to read identically ("não medido"). Under the
        # DEFAULT provider the cheap tier is local ollama, whose
        # llm_cost_usd(...) returns None for every real answer, so the
        # second case is not a corner case -- it is the common one.
        if cost.chat_answers == 0:
            line("custo do chat (cockpit, separado do custo da execução): "
                 "nenhuma pergunta feita ainda")
        elif cost.chat_cost_usd is None:
            line(f"custo do chat (cockpit, separado do custo da execução): "
                 f"{cost.chat_answers} resposta(s), custo não reportado "
                 f"pelo provedor local")
        else:
            line(f"custo do chat (cockpit, separado do custo da execução): "
                 f"{_money(cost.chat_cost_usd)} ({cost.chat_answers} resposta(s))")
        blank()

        # -- custo por fase ---------------------------------------------------
        emit("Custo por fase")
        if not cost.cost_by_phase:
            line("Nenhuma chamada LLM registrada com fase conhecida nesta execução.")
        for phase, b in sorted(cost.cost_by_phase.items()):
            line(f"{phase}: {_money(b.get('cost_usd'))} "
                 f"({b.get('calls', 0)} chamadas, "
                 f"{b.get('input_tokens', 0)}in/{b.get('output_tokens', 0)}out tokens)")
        blank()

        # -- custo por host ----------------------------------------------------
        emit("Custo por host")
        if not cost.cost_by_host:
            line("Nenhuma chamada LLM registrada com host conhecido nesta execução.")
        for host, b in sorted(cost.cost_by_host.items()):
            line(f"{host}: {_money(b.get('cost_usd'))} "
                 f"({b.get('calls', 0)} chamadas, "
                 f"{b.get('input_tokens', 0)}in/{b.get('output_tokens', 0)}out tokens)")
        blank()

        # -- ferramentas (contagem + duração) ----------------------------------
        emit("Ferramentas (frequência)")
        if not cost.tool_frequency:
            line("Nenhuma execução de ferramenta registrada nesta execução.")
        for tool, f in sorted(cost.tool_frequency.items()):
            line(f"{tool}: {f.get('count', 0)} execuções, "
                 f"{_dur(f.get('duration_ms'))} total")
        blank()

        # -- battery ------------------------------------------------------------
        emit("Battery (exploit battery determinística)")
        b = cost.battery
        line(f"enviados: {b.get('sent', 0)} | fortes: {b.get('strong', 0)} | "
             f"fracos: {b.get('weak', 0)} | confirmados via gate: "
             f"{b.get('confirmed_via_gate', 0)}")
        blank()

        # -- loops ----------------------------------------------------------------
        emit("Loops")
        loop_lines: list[str] = []
        loop_keys: list[str | None] = []
        for d in cost.loop_incidents:
            loop_lines.append(
                f"{d.get('host', '?')}: {d.get('reason', '?')} "
                f"(consecutivos: {d.get('consecutive', '?')}, fase {d.get('phase', '?')})")
            loop_keys.append("loop")
        if not loop_lines:
            loop_lines, loop_keys = ["Nenhum loop_detected registrado nesta execução."], [None]
        loop_lines, loop_keys = _trim(loop_lines, loop_keys)
        for ln, bk in zip(loop_lines, loop_keys):
            line(ln, bk)
        blank()

        # -- flows ------------------------------------------------------------------
        emit("Flows (business-logic replay)")
        f = cost.flows
        line(f"gravados: {f.get('recorded', 0)} | custo: {_money(f.get('cost_usd'))} | "
             f"travados/indisponíveis: {f.get('stalled', 0)}")
        blank()

        # -- orçamento: abandoned + capped mid-investigation --------------------------
        emit("Orçamento")
        budget_lines: list[str] = []
        budget_keys: list[str | None] = []
        reclaimed = cost.budget.get("reclaimed", 0)
        if reclaimed:
            budget_lines.append(f"reclamado: {reclaimed}")
            budget_keys.append(None)
        for d in cost.budget.get("abandoned", []):
            budget_lines.append(f"abandonado: {d.get('host', '?')} ({d.get('reason', '?')})")
            budget_keys.append("abandoned")
        for lead_key in cost.capped_mid_investigation:
            budget_lines.append(f"cortado em investigação: {lead_key}")
            budget_keys.append("capped")
        if not budget_lines:
            budget_lines = ["Nenhum host abandonado ou lead cortado em investigação "
                             "nesta execução."]
            budget_keys = [None]
        budget_lines, budget_keys = _trim(budget_lines, budget_keys)
        for ln, bk in zip(budget_lines, budget_keys):
            line(ln, bk)
        blank()

        # -- phase fanout -----------------------------------------------------------
        emit("Despacho por fase (fanout)")
        if not cost.phase_fanout:
            line("Nenhum phase_change registrado nesta execução.")
        for phase, n in sorted(cost.phase_fanout.items()):
            line(f"{phase}: {n}")

        self._lines = plain
        self.markup_text = self._to_markup(plain, kinds)
        try:
            self.query_one("#cost-body", Static).update(self.markup_text)
        except NoMatches:
            pass

    def _to_markup(self, plain: list[str], kinds: list[str | None]) -> str:
        """NOT named `_render`: that shadows Textual's zero-argument
        `Widget._render()` paint hook (same trap `views/health.py`'s own
        `_render_section` docstring names)."""
        out: list[str] = []
        for text, kind in zip(plain, kinds):
            if kind == "":
                out.append("")
            elif kind == "header":
                out.append(f"[bold]{_escape_markup(text)}[/]")
            elif kind is not None and kind in _BADGE:
                style, glyph = _BADGE[kind]
                badge = theme.badge(style, glyph, "")
                prefix = f"[{badge.style}]{glyph}[/] " if badge.style else f"{glyph} "
                out.append(f"{prefix}{_escape_markup(text)}")
            else:
                out.append(_escape_markup(text))
        return "\n".join(out)

    def render_text(self) -> str:
        return "\n".join(self._lines)
