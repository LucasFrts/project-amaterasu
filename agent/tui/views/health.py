"""Health (diagnostics) view: deterministic, zero-model answer to "what is
actually going on", in fixed section order.

Spec §6.5/§6.7, Task 14. This view is the direct replacement for the
operator's own stated workaround -- opening a SECOND Claude session and
asking it to read `events.jsonl` for him, because this cockpit already had
no screen that just named what was recorded. Everything rendered here is
either already in `events.jsonl` (via `RunState.health`/`RunState.cost`) or
computed by `liveness.compute_status` -- no LLM judgment anywhere in this
module.

Sections, in fixed order (`SECTION_ORDER`, never reordered, every one
rendered even when its source is empty): `travados`, `ferramentas`, `loops`,
`portoes`, `egress`, `mcp`, `orcamento`, `humano`.

THE RECURRING DEFECT THIS VIEW MUST NOT COMMIT (named explicitly in the
brief, because a diagnostics view is the worst place for it): the display
asserting something the data does not support. An empty section here must
say what was CHECKED, not read as "all clear" -- those are different facts,
and only one of them is reassuring. See each section builder's own comment
for exactly what its empty text says and why.

VERIFIED AGAINST THE REAL EMIT SITES (not the brief's own "likely sources"
guess list, which this task was explicitly told to verify rather than
trust) -- see `tests/test_view_health.py`'s module docstring for the full
grep-backed account, repeated in short form against each section below.

Data shapes consumed, with their real emit sites:
  - `RunState.hosts` / `RunState.agents` (`liveness.EntityState`) +
    `liveness.compute_status` -- `travados`.
  - `RunState.health.degraded_tools` (`agent/orchestrator.py:1134`,
    `tool_degraded`) + `RunState.health.lead_unreachable`
    (`orchestrator.py:3567`, `lead_unreachable`) -- `ferramentas`.
  - `RunState.health.loop_incidents` (`orchestrator.py:3741`,
    `loop_detected`, the ONLY real emit site for this type) -- `loops`.
  - `RunState.health.policy_denies` (four real `policy_deny` emit sites in
    `orchestrator.py`, all shaped `{"tool", "category"}`) -- `portoes`.
  - `RunState.health.mcp_events` (`agent/deepseek/mcp_bridge.py`'s
    `mcp_retry`/`mcp_pool_drain` -- newly folded by `aggregate.py` in this
    task; neither event type was read by any cockpit view before --
    plus `mcp_server_skipped`, added later so a dropped MCP server
    (filtered/unresolved-command/malformed-env/unresolved-env/
    spawn-failed) is never silent) -- `mcp`.
  - `RunState.cost.budget` (alloc/reclaimed/abandoned) and
    `RunState.cost.capped_mid_investigation` -- `orcamento`.
  - `RunState.health.human_needed` (`session_refresh.py:77`,
    `orchestrator.py:2362`, both shaped `{"reason", "severity", "action"}`)
    -- `humano`.
  - `egress` has NO real emit site anywhere in `agent/*.py` -- confirmed by
    grep, not assumed (see this view's `_build_egress`). This is the named
    gap the brief itself warned has happened twice already on this branch;
    the fix both times was a named gap, never a substituted value, and
    that is what this section does.

`HealthState` reconciliation (Task 5's own design, written before this
view's brief existed): it already had every field this view actually
needed EXCEPT `mcp` telemetry, which no handler folded at all --
`mcp_retry`/`mcp_pool_drain` are real event types `mcp_bridge.py` has
emitted all along, with zero consumers anywhere in the cockpit before this
task. Added `HealthState.mcp_events` (append-only, newest last) and two
`Aggregator._HANDLERS` entries (`aggregate.py`) routing both types through
one `_h_mcp_event` handler (same envelope-merge shape every other health
handler uses). No other `HealthState` field needed to change -- `egress`
has nothing to fold because nothing is ever emitted for it (see above);
`orcamento` reads `CostState`, which already existed and already had every
field `_h_budget_alloc`/`_h_budget_reclaim`/`_h_host_abandoned`/
`_h_hunt_verdict` need to populate it.

Rendering: a FIXED set of 8 `Static` widgets (one per section, in
`SECTION_ORDER`), each one's text REPLACED in place every refresh --
never `clear()`/rebuild, because there is nothing here to rebuild: the
section SET never changes shape, only its content, so there is no
scroll/selection-identity problem the way a growing row list has (Leads,
Findings, Activity). Each section's rendered lines are capped at
`_MAX_LINES_PER_SECTION`, with a named "+N mais" trailer -- the
page-limiting convention every other view in this cockpit uses, applied
here per-section rather than to one global list.

Colour: `theme.badge()` only, one call per non-empty section's heading
line, never a whole section body and never without a glyph (see
`SECTION_BADGE` -- the one registry mapping a section name to the
`(style, glyph)` its alarm line renders with; `test_view_health.py`'s own
theme test walks this registry through `badge()` so an unregistered or
misspelled token is a red test, not a runtime crash the operator discovers
first). A truly contentless section (its own empty text) is never
colour-badged -- there is nothing to alarm about, so nothing is coloured;
the Portuguese text alone carries the "nothing recorded" fact.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from rich.markup import escape as _escape_markup
from textual.app import ComposeResult
from textual.css.query import NoMatches
from textual.containers import VerticalScroll
from textual.widget import Widget
from textual.widgets import Static

from amaterasu.agent.tui import theme
from amaterasu.agent.tui.liveness import GLYPHS, compute_status
from amaterasu.agent.tui.widgets.credentials import is_credentials_actionable

SECTION_ORDER = [
    "travados", "ferramentas", "loops", "portoes",
    "egress", "mcp", "orcamento", "humano",
]

# Section-title display labels, Portuguese, one place.
_TITLES = {
    "travados": "Travados",
    "ferramentas": "Ferramentas",
    "loops": "Loops",
    "portoes": "Portões (policy gate)",
    "egress": "Egress",
    "mcp": "MCP",
    "orcamento": "Orçamento",
    "humano": "Intervenção humana",
}

# How many rendered lines a section shows before truncating with a named
# "+N mais" trailer -- same page-limiting convention as every other view
# in this cockpit, applied per-section (a section here is a small fixed
# list, never a growing ring, so there is no separate "loaded vs shown"
# split to track, just a display cap).
_MAX_LINES_PER_SECTION = 20

# `(style, glyph)` for the one badge each NON-EMPTY section's own alarm
# line carries -- reused `theme.STYLES` tokens throughout; no new token was
# needed. `mcp`'s transient-retry reading gets a softer style than its own
# permanent pool-drain reading (`mcp_pool_drain`); `egress` has no entry
# at all -- it can never render a non-empty line (see `_build_egress`), so
# there is nothing for it to badge.
SECTION_BADGE: dict[str, tuple[str, str]] = {
    "travados": ("agent_stalled", GLYPHS["stalled"]),       # ■
    "ferramentas": ("evidence_weak", "⚠"),
    "loops": ("phase_blocked", "⟲"),
    "portoes": ("gate_denied", "✗"),
    "mcp": ("evidence_weak", "↻"),
    "mcp_pool_drain": ("phase_blocked", "⚠"),
    "mcp_server_skipped": ("phase_blocked", "⚠"),
    "orcamento": ("lead_budget_cut", "■"),
    "humano_critical": ("finding_critical", "⚠"),
    "humano_info": ("evidence_weak", "⚠"),
}

# Short Portuguese label the badge itself carries (glyph + this word) --
# the rest of each line stays plain text, so colour is confined to the
# badge, never the whole line (theme.py's own rule, enforced by
# `theme.badge()` only ever receiving this short phrase, never the full
# descriptive line).
_BADGE_LABELS: dict[str, str] = {
    "travados": "travado",
    "ferramentas": "degradado",
    "loops": "loop",
    "portoes": "bloqueado",
    "mcp": "retry",
    "mcp_pool_drain": "pool reduzido",
    "mcp_server_skipped": "servidor pulado",
    "orcamento": "orçamento",
    "humano_critical": "crítico",
    "humano_info": "info",
}


@dataclass
class Section:
    """One diagnostics section's data, independent of its rendering.

    `text` is the plain-string contract the brief's own tests read
    (`"sqlmap" in s.text`) -- joined lines, or `empty_text` when there are
    none. `action_key` is non-None only for `humano` with an actionable
    critical alarm on a still-live run (see `_build_humano`) -- the ONE
    place this view tells the app shell "a key press here does something
    beyond navigation"."""

    name: str
    lines: list[str] = field(default_factory=list)
    empty_text: str = ""
    action_key: str | None = None
    # Internal: for the mounted-widget renderer only, never read by the
    # pure-data tests -- which, if any, of `lines` gets a colour badge
    # prefix, and which `SECTION_BADGE` key each one uses. Parallel list to
    # `lines`; `None` entries render as plain text.
    badge_keys: list[str | None] = field(default_factory=list)

    @property
    def text(self) -> str:
        return "\n".join(self.lines) if self.lines else self.empty_text


def _trim(lines: list[str], badge_keys: list[str | None]) -> tuple[list[str], list[str | None]]:
    if len(lines) <= _MAX_LINES_PER_SECTION:
        return lines, badge_keys
    hidden = len(lines) - _MAX_LINES_PER_SECTION
    kept = lines[:_MAX_LINES_PER_SECTION]
    kept_keys = badge_keys[:_MAX_LINES_PER_SECTION]
    kept.append(f"… +{hidden} mais")
    kept_keys.append(None)
    return kept, kept_keys


# -- section builders ---------------------------------------------------------
# Each takes the whole `RunState` plus the view's `now`/`run_ended` (same
# convention `views/leads.py`'s `update(state, run_ended=...)` and
# `app.py::_refresh_hosts` share -- liveness is computed from the SAME
# `now`/`run_ended` every other liveness-rendering view in this cockpit
# uses, never a second independent clock read).

def _build_travados(state, *, now: float, run_ended: bool) -> Section:
    # Empty text names the check performed, not a reassurance: "nothing
    # travado AGORA" is a live, re-evaluated-every-poll fact, not a
    # permanent guarantee -- phrased so it cannot be misread as one.
    #
    # Spec: on a finished run nothing may read as a live alarm. An
    # explicit `if run_ended: return <empty>` shortcut here was tried
    # first and then REMOVED, on purpose: a mutation check deleting it
    # left `test_travados_respects_run_ended_no_live_alarm` passing, which
    # proved it was dead -- `compute_status` itself already forces
    # `inactive` (never `stalled`) under `run_ended=True`
    # (`liveness.py`'s own precedence list, step 0), so the `status !=
    # "stalled"` filter below already excludes every entity once the run
    # has ended, with no second check needed. Threading `run_ended`
    # through `compute_status` is the one and only enforcement point.
    empty = ("Nenhum host ou agente travado neste momento "
             "(recalculado a cada atualização).")
    lines: list[str] = []
    badge_keys: list[str | None] = []
    for store_name, store in (("host", state.hosts), ("agent", state.agents)):
        for entity_id in sorted(store):
            ent = store[entity_id]
            status, ctx = compute_status(ent, now, run_ended=run_ended)
            if status != "stalled":
                continue
            lines.append(f"{store_name} {entity_id} ({ent.phase}): {ctx or 'travado'}")
            badge_keys.append("travados")
    lines, badge_keys = _trim(lines, badge_keys)
    return Section(name="travados", lines=lines, empty_text=empty, badge_keys=badge_keys)


def _build_ferramentas(state, **_) -> Section:
    # "timeout" is not a third, separately-tracked category here -- it is
    # only ever a value `degraded_tools[tool]["reason"]` can take, already
    # covered by "ferramenta degradada" below. The empty-state text must
    # not advertise a category the fold does not maintain.
    empty = ("Nenhuma ferramenta degradada ou lead inalcançável "
             "registrado nesta execução.")
    lines: list[str] = []
    for tool, detail in state.health.degraded_tools.items():
        reason = detail.get("reason", "?")
        suffix = (" — ferramenta desabilitada para esta execução"
                   if detail.get("disabled_for_run") else "")
        lines.append(f"ferramenta {tool}: {reason}{suffix}")
    for d in state.health.lead_unreachable:
        url = d.get("url", "?")
        status = d.get("status", "?")
        lines.append(f"lead inalcançável: {url} (status {status}, {d.get('vuln_class', '?')})")
    badge_keys = ["ferramentas" for _ in lines]
    lines, badge_keys = _trim(lines, badge_keys)
    return Section(name="ferramentas", lines=lines, empty_text=empty, badge_keys=badge_keys)


def _build_loops(state, **_) -> Section:
    empty = "Nenhum loop_detected registrado nesta execução."
    lines = []
    for d in state.health.loop_incidents:
        host = d.get("host", "?")
        reason = d.get("reason", "?")
        consecutive = d.get("consecutive", "?")
        lines.append(f"{host}: {reason} (consecutivos: {consecutive}, fase {d.get('phase', '?')})")
    badge_keys = ["loops" for _ in lines]
    lines, badge_keys = _trim(lines, badge_keys)
    return Section(name="loops", lines=lines, empty_text=empty, badge_keys=badge_keys)


def _build_portoes(state, **_) -> Section:
    empty = ("Nenhum policy_deny registrado — nenhuma ferramenta foi "
              "bloqueada pelo gate nesta execução.")
    lines = []
    for d in state.health.policy_denies:
        host = d.get("host", "?")
        tool = d.get("tool", "?")
        category = d.get("category", "?")
        lines.append(f"{host}: {tool} bloqueada (categoria: {category})")
    badge_keys = ["portoes" for _ in lines]
    lines, badge_keys = _trim(lines, badge_keys)
    return Section(name="portoes", lines=lines, empty_text=empty, badge_keys=badge_keys)


def _build_egress(state, **_) -> Section:
    # NAMED GAP, not "all clear": grep over `agent/*.py` turns up no emit
    # site anywhere for egress/container health -- `arsenal_health`
    # (ARSENAL tool-container capability probe) is a DIFFERENT subsystem
    # from the egress/VPN mesh (`arsenal/docker/egress-up.sh`), and nothing
    # folds the latter into `events.jsonl` today. This section can never
    # show a line until that telemetry is built; until then its own empty
    # text says exactly that, every time, on every run -- never silently
    # reading like a passing health check.
    empty = ("Nenhuma telemetria de saúde de egress é emitida por esta "
             "pipeline hoje — lacuna conhecida (nenhum evento de egress "
             "existe em events.jsonl), não \"tudo certo\".")
    return Section(name="egress", lines=[], empty_text=empty)


_MCP_LABELS = {
    "mcp_retry": "retry transitório",
    "mcp_pool_drain": "pool de sessões reduzido permanentemente",
    "mcp_server_skipped": "servidor MCP pulado",
}


def _build_mcp(state, **_) -> Section:
    empty = ("Nenhum mcp_retry, mcp_pool_drain ou mcp_server_skipped "
              "registrado nesta execução.")
    lines = []
    badge_keys: list[str | None] = []
    for d in state.health.mcp_events:
        etype = d.get("type", "?")
        label = _MCP_LABELS.get(etype, etype)
        server = d.get("server", "?")
        reason = d.get("reason", "?")
        if etype == "mcp_pool_drain":
            lines.append(f"{server}: {label} — {d.get('remaining', '?')} sessão(ões) "
                         f"restante(s), motivo: {reason}")
            badge_keys.append("mcp_pool_drain")
        elif etype == "mcp_server_skipped":
            # Whole-server loss (unresolved-command/malformed-env/
            # unresolved-env/malformed-argv/spawn-failed) is a bigger deal
            # than one call's transient retry -- every tool that server
            # exposed is gone for the rest of the run -- so it gets the same
            # alarm style as a permanent pool drain, not the softer `mcp`
            # retry style. `filtered` is the ONE exception: it fires for
            # ordinary, intentional `allowed_tools` exclusion (e.g. `--burp
            # off`), so every normal run would otherwise carry a standing
            # ⚠ that trains the operator to ignore the one that matters --
            # it stays unbadged (plain text), not alarm-styled.
            lines.append(f"{server}: {label} (motivo: {reason})")
            badge_keys.append(None if reason == "filtered" else "mcp_server_skipped")
        else:
            tool = d.get("tool", "?")
            lines.append(f"{server}: {label} de {tool} (tentativa {d.get('attempt', '?')}, "
                         f"motivo: {reason})")
            badge_keys.append("mcp")
    lines, badge_keys = _trim(lines, badge_keys)
    return Section(name="mcp", lines=lines, empty_text=empty, badge_keys=badge_keys)


def _build_orcamento(state, **_) -> Section:
    empty = ("Nenhum evento de orçamento (alocação, reclamo, abandono ou "
             "corte em andamento) registrado nesta execução.")
    lines = []
    budget = state.cost.budget
    for host, share in sorted(budget.get("alloc", {}).items()):
        lines.append(f"alocado: {host} -> {share}")
    reclaimed = budget.get("reclaimed", 0)
    if reclaimed:
        lines.append(f"reclamado: {reclaimed}")
    for d in budget.get("abandoned", []):
        lines.append(f"abandonado: {d.get('host', '?')} ({d.get('reason', '?')})")
    for lead_key in state.cost.capped_mid_investigation:
        lines.append(f"cortado em investigação: {lead_key}")
    badge_keys = ["orcamento" if ln.startswith(("abandonado", "cortado")) else None
                  for ln in lines]
    lines, badge_keys = _trim(lines, badge_keys)
    return Section(name="orcamento", lines=lines, empty_text=empty, badge_keys=badge_keys)


def _build_humano(state, *, run_ended: bool, **_) -> Section:
    empty = "Nenhuma intervenção humana solicitada nesta execução."
    lines = []
    badge_keys: list[str | None] = []
    action_key: str | None = None
    for d in state.health.human_needed:
        reason = d.get("reason", "?")
        severity = d.get("severity", "?")
        action = d.get("action", "—")
        host = d.get("host") or "-"
        critical = severity == "critical"
        # The credentials modal ('c') is still the remedy for every critical
        # EXCEPT a reason `is_credentials_actionable` says is not -- checking
        # the record's own `detail["remedy"]` first (Task 8), and falling
        # back to `NOT_CREDENTIALS_REASONS` (a denylist, not an allowlist)
        # only for a record with no `remedy` at all, so this does not regress
        # the pre-existing contract (`app.py`'s own module docstring, pinned
        # by `test_alerts.py`: "a critical human_needed opens the credentials
        # modal") for any reason not explicitly proven otherwise. Two proven
        # exceptions so far (Task 6 review finding 1, Task 8 round 2):
        # mcp_bridge.py's `arsenal_mcp_required_but_absent` and provider.py's
        # `mcp_bridge_unavailable` ("check arsenal MCP server spawn" /
        # "check mcp_config") still badge as critical Health lines, they just
        # offer no 'c' hint and never set action_key -- badging either the
        # same as a credentials-answerable critical mistrained the operator
        # into opening the wrong form for an unrelated failure.
        actionable = critical and is_credentials_actionable(d)
        hint = ' (pressione "c" para responder)' if actionable and not run_ended else ""
        lines.append(f"[{severity}] {host}: {reason} — ação: {action}{hint}")
        badge_keys.append("humano_critical" if critical else "humano_info")
        # On a live run, any recorded ACTIONABLE critical alarm is actionable
        # via this modal -- see `actionable` above for why severity alone no
        # longer qualifies. There is no recorded "resolved" marker
        # (human_needed is append-only, see `aggregate.py`'s `HealthState`
        # docstring), so this view does not invent one either -- it offers
        # the response action for as long as the run is live and a
        # credentials-answerable critical alarm is on record.
        if actionable and not run_ended:
            action_key = "c"
    lines, badge_keys = _trim(lines, badge_keys)
    return Section(name="humano", lines=lines, empty_text=empty,
                   action_key=action_key, badge_keys=badge_keys)


_BUILDERS = {
    "travados": _build_travados,
    "ferramentas": _build_ferramentas,
    "loops": _build_loops,
    "portoes": _build_portoes,
    "egress": _build_egress,
    "mcp": _build_mcp,
    "orcamento": _build_orcamento,
    "humano": _build_humano,
}


def section(name: str, state, *, now: float | None = None,
            run_ended: bool = False) -> Section:
    """Convenience: the single named section for `state` -- `HealthView().
    sections(state)` filtered to one name. Raises `KeyError` on an unknown
    section name, same fail-loud-on-typo posture `SECTION_BADGE`'s own
    lookups take."""
    for s in HealthView().sections(state, now=now, run_ended=run_ended):
        if s.name == name:
            return s
    raise KeyError(name)


class HealthView(Widget):
    """The Health diagnostics view: 8 fixed sections, in `SECTION_ORDER`,
    every one rendered even when empty (see module docstring).

    `sections(state, *, now=None, run_ended=False)` is the pure data path
    (the test seam; no Textual mount required) -- `now` defaults to
    `time.time()` so a live caller never has to thread it through by hand,
    while every test in this module pins it explicitly for determinism."""

    def __init__(self, *, name: str | None = None, id: str | None = None,
                 classes: str | None = None) -> None:
        super().__init__(name=name, id=id, classes=classes)
        self._sections: list[Section] = []

    # 1fr so the inner scroller is bounded by the pane; without a scroll
    # container the fixed 8 sections can collectively exceed a short
    # terminal and `humano` (LAST, and the only actionable one) becomes
    # unreachable exactly when the run has the most alarms.
    DEFAULT_CSS = """
    HealthView { height: 1fr; }
    HealthView > #health-scroll { height: 1fr; }
    """

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="health-scroll"):
            for name in SECTION_ORDER:
                yield Static(id=f"health-{name}")

    def sections(self, state, *, now: float | None = None,
                 run_ended: bool = False) -> list[Section]:
        now = now if now is not None else time.time()
        return [_BUILDERS[name](state, now=now, run_ended=run_ended)
                for name in SECTION_ORDER]

    def has_actionable_human_needed(self, state, *, run_ended: bool = False) -> bool:
        """Whether `update()`'s most recent fold has a live, actionable
        critical `human_needed` -- the app shell reads this to decide
        whether `c` opens the credentials modal. A pure re-derivation from
        `state` (not cached), so it can never disagree with `sections()`."""
        return section("humano", state, run_ended=run_ended).action_key == "c"

    def update(self, state, *, run_ended: bool = False) -> None:
        """Rebuild every section's rendered text IN PLACE -- 8 fixed
        `Static` widgets, never `clear()`/add -- so there is no
        scroll/selection identity to lose (see module docstring)."""
        self._sections = self.sections(state, run_ended=run_ended)
        for s in self._sections:
            try:
                widget = self.query_one(f"#health-{s.name}", Static)
            except NoMatches:
                continue
            widget.update(self._render_section(s))

    def _render_section(self, s: Section) -> str:
        """NOT named `_render`: that shadows Textual's zero-argument
        `Widget._render()` paint hook, which the compositor calls with no
        argument whenever the box has leftover height (TypeError, whole app
        down). Same avoidance as `views/leads.py::_markup_for`.

        A Textual MARKUP string (`"[$token]...[/]"`), never a raw
        `rich.Text` with a `"$token"` style string -- `Static.update()`
        feeds its content through Textual's own markup parser, which
        resolves `$token` only inside that `"[...]"` syntax; a bare
        `rich.Text(style="$text-muted")` crashes it (`MissingStyle`, found
        running this view's own first e2e test against the mounted app --
        the exact trap `views/leads.py::_markup_for`'s docstring already
        names). Same escape-then-wrap approach as that method."""
        title = _TITLES.get(s.name, s.name)
        parts = [f"[bold]{_escape_markup(title)}[/]"]
        if not s.lines:
            style = theme.STYLES["agent_inactive"]
            parts.append(f"[{style}]{_escape_markup(s.empty_text)}[/]")
            return "\n".join(parts)
        for i, line in enumerate(s.lines):
            key = s.badge_keys[i] if i < len(s.badge_keys) else None
            if key is not None and key in SECTION_BADGE:
                style, glyph = SECTION_BADGE[key]
                # Colour the badge ONLY (a short glyph+word phrase) -- the
                # descriptive line itself stays plain text, appended after.
                badge = theme.badge(style, glyph, _BADGE_LABELS.get(key, key))
                badge_plain = _escape_markup(badge.plain)
                badge_markup = f"[{badge.style}]{badge_plain}[/]" if badge.style else badge_plain
                parts.append(f"{badge_markup}  {_escape_markup(line)}")
            else:
                parts.append(_escape_markup(line))
        return "\n".join(parts)
