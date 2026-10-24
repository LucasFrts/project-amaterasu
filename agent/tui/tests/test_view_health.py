"""Tests for the Health (diagnostics) view (Task 14, spec §6.5/§6.7).

This view replaces the operator opening a second Claude session to read
`events.jsonl` by hand. It is pure deterministic diagnosis -- code reading
recorded events, no model involved -- so these tests pin two things at once:
that each section reads from the REAL emit site's field shape (never a
hand-invented one), and that an empty section NAMES what was checked rather
than reading as "all clear" (the recurring defect on this branch: a display
asserting something the data does not support).

Sections render in one fixed order regardless of content:
`travados, ferramentas, loops, portoes, egress, mcp, orcamento, humano`.

VERIFIED AGAINST THE REAL EMIT SITES (`agent/orchestrator.py`,
`agent/deepseek/mcp_bridge.py`, `agent/session_refresh.py`):
  - `policy_deny` detail is `{"tool": ..., "category": ...}` at every one of
    its four real emit sites (orchestrator.py:2102/2165/2281/2341/3239 --
    google-dork/osint, gowitness/recon, nmap/probe, arjun/recon).
  - `tool_degraded` detail is `{"tool", "reason", "detail",
    "disabled_for_run": True}` (orchestrator.py:1134) -- EVERY real
    tool_degraded event sets `disabled_for_run=True`; there is no real
    emit site that degrades a tool without disabling it for the rest of
    the run, so "desabilitada" is not a maybe-branch, it is what every
    real tool_degraded event means.
  - `human_needed` detail carries `reason`, `severity`, `action` (the
    remediation string) at both real emit sites
    (session_refresh.py:77, orchestrator.py:2362) -- `action` is a
    human-readable next step ("run: browser.py up <apex> --login, ..."),
    never a machine token.
  - `loop_detected` detail is `{"reason", "consecutive", "phase", "host"}`
    (orchestrator.py:3741) -- one real emit site, "consecutive_no_progress"
    is the only `reason` any real event carries today; "oscillation
    between phases" (the brief's OWN guess) has no real emit site at all.
  - `mcp_retry` / `mcp_pool_drain` (agent/deepseek/mcp_bridge.py:425,126)
    were NOT folded by `aggregate.py` before this task -- no `HealthState`
    field and no `_HANDLERS` entry existed for either. Added as
    `HealthState.mcp_events` (newest last) in this task; see
    `aggregate.py`'s module docstring note on the `mcp` section.
  - `egress` (the network-egress layer's own container/health state) has
    NO real emit site anywhere in `agent/*.py` -- confirmed by grep, not
    assumed. This view therefore reports that absence as a NAMED GAP in
    the section's empty text, not as "tudo certo" (a different, false,
    more reassuring fact) -- see `test_egress_section_names_the_real_gap`.
  - `orcamento` reads `RunState.cost.budget` (alloc/reclaimed/abandoned)
    and `RunState.cost.capped_mid_investigation` -- these already exist in
    `CostState`, populated by `_h_budget_alloc`/`_h_budget_reclaim`/
    `_h_host_abandoned`/`_h_hunt_verdict` (aggregate.py).
"""
from __future__ import annotations

import pytest

from amaterasu.agent.tui.aggregate import CostState, HealthState, RunState
from amaterasu.agent.tui.views.health import HealthView, Section, section

SECTION_ORDER = [
    "travados", "ferramentas", "loops", "portoes",
    "egress", "mcp", "orcamento", "humano",
]

empty_state = RunState.empty()


def state_with_policy_deny(*, tool: str, category: str) -> RunState:
    return RunState(health=HealthState(
        policy_denies=[{"tool": tool, "category": category, "host": "api.example.com"}]
    ))


def human_needed(*, reason: str, action: str, severity: str = "critical",
                  host: str = "api.example.com", remedy: str | None = None) -> dict:
    d = {"reason": reason, "action": action, "severity": severity, "host": host}
    if remedy is not None:
        d["remedy"] = remedy
    return d


def state_with(detail: dict) -> RunState:
    return RunState(health=HealthState(human_needed=[detail]))


state_with_tool_degraded = RunState(health=HealthState(degraded_tools={
    "nuclei": {"tool": "nuclei", "reason": "empty_output", "detail": "0 bytes",
               "disabled_for_run": True},
}))


# -- step 1: the brief's five tests, against the real API --------------------

def test_sections_render_in_fixed_order_even_when_empty():
    assert [s.name for s in HealthView().sections(empty_state)] == SECTION_ORDER


def test_empty_section_names_an_action():
    assert "Nenhum" in HealthView().sections(empty_state)[0].empty_text


def test_policy_deny_appears_with_tool_and_category():
    s = section("portoes", state_with_policy_deny(tool="sqlmap", category="aggressive"))
    assert "sqlmap" in s.text and "aggressive" in s.text


def test_critical_human_needed_is_actionable_not_transient():
    s = section("humano", state_with(human_needed(reason="token_dead", action="relogin")))
    assert s.action_key == "c" and "relogin" in s.text


def test_degraded_tool_shows_disabled_for_run():
    assert "desabilitada" in section("ferramentas", state_with_tool_degraded).text


# -- every section renders in fixed order, even empty ------------------------

def test_every_section_is_present_in_order_with_nonempty_rows_too():
    state = state_with_policy_deny(tool="sqlmap", category="aggressive")
    assert [s.name for s in HealthView().sections(state)] == SECTION_ORDER


def test_empty_section_never_reads_as_all_clear_for_every_section():
    """Every one of the 8 empty texts names what was checked -- none of
    them is a bare 'tudo certo'/'ok' that would read identically whether
    the run emitted nothing or genuinely had nothing wrong."""
    for s in HealthView().sections(empty_state):
        assert s.lines == []
        assert s.empty_text and s.empty_text.strip()
        assert s.empty_text.strip().lower() not in ("ok", "tudo certo", "all clear")


# -- travados (stalled entities) ----------------------------------------------

def test_travados_lists_a_stalled_host_via_compute_status():
    from amaterasu.agent.tui.liveness import EntityState
    state = RunState(hosts={
        "api.example.com": EntityState(
            kind="host", id="api.example.com", phase="hunt",
            last_event_ts=0.0, last_event_type="tool_run",
        ),
    })
    s = section("travados", state)
    with_stall = HealthView().sections(state, now=10_000.0, run_ended=False)
    assert "api.example.com" in [x for x in with_stall if x.name == "travados"][0].text


def test_travados_respects_run_ended_no_live_alarm():
    """Spec constraint: on a finished run nothing may read as a live
    alarm. A host that would otherwise read `stalled` at a huge elapsed
    time must NOT appear in `travados` once `run_ended=True`."""
    from amaterasu.agent.tui.liveness import EntityState
    state = RunState(hosts={
        "api.example.com": EntityState(
            kind="host", id="api.example.com", phase="hunt",
            last_event_ts=0.0, last_event_type="tool_run",
        ),
    })
    s = [x for x in HealthView().sections(state, now=10_000.0, run_ended=True)
         if x.name == "travados"][0]
    assert s.lines == []


# -- ferramentas: lead_unreachable too ----------------------------------------

def test_ferramentas_includes_lead_unreachable():
    state = RunState(health=HealthState(lead_unreachable=[
        {"url": "https://api.example.com/x", "status": 403, "vuln_class": "idor",
         "host": "api.example.com"},
    ]))
    s = section("ferramentas", state)
    assert "api.example.com/x" in s.text


def test_ferramentas_empty_text_does_not_name_timeout_as_its_own_category():
    # "timeout" is never tracked separately -- it is only ever a value
    # `degraded_tools[tool]["reason"]` happens to take, already covered by
    # "ferramenta degradada". The old text named it as a third category
    # the fold does not actually maintain -- an empty state must not
    # advertise coverage that doesn't exist.
    s = section("ferramentas", empty_state)
    assert s.lines == []
    assert "timeout" not in s.empty_text.lower()


# -- loops ---------------------------------------------------------------------

def test_loops_shows_reason_and_consecutive_count():
    state = RunState(health=HealthState(loop_incidents=[
        {"reason": "consecutive_no_progress", "consecutive": 5,
         "phase": "hunt", "host": "api.example.com"},
    ]))
    s = section("loops", state)
    assert "consecutive_no_progress" in s.text and "5" in s.text


# -- egress: the real, confirmed, named gap -----------------------------------

def test_egress_section_names_the_real_gap_not_all_clear():
    """No emit site anywhere in `agent/*.py` records egress/container
    health today (confirmed by grep -- see the module docstring). The
    empty text must say so, distinctly from a generic 'nothing happened'
    empty text -- an operator who distrusts the screen must be told "this
    was never measured", not "measured and fine"."""
    s = section("egress", empty_state)
    assert s.lines == []
    lowered = s.empty_text.lower()
    assert "egress" in lowered
    assert lowered.strip() not in ("ok", "tudo certo", "all clear")


# -- mcp: mcp_retry / mcp_pool_drain -------------------------------------------

def test_mcp_section_shows_retry_and_pool_drain():
    state = RunState(health=HealthState(mcp_events=[
        {"type": "mcp_retry", "server": "arsenal", "tool": "sqlmap",
         "attempt": 2, "reason": "TimeoutError", "host": None},
        {"type": "mcp_pool_drain", "server": "rag", "remaining": 1,
         "reason": "spawn failed", "host": None},
    ]))
    s = section("mcp", state)
    assert "arsenal" in s.text and "sqlmap" in s.text
    assert "rag" in s.text and "remaining" not in s.text  # label, not raw key
    assert "1" in s.text


def test_mcp_section_shows_server_skipped():
    """Regression for review finding 1 (Task 3 round 2): a whole MCP server
    dropped at build time (McpBridge._build's `mcp_server_skipped` event) must
    be visible in this section, not just mcp_retry/mcp_pool_drain."""
    state = RunState(health=HealthState(mcp_events=[
        {"type": "mcp_server_skipped", "server": "arsenal",
         "reason": "spawn-failed", "host": None},
    ]))
    s = section("mcp", state)
    assert "arsenal" in s.text
    assert "spawn-failed" in s.text


def test_mcp_server_skipped_filtered_reason_does_not_get_the_alarm_badge():
    """Task 6: `_emit_skip(name, "filtered")` fires for ordinary, intentional
    `allowed_tools` exclusion -- every normal run carries one of these for
    every server the run's own CLI flags disabled on purpose (e.g. `--burp
    off`). Badging it the same `phase_blocked` ⚠ as a genuine spawn failure
    trains the operator to ignore the one alarm that matters. The failure
    reasons (unresolved-command/malformed-env/unresolved-env/spawn-failed/
    malformed-argv) must still carry the alarm badge."""
    from amaterasu.agent.tui.views.health import SECTION_BADGE

    state = RunState(health=HealthState(mcp_events=[
        {"type": "mcp_server_skipped", "server": "burp",
         "reason": "filtered", "host": None},
        {"type": "mcp_server_skipped", "server": "arsenal",
         "reason": "spawn-failed", "host": None},
    ]))
    s = section("mcp", state)
    filtered_key, failed_key = s.badge_keys[0], s.badge_keys[1]
    assert filtered_key != "mcp_server_skipped"
    assert filtered_key is None or SECTION_BADGE.get(filtered_key) is None or \
        SECTION_BADGE.get(filtered_key) != SECTION_BADGE["mcp_server_skipped"]
    assert failed_key == "mcp_server_skipped"


# -- orcamento: budget alloc/reclaim/abandoned/capped -------------------------

def test_orcamento_shows_abandoned_host_and_reason():
    cost = CostState()
    cost.budget["abandoned"].append({"host": "api.example.com", "reason": "no_progress"})
    state = RunState(cost=cost)
    s = section("orcamento", state)
    assert "api.example.com" in s.text and "no_progress" in s.text


def test_orcamento_shows_capped_mid_investigation():
    cost = CostState()
    cost.capped_mid_investigation.append("https://api.example.com/x|id|idor")
    state = RunState(cost=cost)
    s = section("orcamento", state)
    assert "idor" in s.text


# -- humano: non-critical reads differently, no action_key --------------------

@pytest.mark.parametrize("reason,action", [
    ("arsenal_mcp_required_but_absent", "check arsenal MCP server spawn"),
    # Task 8 round 2: provider.py's `mcp_bridge_unavailable` is the SECOND
    # real non-credentials critical (Task 6's own fix shipped without this
    # case covered) -- parameterized here so both are pinned by one test
    # instead of drifting independently.
    ("mcp_bridge_unavailable", "check mcp_config"),
])
def test_critical_but_non_credentials_human_needed_has_no_action_key(reason, action):
    """Task 6 round-1 review finding 1 (+ Task 8 round 2): a critical
    `human_needed` whose reason the credentials modal has no remedy for
    must still badge as a critical line (severity drives the badge), but
    must NOT set action_key or render the 'press c' hint -- that is reserved
    for a reason `credentials.is_credentials_actionable` says is
    credentials-answerable. Before the fix, `severity == 'critical'` alone
    was sufficient and this case wrongly got action_key='c'."""
    s = section("humano", state_with(human_needed(
        reason=reason, action=action, severity="critical")))
    assert s.action_key is None
    assert '"c"' not in s.text
    assert reason in s.text


def test_remedy_operator_overrides_denylist_through_health_section_builder():
    """Round-1 review findings 1/3/5: the emit-site `remedy` branches in
    `is_credentials_actionable` have zero coverage through `health.py`'s
    own builder (`_build_humano`) -- every existing case here resolves
    through the pre-existing `NOT_CREDENTIALS_REASONS` fallback because
    both real `remedy="operator"` reasons are ALSO in that denylist. Use a
    reason that is in NEITHER set, carrying only `remedy="operator"`: this
    must render as non-actionable. Fails red (action_key wrongly becomes
    "c") if the `remedy == "operator"` branch is deleted and the call
    falls through to the denylist check, which would return True (not in
    denylist => actionable) for a reason it has never seen."""
    s = section("humano", state_with(human_needed(
        reason="brand_new_operator_thing", action="check something",
        severity="critical", remedy="operator")))
    assert s.action_key is None
    assert '"c"' not in s.text


def test_remedy_credentials_overrides_denylist_through_health_section_builder():
    """Mirror case: a reason that IS in `NOT_CREDENTIALS_REASONS` (so the
    denylist fallback alone would say non-actionable) but whose emitter
    explicitly declares `remedy="credentials"` must still be actionable --
    the emitter's own declaration wins. Fails red if the
    `remedy == "credentials"` branch is deleted."""
    s = section("humano", state_with(human_needed(
        reason="arsenal_mcp_required_but_absent", action="type creds",
        severity="critical", remedy="credentials")))
    assert s.action_key == "c"


@pytest.mark.parametrize("bad_remedy", ["Operator", "operator ", "OPERATOR",
                                         "mcp_config", "", "   "])
def test_unrecognized_remedy_value_fails_closed_not_actionable(bad_remedy):
    """Round-1 review finding 4: a case/whitespace/vocabulary variant of
    `remedy` (or any value that isn't exactly "credentials" once
    normalized) must NOT silently fall through to the denylist check and
    resolve actionable=True for a reason the denylist has never heard of.
    Before the fix, `is_credentials_actionable` only matched the two exact
    strings "operator"/"credentials", so e.g. `remedy="Operator"` fell
    through to `reason not in NOT_CREDENTIALS_REASONS` -> True -> the
    credentials modal auto-opened despite the emitter declaring an
    operator remedy."""
    s = section("humano", state_with(human_needed(
        reason="brand_new_operator_thing", action="check something",
        severity="critical", remedy=bad_remedy)))
    assert s.action_key is None
    assert '"c"' not in s.text


def test_noncritical_human_needed_has_no_action_key():
    s = section("humano", state_with(human_needed(
        reason="cf_headless_refresh_disabled", action="manual relogin", severity="info")))
    assert s.action_key is None
    assert "manual relogin" in s.text


def test_humano_action_key_suppressed_once_run_has_ended():
    """Respect `run_ended`: a finished run must not keep offering a live
    'press c to respond' action for an alarm that can no longer be acted
    on through this run."""
    state = state_with(human_needed(reason="token_dead", action="relogin"))
    s = [x for x in HealthView().sections(state, run_ended=True) if x.name == "humano"][0]
    assert s.action_key is None


# -- theme: every STYLES token this view uses actually renders through badge --

def test_every_style_token_health_uses_is_registered_in_theme():
    from amaterasu.agent.tui import theme
    from amaterasu.agent.tui.views.health import SECTION_BADGE

    for style, glyph in SECTION_BADGE.values():
        theme.badge(style, glyph, "x")  # raises on an unknown token


# -- Section.text / empty_text contract ---------------------------------------

def test_section_text_is_empty_text_when_no_lines():
    s = Section(name="x", lines=[], empty_text="Nenhuma coisa.")
    assert s.text == "Nenhuma coisa."


def test_section_text_joins_lines_when_present():
    s = Section(name="x", lines=["a", "b"], empty_text="Nenhuma coisa.")
    assert s.text == "a\nb"
