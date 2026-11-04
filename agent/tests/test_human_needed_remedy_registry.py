"""Finish task 5 (redesign-mcproot.md): the declared reason -> remedy mapping
(Task 10's `HUMAN_NEEDED_REMEDY`/`human_needed_detail`) lived in
`agent/deepseek/mcp_bridge.py` -- a DeepSeek-specific module -- even though
it classifies `human_needed` reasons raised by two provider-agnostic
modules (`orchestrator.py::_auth_hunt_recover`, `session_refresh.py`) that
must not import a DeepSeek-specific module just for a telemetry vocabulary.
This moves the registry to `agent/telemetry.py` (where `EventLog` lives),
re-exports it from `mcp_bridge` for back-compat, and routes all four
`human_needed` critical reasons through it -- not just the two the bridge
itself raises."""
from __future__ import annotations

import types

import pytest

from amaterasu.agent import telemetry
from amaterasu.agent.deepseek import mcp_bridge


def test_registry_lives_in_telemetry_not_mcp_bridge():
    assert hasattr(telemetry, "HUMAN_NEEDED_REMEDY")
    assert hasattr(telemetry, "human_needed_detail")


def test_mcp_bridge_reexports_the_same_objects_for_back_compat():
    """`agent/deepseek/provider.py` imports `human_needed_detail` FROM
    `mcp_bridge` -- that import path must keep working, pointing at the SAME
    objects telemetry.py now owns (identity, not just equal values), so a
    future edit to one cannot silently drift from the other."""
    assert mcp_bridge.HUMAN_NEEDED_REMEDY is telemetry.HUMAN_NEEDED_REMEDY
    assert mcp_bridge.human_needed_detail is telemetry.human_needed_detail


def test_all_four_critical_reasons_are_declared():
    """The two bridge-raised reasons (operator-answerable) plus the two
    session/auth reasons that predate this mapping (credentials-answerable,
    previously raw dicts in orchestrator.py/session_refresh.py) must all be
    present."""
    expected = {
        "arsenal_mcp_required_but_absent": "operator",
        "mcp_bridge_unavailable": "operator",
        "no_live_auth_session": "credentials",
        "no_auth_session_registered": "credentials",
        "token_dead": "credentials",
        "cf_headless_refresh_disabled": "credentials",
    }
    for reason, remedy in expected.items():
        assert telemetry.HUMAN_NEEDED_REMEDY.get(reason) == remedy, (
            f"reason {reason!r} missing or misclassified: "
            f"{telemetry.HUMAN_NEEDED_REMEDY.get(reason)!r}")


def test_mapping_reasons_stay_in_sync_with_the_credentials_denylist():
    """Every reason this mapping declares remedy='operator' OR
    remedy='credentials' for was, before Task 10, hand-listed (or must still
    be honored) in `credentials.NOT_CREDENTIALS_REASONS` for OLD records
    with no `remedy` key at all -- the operator-only ones must appear in
    that denylist so the back-compat fallback still classifies them
    correctly."""
    from amaterasu.agent.tui.widgets.credentials import NOT_CREDENTIALS_REASONS

    operator_reasons = {r for r, remedy in telemetry.HUMAN_NEEDED_REMEDY.items()
                        if remedy == "operator"}
    assert operator_reasons <= NOT_CREDENTIALS_REASONS


def test_orchestrator_auth_hunt_recover_routes_through_the_registry():
    """orchestrator.py::_auth_hunt_recover used to hand-roll its own dict
    with no `remedy` key at all. Must now carry remedy='credentials' via
    human_needed_detail, same shape every other critical emit site uses."""
    from amaterasu.agent.orchestrator import _auth_hunt_recover

    events = []

    class _Elog:
        def emit(self, kind, *, phase=None, detail=None, **kw):
            events.append((kind, detail))

    rs = types.SimpleNamespace(mock=False, unattended=True, elog=_Elog())
    out = _auth_hunt_recover(rs, ctx_names=[], transport="runner", send_fn=None)
    assert out == []
    alarms = [d for k, d in events if k == "human_needed"]
    assert len(alarms) == 1
    assert alarms[0]["reason"] == "no_auth_session_registered"
    assert alarms[0]["remedy"] == "credentials"
    assert alarms[0]["severity"] == "critical"


def test_orchestrator_auth_hunt_recover_reason_differs_with_registered_contexts():
    from amaterasu.agent.orchestrator import _auth_hunt_recover

    events = []

    class _Elog:
        def emit(self, kind, *, phase=None, detail=None, **kw):
            events.append((kind, detail))

    rs = types.SimpleNamespace(mock=False, unattended=True, elog=_Elog())
    _auth_hunt_recover(rs, ctx_names=["userA"], transport="runner", send_fn=None)
    alarms = [d for k, d in events if k == "human_needed"]
    assert alarms[0]["reason"] == "no_live_auth_session"
    assert alarms[0]["remedy"] == "credentials"


def test_session_refresh_token_dead_routes_through_the_registry(tmp_path):
    from amaterasu.agent import session_refresh as SR

    events = []

    class _Elog:
        def emit(self, kind, *, phase=None, detail=None, **kw):
            events.append((kind, detail))

    outcome = SR.ensure_fresh(tmp_path, {"name": "u"},
                              probe_fn=lambda ctx: False, refresh_fn=lambda ctx: None,
                              elog=_Elog())
    assert outcome == "human_needed"
    alarms = [d for k, d in events if k == "human_needed"]
    assert len(alarms) == 1
    assert alarms[0]["reason"] == "token_dead"
    assert alarms[0]["remedy"] == "credentials"
