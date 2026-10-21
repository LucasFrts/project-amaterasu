# amaterasu/agent/tests/test_auth_hunt_turn_cap.py
"""S2: optional, lower per-item turn budget for the authed-hunt dispatch.

Note: the brief's suggested filename (test_auth_hunt_budget.py) already exists
for a different purpose (compute_auth_hunt_budget — how many auth hunts to run
per host). This file covers the NEW per-item turn-cap helper (auth_hunt_turns)
under a distinct name to avoid clobbering that file.
"""
from amaterasu.agent.config import (auth_hunt_turns, HUNT_MAX_TURNS,
                                     AUTH_HUNT_MAX_TURNS, IMPACT_CLASSES)


def test_auth_turns_flag_off_full_budget():
    assert auth_hunt_turns("idor", compact=False) == HUNT_MAX_TURNS
    assert auth_hunt_turns(None, compact=False) == HUNT_MAX_TURNS


def test_auth_turns_impact_class_full_when_on():
    cls = next(iter(IMPACT_CLASSES))
    assert auth_hunt_turns(cls, compact=True) == HUNT_MAX_TURNS


def test_auth_turns_nonimpact_capped_when_on():
    assert "open-redirect" not in IMPACT_CLASSES
    assert auth_hunt_turns("open-redirect", compact=True) == AUTH_HUNT_MAX_TURNS


def test_auth_turns_none_class_capped_when_on():
    # No vuln_class -> not in IMPACT_CLASSES -> capped when compact is on.
    assert auth_hunt_turns(None, compact=True) == AUTH_HUNT_MAX_TURNS


def test_dispatch_flag_off_omits_max_turns_override(tmp_path, monkeypatch):
    """Flag OFF (default): the auth_hunt dispatch passes the SAME kwargs as
    today — no max_turns override (run_agent's own default, 40, applies)."""
    from amaterasu.agent import orchestrator as O
    from amaterasu.agent import auth_hunt as AH
    from amaterasu.agent.provider import FakeProvider

    base = tmp_path / "targets"
    host = "h.test"
    apex = O.Apex(base / host)
    apex.add_subdomain(host, live=True, tech=["nginx"], tier="core")
    sd = apex.subdomain(host)
    sd.set_fingerprint({"server": {"cve": []}, "js": {"endpoints": []}, "client": {}})
    apex.save()

    monkeypatch.setattr(AH.session_mod, "list_sessions", lambda apex_dir: ["userA"])
    monkeypatch.setattr(O, "_auth_live_contexts", lambda apex_dir, names, **k: ["userA"])
    monkeypatch.setattr(O.replay_mod, "build_send_fn", lambda *a, **k: (lambda *a2, **k2: {}))
    monkeypatch.setattr(
        O.auth_hunt_mod, "build_authed_surface",
        lambda host, **k: [{"url": f"https://{host}/api/orders/8", "host": host,
                             "param": "8", "vuln_class": "open-redirect",
                             "case": "replay_case", "source": "replay",
                             "auth_level": "authed", "impact_tier": 1, "rank_boost": 3}])

    captured = {}

    def _fake_run_agent(role, body, in_scope, **kw):
        if role == "auth_hunt":
            captured.update(kw)
        return {"role": role, "raw": "{}", "data": {}, "turns_used": None}

    monkeypatch.setattr(O, "run_agent", _fake_run_agent)
    O.run(host, in_scope=[host], base=base, provider=FakeProvider(),
          runner_fn=lambda *a, **k: {"exit_code": 0, "raw": ""},
          query_fn=lambda *a, **k: [], phases=["auth_hunt"], auth_transport="raw")

    assert captured, "auth_hunt dispatch was never reached"
    assert "max_turns" not in captured, (
        "flag OFF must be byte-identical to today: no max_turns override passed")
    assert captured.get("tools_on") is True


def test_dispatch_flag_on_nonimpact_item_passes_capped_max_turns(tmp_path, monkeypatch):
    """Flag ON, non-impact-class item: the dispatch passes max_turns=AUTH_HUNT_MAX_TURNS."""
    from amaterasu.agent import orchestrator as O
    from amaterasu.agent import auth_hunt as AH
    from amaterasu.agent.provider import FakeProvider
    from amaterasu.agent.config import AUTH_HUNT_MAX_TURNS

    base = tmp_path / "targets"
    host = "h.test"
    apex = O.Apex(base / host)
    apex.add_subdomain(host, live=True, tech=["nginx"], tier="core")
    sd = apex.subdomain(host)
    sd.set_fingerprint({"server": {"cve": []}, "js": {"endpoints": []}, "client": {}})
    apex.save()

    monkeypatch.setattr(AH.session_mod, "list_sessions", lambda apex_dir: ["userA"])
    monkeypatch.setattr(O, "_auth_live_contexts", lambda apex_dir, names, **k: ["userA"])
    monkeypatch.setattr(O.replay_mod, "build_send_fn", lambda *a, **k: (lambda *a2, **k2: {}))
    monkeypatch.setattr(
        O.auth_hunt_mod, "build_authed_surface",
        lambda host, **k: [{"url": f"https://{host}/api/orders/8", "host": host,
                             "param": "8", "vuln_class": "open-redirect",
                             "case": "replay_case", "source": "replay",
                             "auth_level": "authed", "impact_tier": 1, "rank_boost": 3}])

    captured = {}

    def _fake_run_agent(role, body, in_scope, **kw):
        if role == "auth_hunt":
            captured.update(kw)
        return {"role": role, "raw": "{}", "data": {}, "turns_used": None}

    monkeypatch.setattr(O, "run_agent", _fake_run_agent)
    O.run(host, in_scope=[host], base=base, provider=FakeProvider(),
          runner_fn=lambda *a, **k: {"exit_code": 0, "raw": ""},
          query_fn=lambda *a, **k: [], phases=["auth_hunt"], auth_transport="raw",
          auth_hunt_compact=True)

    assert captured.get("max_turns") == AUTH_HUNT_MAX_TURNS
    assert captured.get("tools_on") is True
