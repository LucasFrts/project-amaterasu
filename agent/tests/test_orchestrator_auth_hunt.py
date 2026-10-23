import json

from amaterasu.agent import orchestrator as O
from amaterasu.agent import auth_hunt as AH
from amaterasu.agent.provider import FakeProvider


def _bootstrap_apex(tmp_path, host="h.test"):
    """A minimal Apex with one fingerprinted host, ready for the auth_hunt phase."""
    base = tmp_path / "targets"
    apex = O.Apex(base / host)
    apex.add_subdomain(host, live=True, tech=["nginx"], tier="core")
    sd = apex.subdomain(host)
    sd.set_fingerprint({"server": {"cve": []}, "js": {"endpoints": []}, "client": {}})
    apex.save()
    return base, host


def test_auth_hunt_noop_without_live_contexts(tmp_path, monkeypatch, capsys):
    base, host = _bootstrap_apex(tmp_path)
    monkeypatch.setattr(AH.session_mod, "list_sessions", lambda apex_dir: [])
    prov = FakeProvider()
    # unattended=True: no operator present to resolve the pause-gate (same
    # contract the eval harness uses) -- the no-session case must still be
    # inert rather than block forever.
    O.run(host, in_scope=[host], base=base, provider=prov,
          runner_fn=lambda *a, **k: {"exit_code": 0, "raw": ""},
          query_fn=lambda *a, **k: [], phases=["auth_hunt"], unattended=True)
    # inert: no authed agent dispatched
    assert not any("# ROLE: auth_hunt" in c for c in prov.calls)
    assert "auth_hunt" in capsys.readouterr().out


def test_auth_hunt_raises_human_needed_without_live_contexts(tmp_path, monkeypatch):
    """Regression: a run with no live AuthContext must hand the ball to the
    operator (critical human_needed + pause-gate), not just silently flag
    auth_untested. --unattended still gets the alert, it just doesn't block."""
    base, host = _bootstrap_apex(tmp_path)
    monkeypatch.setattr(AH.session_mod, "list_sessions", lambda apex_dir: [])
    prov = FakeProvider()
    apex = O.run(host, in_scope=[host], base=base, provider=prov,
                 runner_fn=lambda *a, **k: {"exit_code": 0, "raw": ""},
                 query_fn=lambda *a, **k: [], phases=["auth_hunt"], unattended=True)
    events = [json.loads(l) for l in
              (apex.dir / "events.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    hn = [e for e in events if e["type"] == "human_needed"]
    assert hn, "no human_needed event raised for the no-session auth_hunt case"
    assert hn[0]["detail"]["severity"] == "critical"
    assert apex.state.get("auth_untested") is True


def test_auth_hunt_seeds_authed_surface_and_dispatches(tmp_path, monkeypatch):
    base, host = _bootstrap_apex(tmp_path)
    monkeypatch.setattr(AH.session_mod, "list_sessions", lambda apex_dir: ["userA", "userB"])
    monkeypatch.setattr(O, "_auth_live_contexts",
                        lambda apex_dir, names: ["userA", "userB"])
    # avoid any real egress/network attempt from build_send_fn's leak verification
    monkeypatch.setattr(O.replay_mod, "build_send_fn", lambda *a, **k: (lambda *a2, **k2: {}))
    monkeypatch.setattr(O.auth_hunt_mod, "build_authed_surface",
                        lambda host, **k: [{"url": f"https://{host}/api/orders/8",
                                            "host": host, "param": "8",
                                            "vuln_class": "idor", "case": "replay_case",
                                            "source": "replay", "auth_level": "authed",
                                            "impact_tier": 1, "rank_boost": 3}])
    prov = FakeProvider(['```json\n{"vuln_class":"idor","response":"","proof_note":""}\n```'])
    O.run(host, in_scope=[host], base=base, provider=prov,
          runner_fn=lambda *a, **k: {"exit_code": 0, "raw": ""},
          query_fn=lambda *a, **k: [], phases=["auth_hunt"],
          auth_transport="raw")
    assert any("# ROLE: auth_hunt" in c for c in prov.calls)
    sd = O.Apex(base / host).subdomain(host)
    assert any(it.get("auth_level") == "authed"
               for it in sd.state.get("surface", []))


def test_auth_hunt_browser_transport_wires_send_fn(tmp_path, monkeypatch):
    """Regression: the DEFAULT transport is 'browser'. When live AuthContext
    names exist, the browser branch must build a send_fn via build_auth_send_fn
    and thread that EXACT send_fn into _auth_live_contexts(..., send_fn=...).
    A future refactor (swapped arg order, dropped send_fn=, reversed branch)
    should break this test."""
    base, host = _bootstrap_apex(tmp_path)
    monkeypatch.setattr(AH.session_mod, "list_sessions", lambda apex_dir: ["userA", "userB"])

    sentinel_send_fn = object()
    build_calls = []
    live_calls = []

    def fake_build_auth_send_fn(apex_dir, ctx_names, factory):
        build_calls.append((apex_dir, ctx_names, factory))
        return sentinel_send_fn

    def fake_auth_live_contexts(apex_dir, ctx_names, *, send_fn=None):
        live_calls.append((apex_dir, ctx_names, send_fn))
        return []  # no-op past this point; we only assert the wiring

    monkeypatch.setattr(O, "build_auth_send_fn", fake_build_auth_send_fn)
    monkeypatch.setattr(O, "_auth_live_contexts", fake_auth_live_contexts)

    prov = FakeProvider()
    # unattended=True: this test only asserts wiring (which fn gets which args),
    # not the no-live-contexts pause-gate behavior -- avoid blocking on it.
    O.run(host, in_scope=[host], base=base, provider=prov,
          runner_fn=lambda *a, **k: {"exit_code": 0, "raw": ""},
          query_fn=lambda *a, **k: [], phases=["auth_hunt"], unattended=True)
    # auth_transport defaults to "browser" (not passed above)

    assert len(build_calls) == 1, "build_auth_send_fn was not called on the browser branch"
    apex_dir, ctx_names, factory = build_calls[0]
    assert ctx_names == ["userA", "userB"]
    assert factory is not None

    assert len(live_calls) == 1, "_auth_live_contexts was not called on the browser branch"
    _, live_ctx_names, threaded_send_fn = live_calls[0]
    assert live_ctx_names == ["userA", "userB"]
    assert threaded_send_fn is sentinel_send_fn, (
        "the send_fn returned by build_auth_send_fn must be threaded into "
        "_auth_live_contexts via send_fn=")


def test_unauth_hunt_skips_authed_surface_on_resume(tmp_path, monkeypatch):
    """Regression: a resumed run must not re-hunt auth_hunt-persisted surface items
    with the unauth persona. Simulates state.json left over from a prior
    auth_hunt phase: surface already contains an authed-tagged replay lead and
    NO matching unauth item. The unauth hunt loop (phases=["hunt"]) must not
    dispatch a hunt-role agent against it."""
    base, host = _bootstrap_apex(tmp_path)
    sd = O.Apex(base / host).subdomain(host)
    sd.add_surface([{"url": f"https://{host}/api/orders/8", "host": host,
                      "param": "8", "vuln_class": "idor", "case": "replay_case",
                      "source": "replay", "auth_level": "authed",
                      "impact_tier": 1, "rank_boost": 3}])
    # Only the generic root hunt (fingerprint present, no seeded/suspected leads
    # once the authed item is filtered out) should ever be dispatched.
    prov = FakeProvider(['{"status":"killed","kill_reason":"no signal"}'])
    O.run(host, in_scope=[host], base=base, provider=prov,
          runner_fn=lambda *a, **k: {"exit_code": 0, "raw": ""},
          query_fn=lambda *a, **k: [], phases=["hunt"])
    hunt_calls = [c for c in prov.calls if "# ROLE: hunt" in c]
    assert not any("orders/8" in c or "idor" in c for c in hunt_calls), (
        "unauth hunt loop dispatched a hunt-role agent against an authed "
        "surface item — it must be reserved for auth_hunt")
