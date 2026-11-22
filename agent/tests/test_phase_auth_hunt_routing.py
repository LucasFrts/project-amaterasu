"""FIX #1 — auth_hunt DETERMINISTIC-FIRST authz routing.

Before this fix `_phase_auth_hunt` fanned EVERY kept authz lead straight into an LLM
`run_agent("auth_hunt", …)` dispatch; the deterministic cross-account
impact_validation replay (`impact_check` → the spoof/method_version/mass_assign arms)
was NEVER reached in the phase. After the worklist-filter widening that blew the LLM
dispatch count 23→64 at ~flat BAC conversion.

These tests pin the new routing: an authz-class lead goes to the deterministic replay
FIRST; a strong verdict is promoted via the 7-Q gate with NO LLM dispatch; the residual
LLM fan-out is PROPORTIONALLY capped; non-authz / unresolved leads still fall through to
the LLM dispatch unchanged.

Seam style mirrors test_orchestrator_auth_hunt.py (O.run integration, FakeProvider) +
test_battery_authz_route.py (impact_check seam).
"""
import json

from amaterasu.agent import orchestrator as O
from amaterasu.agent import auth_hunt as AH
from amaterasu.agent import impact_validation as IV
from amaterasu.agent import config as CFG
from amaterasu.agent.provider import FakeProvider


def _bootstrap_apex(tmp_path, host="h.test"):
    base = tmp_path / "targets"
    apex = O.Apex(base / host)
    apex.add_subdomain(host, live=True, tech=["nginx"], tier="core")
    sd = apex.subdomain(host)
    sd.set_fingerprint({"server": {"cve": []}, "js": {"endpoints": []}, "client": {}})
    apex.save()
    return base, host


def _wire_two_live_contexts(monkeypatch, surface_leads):
    """Two registered + live AuthContexts, a no-op replay transport, and a fixed
    authed surface. Leaves IV.impact_check to the per-test monkeypatch."""
    monkeypatch.setattr(AH.session_mod, "list_sessions",
                        lambda apex_dir: ["userA", "userB"])
    # identities for _build_iv_identities must load as dicts
    monkeypatch.setattr(O.session_mod, "load",
                        lambda apex_dir, n: {"name": n, "cookies": {"sid": n}})
    monkeypatch.setattr(O, "_auth_live_contexts",
                        lambda apex_dir, names, **k: ["userA", "userB"])
    # no real egress from build_send_fn's leak verification
    monkeypatch.setattr(O.replay_mod, "build_send_fn",
                        lambda *a, **k: (lambda *a2, **k2: {}))
    monkeypatch.setattr(O.auth_hunt_mod, "build_authed_surface",
                        lambda host, **k: list(surface_leads))
    # keep the deterministic revocation / session-fixation checks inert (noise-free)
    monkeypatch.setattr(O.revocation_mod, "run_host", lambda *a, **k: [])
    monkeypatch.setattr(O.session_fixation_mod, "run_host", lambda *a, **k: [])


def _events(apex_dir):
    return [json.loads(l) for l in
            (apex_dir / "events.jsonl").read_text(encoding="utf-8").splitlines()
            if l.strip()]


def _auth_dispatches(events):
    return [e for e in events
            if e["type"] == "agent_dispatch" and e.get("phase") == "auth_hunt"]


def _idor_lead(host, n):
    return {"url": f"https://{host}/api/orders/{n}", "host": host, "param": str(n),
            "vuln_class": "idor", "case": "replay_case", "source": "replay",
            "auth_level": "authed", "impact_tier": 1, "rank_boost": 3}


# ── 1. impact_check is REACHED for an authz lead (no longer bypassed) ──────────
def test_authz_lead_reaches_deterministic_impact_check(tmp_path, monkeypatch):
    base, host = _bootstrap_apex(tmp_path)
    _wire_two_live_contexts(monkeypatch, [_idor_lead(host, 8)])
    called = []

    def _rec_impact(cand, *, theory, identities, scope_gate, send_fn):
        called.append(cand.get("vuln_class"))
        return None   # not strong -> falls through, but it RAN

    monkeypatch.setattr(IV, "impact_check", _rec_impact)

    prov = FakeProvider(['```json\n{"vuln_class":"idor","response":"","proof_note":""}\n```'])
    O.run(host, in_scope=[host], base=base, provider=prov,
          runner_fn=lambda *a, **k: {"exit_code": 0, "raw": ""},
          query_fn=lambda *a, **k: [], phases=["auth_hunt"], auth_transport="raw")

    assert called, "deterministic impact_check was never reached in auth_hunt"
    ev = _events(O.Apex(base / host).dir)
    subs = [e for e in ev if e["type"] == "subsystem"
            and e["detail"].get("name") == "impact_validation"
            and e.get("phase") == "auth_hunt"]
    assert subs and subs[0]["detail"]["ran"] is True


# ── 2. strong verdict → promoted via 7-Q gate, NO LLM dispatch for that lead ───
def test_strong_verdict_promotes_without_llm_dispatch(tmp_path, monkeypatch):
    base, host = _bootstrap_apex(tmp_path)
    _wire_two_live_contexts(monkeypatch, [_idor_lead(host, 8)])

    monkeypatch.setattr(IV, "impact_check",
                        lambda cand, *, theory, identities, scope_gate, send_fn: {
                            "ran": True,
                            "top": {"vuln_class": "idor", "confidence": "strong",
                                    "why": "cross-user object leak"}})
    validated = []

    def _rec_validate(cand, **kw):
        validated.append(cand)
        return True    # gate promotes

    monkeypatch.setattr(O, "_validate_candidate", _rec_validate)

    prov = FakeProvider()
    O.run(host, in_scope=[host], base=base, provider=prov,
          runner_fn=lambda *a, **k: {"exit_code": 0, "raw": ""},
          query_fn=lambda *a, **k: [], phases=["auth_hunt"], auth_transport="raw")

    assert validated, "strong verdict never reached _validate_candidate (7-Q gate)"
    assert validated[0].get("source") == "battery-authz"
    ev = _events(O.Apex(base / host).dir)
    assert _auth_dispatches(ev) == [], \
        "a strong deterministic verdict must NOT spend an LLM auth_hunt dispatch"
    assert not any("# ROLE: auth_hunt" in c for c in prov.calls)


# ── 3. residual LLM dispatch uses a MIDDLE cap (not the starving ~4, not full 64) ──
# Guards both failure modes: the context sub-cap that throttled auth_hunt to ~4 and
# starved productive hunts (regressed 23%->13%), AND the uncapped full budget that
# barely moved impact at 2x cost. The LLM cap is min(auth_budget, AUTH_HUNT_LLM_CAP);
# the deterministic pre-check only skips leads it resolves strongly (none here).
def test_residual_llm_dispatch_uses_middle_cap(tmp_path, monkeypatch):
    base, host = _bootstrap_apex(tmp_path)
    leads = [_idor_lead(host, n) for n in range(1, 8)]   # 7 unresolved authz leads
    _wire_two_live_contexts(monkeypatch, leads)
    # every lead's deterministic replay comes up empty -> all fall through to LLM
    monkeypatch.setattr(IV, "impact_check",
                        lambda cand, *, theory, identities, scope_gate, send_fn: None)

    prov = FakeProvider(['```json\n{"status":"killed","kill_reason":"n"}\n```'] * 30)
    O.run(host, in_scope=[host], base=base, provider=prov,
          runner_fn=lambda *a, **k: {"exit_code": 0, "raw": ""},
          query_fn=lambda *a, **k: [], phases=["auth_hunt"], auth_transport="raw")

    ev = _events(O.Apex(base / host).dir)
    done = [e for e in ev if e["type"] == "auth_hunt_done"][-1]["detail"]
    # the cap is the middle value bounded by the budget -- NOT a tiny context sub-cap
    assert done["llm_cap"] == min(done["budget"], CFG.AUTH_HUNT_LLM_CAP)
    assert done["llm_cap"] > 4   # not the starving context sub-cap
    # the 7 unresolved leads (< cap 16) all reach the LLM, bounded by the cap
    assert len(_auth_dispatches(ev)) == min(len(leads), done["llm_cap"])


# ── 4a. a payload-fuzz lead is still skipped (not auth_hunt's job) ─────────────
def test_payload_fuzz_lead_still_skipped(tmp_path, monkeypatch):
    base, host = _bootstrap_apex(tmp_path)
    fuzz = {"url": f"https://{host}/rest/products/search", "host": host,
            "param": "q", "vuln_class": "sqli", "case": "ranked",
            "source": "surface", "auth_level": "authed"}
    _wire_two_live_contexts(monkeypatch, [fuzz])
    impact_calls = []
    monkeypatch.setattr(IV, "impact_check",
                        lambda cand, **k: impact_calls.append(1) or None)

    prov = FakeProvider()
    O.run(host, in_scope=[host], base=base, provider=prov,
          runner_fn=lambda *a, **k: {"exit_code": 0, "raw": ""},
          query_fn=lambda *a, **k: [], phases=["auth_hunt"], auth_transport="raw")

    ev = _events(O.Apex(base / host).dir)
    # payload-fuzz never enters the worklist: no deterministic replay, no dispatch
    assert impact_calls == []
    assert _auth_dispatches(ev) == []
    assert any(e["type"] == "auth_hunt_lead_skipped"
               and e["detail"].get("reason") == "not_authz_surface" for e in ev)


# ── 4b. a coarse-class server lead still falls through to the LLM dispatch ─────
def test_coarse_class_lead_falls_through_to_llm(tmp_path, monkeypatch):
    base, host = _bootstrap_apex(tmp_path)
    # object-scoped business-logic lead: kept by authz_eligible, but NOT is_authz_class,
    # so the deterministic authz replay does not apply -> must still reach the LLM hunt.
    coarse = {"url": f"https://{host}/api/orders/5", "host": host, "param": "5",
              "vuln_class": "business-logic", "case": "ranked", "source": "surface",
              "auth_level": "authed"}
    _wire_two_live_contexts(monkeypatch, [coarse])
    monkeypatch.setattr(IV, "impact_check",
                        lambda cand, *, theory, identities, scope_gate, send_fn: None)

    prov = FakeProvider(['```json\n{"status":"killed","kill_reason":"n"}\n```'])
    O.run(host, in_scope=[host], base=base, provider=prov,
          runner_fn=lambda *a, **k: {"exit_code": 0, "raw": ""},
          query_fn=lambda *a, **k: [], phases=["auth_hunt"], auth_transport="raw")

    ev = _events(O.Apex(base / host).dir)
    assert len(_auth_dispatches(ev)) == 1, \
        "a non-authz coarse-class lead must still fall through to the LLM auth_hunt"
    assert any("# ROLE: auth_hunt" in c for c in prov.calls)
