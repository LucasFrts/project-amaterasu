from amaterasu.agent import orchestrator as orch
from amaterasu.agent.blackboard import Apex


def _apex(tmp_path, staged=None, signals=None):
    apex = Apex(tmp_path / "apex")
    apex.add_subdomain("h", live=True, tech=[])
    sd = apex.subdomain("h")
    sd.state["battery"] = {"staged_candidates": staged or [], "signals": signals or [],
                           "confirmed_classes": [], "cleared_classes": [], "results": []}
    sd.save()
    return apex


def test_bridge_validates_staged_candidate(tmp_path):
    apex = _apex(tmp_path, staged=[{"vuln_class": "xss", "url": "http://h/s?q=1",
                                    "battery_evidence": {"tier": "strong", "otype": "reflection"}}])
    sd = apex.subdomain("h")
    calls = []

    def fake_validate(cand, *, sd, identities, battery_evidence, **kw):
        calls.append((cand["vuln_class"], battery_evidence))
        return True

    summary = orch._battery_bridge(sd, validate_fn=fake_validate, identities=["id"])
    assert summary["validated"] == 1 and summary["confirmed"] == 1
    assert calls[0][1]["otype"] == "reflection"
    assert "xss" in summary["depth_capped_classes"]


def test_bridge_depth_caps_confirmed_class(tmp_path):
    apex = _apex(tmp_path, staged=[{"vuln_class": "sqli", "url": "u",
                                    "battery_evidence": {"tier": "strong"}}])
    sd = apex.subdomain("h")
    orch._battery_bridge(sd, validate_fn=lambda *a, **k: True, identities=["id"])
    assert "sqli" in apex.subdomain("h").state["battery"]["depth_capped_classes"]


def test_bridge_empty_brief_noops(tmp_path):
    apex = _apex(tmp_path)
    sd = apex.subdomain("h")
    summary = orch._battery_bridge(sd, validate_fn=lambda *a, **k: True, identities=["id"])
    assert summary == {"validated": 0, "confirmed": 0,
                       "depth_capped_classes": [], "signals_promoted": 0}


def test_confirmed_class_lead_is_hunted_as_escalation_not_skipped():
    brief = {"staged_candidates": [
        {"vuln_class": "xss", "url": "http://h/s?q=1",
         "battery_evidence": {"tier": "strong", "otype": "reflection"}}]}
    ev = orch._battery_escalation("xss", {"xss"}, brief)
    assert ev is not None and ev["otype"] == "reflection"


def test_unconfirmed_class_gets_no_escalation_block():
    brief = {"staged_candidates": [
        {"vuln_class": "xss", "url": "http://h/s?q=1",
         "battery_evidence": {"tier": "strong", "otype": "reflection"}}]}
    assert orch._battery_escalation("sqli", {"xss"}, brief) is None


def test_escalation_none_when_class_not_capped_even_with_empty_capped_set():
    assert orch._battery_escalation("xss", set(), {}) is None


def test_confirmed_class_with_no_locatable_evidence_returns_none():
    # "idor" is in capped (the battery confirmed it) but no staged_candidates
    # entry carries evidence for it -> must NOT synthesize a placeholder.
    brief = {"staged_candidates": [
        {"vuln_class": "xss", "url": "u", "battery_evidence": {"otype": "reflection"}}]}
    assert orch._battery_escalation("idor", {"idor"}, brief) is None


def test_bridge_persists_real_authz_evidence_into_staged_candidates(tmp_path, monkeypatch):
    """A confirmed authz-routed lead's REAL authz-replay verdict (not a stub) must
    land in staged_candidates so a later _battery_escalation lookup finds it."""
    apex = _apex(tmp_path)
    sd = apex.subdomain("h")
    brief = sd.state["battery"]
    brief["authz_candidates"] = [{"vuln_class": "idor", "url": "http://h/u/1"}]
    sd.save()

    real_top = {"vuln_class": "idor", "confidence": "strong", "why": "cross-account read"}

    def fake_route(cands, *, theory, identities, scope_gate, send_fn):
        return [{"vuln_class": "idor", "url": "http://h/u/1", "source": "battery-authz",
                 "battery_evidence": {"tier": "strong", "otype": "authz-replay",
                                      "evidence": real_top, "url": "http://h/u/1"}}]

    monkeypatch.setattr(orch, "_route_authz_leads", fake_route)

    summary = orch._battery_bridge(sd, validate_fn=lambda *a, **k: True, identities=["id"])
    assert "idor" in summary["depth_capped_classes"]

    persisted_brief = apex.subdomain("h").state["battery"]
    staged_classes = {c.get("vuln_class") for c in persisted_brief["staged_candidates"]}
    assert "idor" in staged_classes

    ev = orch._battery_escalation("idor", {"idor"}, persisted_brief)
    assert ev is not None
    assert ev["otype"] == "authz-replay"
    assert ev["evidence"] == real_top          # the REAL verdict, not a synthesized stub
    assert ev != {"tier": "strong", "otype": "battery-confirmed"}


def test_bridge_routes_jwt_forge_leads_when_session_carries_jwt(tmp_path, monkeypatch):
    """The battery bridge must forge-and-confirm JWT leads over the authz surface
    when an identity carries a JWT. A strong differential stages a jwt-forgery
    candidate and depth-caps the class."""
    _JWT = ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI3Iiwicm9sZSI6InVzZXIifQ."
            "c2lnbmF0dXJldmFsdWVoZXJl")
    apex = _apex(tmp_path)
    sd = apex.subdomain("h")
    brief = sd.state["battery"]
    brief["authz_candidates"] = [{"vuln_class": "idor", "url": "http://h/api/admin"}]
    sd.save()

    from amaterasu.agent.battery import jwt_forge as jf

    def fake_route(cands, specs, *, base_identity, scope_gate, send_fn, **kw):
        assert jf.extract_jwt_from_identity(base_identity) == _JWT  # real JWT passed
        assert {s["technique"] for s in specs} >= {"alg-none", "weak-secret-hs256"}
        return [{"vuln_class": "jwt-forgery", "url": "http://h/api/admin",
                 "source": "battery-jwt-forge",
                 "battery_evidence": {"tier": "strong", "otype": "jwt-forge-authz-diff",
                                      "technique": "alg-none", "url": "http://h/api/admin"}}]

    monkeypatch.setattr(jf, "route_forge_leads", fake_route)

    ident = {"name": "u", "headers": {"Authorization": f"Bearer {_JWT}"}}
    summary = orch._battery_bridge(sd, validate_fn=lambda *a, **k: True,
                                   identities=[ident])
    assert "jwt-forgery" in summary["depth_capped_classes"]
    staged_classes = {c.get("vuln_class")
                      for c in apex.subdomain("h").state["battery"]["staged_candidates"]}
    assert "jwt-forgery" in staged_classes


def test_bridge_skips_jwt_forge_when_no_jwt_identity(tmp_path, monkeypatch):
    apex = _apex(tmp_path)
    sd = apex.subdomain("h")
    brief = sd.state["battery"]
    brief["authz_candidates"] = [{"vuln_class": "idor", "url": "http://h/api/admin"}]
    sd.save()

    from amaterasu.agent.battery import jwt_forge as jf
    called = []
    monkeypatch.setattr(jf, "route_forge_leads",
                        lambda *a, **k: called.append(1) or [])

    orch._battery_bridge(sd, validate_fn=lambda *a, **k: True,
                         identities=[{"name": "no-jwt", "headers": {}}])
    assert called == []  # no JWT on any identity -> forge route never invoked


def test_hunt_body_carries_escalation_instruction():
    body = orch._hunt_body(item={"escalate": True,
                                 "battery_evidence": {"otype": "reflection"},
                                 "vuln_class": "xss", "url": "https://h/a"})
    assert "escalat" in body.lower()


def test_hunt_body_omits_escalation_block_when_not_escalating():
    body = orch._hunt_body(item={"vuln_class": "xss", "url": "https://h/a"})
    assert "battery escalation" not in body.lower()


def test_run_emits_lead_escalated_not_lead_skipped_for_confirmed_class(tmp_path, monkeypatch):
    """Integration: the orchestrator's hunt worklist loop must emit `lead_escalated`
    (reason=battery_escalation) for a battery-confirmed-class lead — never
    `lead_skipped` — and the lead must actually be hunted (a hunt prompt sent for
    it), not dropped."""
    from amaterasu.agent import orchestrator as O
    from amaterasu.agent.blackboard import Apex
    from amaterasu.agent.provider import FakeProvider

    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("a.t.com", live=True, tech=[])
    sd = apex.subdomain("a.t.com")
    sd.state["battery"] = {
        "staged_candidates": [{"vuln_class": "xss", "url": "https://a.t.com/live",
                               "battery_evidence": {"tier": "strong", "otype": "reflection"}}],
        "signals": [], "authz_candidates": [], "confirmed_classes": [],
        "cleared_classes": [], "results": [],
    }
    sd.save()

    # Isolate this test from real 7-Q-gate/LLM validate behavior — confirm the
    # staged xss candidate deterministically so the class lands in `capped`.
    monkeypatch.setattr(O, "_validate_candidate", lambda *a, **k: True)

    def runner_fn(tool, target):
        class _R:
            stdout = "a.t.com\n" if tool == "subfinder" else ""
        return _R()

    def send(method, url, headers, body):
        return {"status": 200, "headers": {}, "body": ""}

    seed = [{"url": "https://a.t.com/live", "host": "a.t.com", "param": "q",
             "vuln_class": "xss", "impact_tier": 1}]
    provider = FakeProvider(['```json\n[]\n```'] * 4)

    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
          seed_surface=seed, phases=["recon", "hunt"], max_hunts=20,
          always_on=False, payload_forge=False, reachability_send_fn=send)

    events = (tmp_path / "t.com" / "events.jsonl").read_text()
    lines = events.splitlines()
    escalated = [l for l in lines if '"lead_escalated"' in l]
    assert escalated, "no lead_escalated event was emitted"
    assert any("battery_escalation" in l for l in escalated)
    # it must never be reported under the old/skip event name
    assert not any("battery_escalation" in l for l in lines if '"lead_skipped"' in l)
    # and the lead must actually have been hunted, not dropped
    hunt_prompts = [c for c in provider.calls if "# THIS LEAD:" in c]
    assert any("/live" in c for c in hunt_prompts), "the escalated lead was never hunted"




def test_bridge_skips_authz_without_identities(tmp_path):
    apex = _apex(tmp_path, staged=[
        {"vuln_class": "idor", "url": "u", "battery_evidence": {}},
        {"vuln_class": "xss", "url": "u2", "battery_evidence": {}}])
    sd = apex.subdomain("h")
    seen = []

    def fake_validate(cand, *, sd, identities, battery_evidence, **kw):
        seen.append(cand["vuln_class"])
        return False

    summary = orch._battery_bridge(sd, validate_fn=fake_validate, identities=None)
    assert "idor" not in seen  # authz skipped without a session
    assert "xss" in seen
    assert summary["validated"] == 1


# ── distinct endpoints of a confirmed class each earn a hunt (2026-11-04) ─────

def _escalation_run(tmp_path, monkeypatch, *, n_leads):
    """Drive the real `run()` with `n_leads` DISTINCT-endpoint leads, all of the
    same battery-confirmed class, and return (escalated, skipped, hunted_urls)."""
    from amaterasu.agent import orchestrator as O
    from amaterasu.agent.blackboard import Apex
    from amaterasu.agent.provider import FakeProvider

    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("a.t.com", live=True, tech=[])
    sd = apex.subdomain("a.t.com")
    sd.state["battery"] = {
        "staged_candidates": [{"vuln_class": "xss", "url": "https://a.t.com/live",
                               "battery_evidence": {"tier": "strong", "otype": "reflection"}}],
        "signals": [], "authz_candidates": [], "confirmed_classes": [],
        "cleared_classes": [], "results": [],
    }
    sd.save()
    monkeypatch.setattr(O, "_validate_candidate", lambda *a, **k: True)

    def runner_fn(tool, target):
        class _R:
            stdout = "a.t.com\n" if tool == "subfinder" else ""
        return _R()

    def send(method, url, headers, body):
        return {"status": 200, "headers": {}, "body": ""}

    seed = [{"url": f"https://a.t.com/x{i}", "host": "a.t.com", "param": "q",
             "vuln_class": "xss", "impact_tier": 1} for i in range(n_leads)]
    provider = FakeProvider(['```json\n[]\n```'] * (n_leads * 6))

    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
          seed_surface=seed, phases=["recon", "hunt"], max_hunts=40,
          always_on=False, payload_forge=False, reachability_send_fn=send)

    lines = (tmp_path / "t.com" / "events.jsonl").read_text().splitlines()
    escalated = [l for l in lines
                 if '"lead_escalated"' in l and "battery_escalation" in l]
    skipped = [l for l in lines
               if '"lead_skipped"' in l and "battery_escalated_class" in l]
    prompts = [c for c in provider.calls if "# THIS LEAD:" in c]
    hunted = {f"x{i}" for i in range(n_leads)
              for c in prompts if f"/x{i}" in c}
    return escalated, skipped, hunted


def test_distinct_endpoints_of_a_confirmed_class_each_earn_an_escalated_hunt(
        tmp_path, monkeypatch):
    """T6/F5 capped a battery-confirmed class at exactly ONE hunt per host, so a
    reflected XSS on `?q=` and one on a different route collapsed into a single
    lead. That reads a vuln CLASS as a finding. On the 2026-11-04 juice-shop
    benchmark it confirmed xss once, skipped every other xss lead, left 4 of 5
    xss challenges at `detect`, and left `scanner_drive` with no eligible lead at
    all (its single xss hunt had already confirmed).

    Up to `ESCALATION_ENDPOINTS_PER_CLASS` distinct endpoints now each earn their
    own hunt -- and each still carries the battery's escalation brief, so F5's
    actual concern (leads 2..N falling into an UNBRIEFED hunt) stays fixed.

    This test and `test_the_escalation_budget_still_bounds_a_confirmed_class`
    SUPERSEDE `test_escalation_capped_to_one_lead_per_host_class` and
    `test_escalation_cap_skips_subsequent_same_class_leads_not_unbriefed_hunt`,
    which asserted the one-per-class cap (1 escalation / 2 skipped out of 3
    distinct-endpoint leads) and were removed with this change. The same two
    scenarios are covered here against the endpoint-counted contract."""
    from amaterasu.agent.config import ESCALATION_ENDPOINTS_PER_CLASS as CAP

    escalated, skipped, hunted = _escalation_run(tmp_path, monkeypatch, n_leads=CAP)
    assert len(escalated) == CAP, f"expected {CAP} escalations, got {len(escalated)}"
    assert skipped == [], f"no lead should be skipped below the cap: {skipped}"
    assert len(hunted) == CAP, f"expected {CAP} distinct endpoints hunted, got {hunted}"


def test_the_escalation_budget_still_bounds_a_confirmed_class(tmp_path, monkeypatch):
    """The bound the F5 ruling wanted is still a bound -- it just counts distinct
    endpoints instead of refusing the second one outright."""
    from amaterasu.agent.config import ESCALATION_ENDPOINTS_PER_CLASS as CAP

    escalated, skipped, hunted = _escalation_run(tmp_path, monkeypatch, n_leads=CAP + 2)
    assert len(escalated) == CAP
    assert len(skipped) == 2, f"the 2 leads over the budget must be skipped: {skipped}"
    assert len(hunted) == CAP
