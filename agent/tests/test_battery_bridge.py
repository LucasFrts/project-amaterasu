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


def test_escalation_capped_to_one_lead_per_host_class(tmp_path, monkeypatch):
    """T6 (I6): a confirmed class with N leads on one host must escalate only
    the FIRST one -- _battery_escalation is consulted per-lead with no cap,
    so without this a confirmed class with N always-on/strategist/KB leads on
    the same host spends N LLM hunts chaining the same already-proven fact,
    where main spent 0. Subsequent same-class leads fall through as ordinary
    (non-escalated) leads instead."""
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

    # Isolate from real 7-Q-gate/LLM validate behavior — confirm the staged xss
    # candidate deterministically so the class lands in `capped` (same seam as
    # test_run_emits_lead_escalated_not_lead_skipped_for_confirmed_class above).
    monkeypatch.setattr(O, "_validate_candidate", lambda *a, **k: True)

    def runner_fn(tool, target):
        class _R:
            stdout = "a.t.com\n" if tool == "subfinder" else ""
        return _R()

    def send(method, url, headers, body):
        return {"status": 200, "headers": {}, "body": ""}

    # three distinct-endpoint leads, all the SAME confirmed class ("xss").
    seed = [{"url": f"https://a.t.com/x{i}", "host": "a.t.com", "param": "q",
             "vuln_class": "xss", "impact_tier": 1} for i in range(3)]
    provider = FakeProvider(['```json\n[]\n```'] * 12)

    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
          seed_surface=seed, phases=["recon", "hunt"], max_hunts=20,
          always_on=False, payload_forge=False, reachability_send_fn=send)

    events = (tmp_path / "t.com" / "events.jsonl").read_text()
    lines = events.splitlines()
    escalated = [l for l in lines
                 if '"lead_escalated"' in l and "battery_escalation" in l]
    assert len(escalated) == 1, f"expected exactly 1 escalation, got {len(escalated)}"


def test_escalation_cap_skips_subsequent_same_class_leads_not_unbriefed_hunt(tmp_path, monkeypatch):
    """F5 (Stage-5 correction round): T6's cap bounds ESCALATIONS, not HUNTS.
    Leads 2 and 3 of the SAME confirmed class, after the first already
    escalated, must be SKIPPED (budget reclaimed via mark_tested) — not
    fall through into a full LLM hunt with no escalation brief and no
    battery_evidence, which is what `main`'s own `_battery_capped_skip`
    always did and T6 silently dropped for leads after the first."""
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
             "vuln_class": "xss", "impact_tier": 1} for i in range(3)]
    provider = FakeProvider(['```json\n[]\n```'] * 12)

    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
          seed_surface=seed, phases=["recon", "hunt"], max_hunts=20,
          always_on=False, payload_forge=False, reachability_send_fn=send)

    events = (tmp_path / "t.com" / "events.jsonl").read_text()
    lines = events.splitlines()
    skipped = [l for l in lines
              if '"lead_skipped"' in l and "battery_escalated_class" in l]
    assert len(skipped) == 2, f"expected the 2 non-escalated same-class leads skipped, got {len(skipped)}"
    # the two skipped leads must never have reached a hunt prompt
    hunt_prompts = [c for c in provider.calls if "# THIS LEAD:" in c]
    hunted_urls = {u for c in hunt_prompts
                  for u in ("x0", "x1", "x2") if f"/{u}" in c}
    assert len(hunted_urls) == 1, f"expected exactly 1 of the 3 same-class leads hunted, got {hunted_urls}"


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
