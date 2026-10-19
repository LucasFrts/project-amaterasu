"""#1 probe-per-lead: a SPECIFIC endpoint is probed before a hunt LLM is spent on it.
Unlike the host-root probe (any status = up), a lead probe treats 404/410 as an
absent/invented path (the /api/front/v1/ failure mode) and skips the hunt; any other
status means the endpoint exists and is worth hunting; a transport failure or egress
refusal is INCONCLUSIVE and must still be hunted (never skip for OUR transport)."""
import pytest

from amaterasu.agent import host_budget as hb


def test_present_endpoint_is_worth_hunting():
    for status in (200, 301, 401, 403, 405, 500):
        send = lambda m, u, h, b, s=status: {"status": s, "headers": {}, "body": ""}
        out = hb.probe_lead_reachable("https://h.test/api/x", send_fn=send)
        assert out["worth"] is True and out["status"] == status


@pytest.mark.parametrize("status", [404, 410])
def test_absent_path_is_not_worth_hunting(status):
    send = lambda m, u, h, b: {"status": status, "headers": {}, "body": ""}
    out = hb.probe_lead_reachable("https://h.test/invented/v1/x", send_fn=send)
    assert out["worth"] is False and out["status"] == status


def test_transport_failure_is_inconclusive_hunt_anyway():
    def send(m, u, h, b):
        raise TimeoutError("connect timeout")
    out = hb.probe_lead_reachable("https://h.test/x", send_fn=send, retries=1)
    assert out["worth"] is True            # never skip a lead for OUR transport failure
    assert out.get("inconclusive") is True


def test_egress_refusal_is_inconclusive_hunt_anyway():
    send = lambda m, u, h, b: {"status": 0, "headers": {}, "body": "", "refused": "egress-leak"}
    out = hb.probe_lead_reachable("https://h.test/x", send_fn=send, retries=0)
    assert out["worth"] is True
    assert out["refused"] == "egress-leak"
    assert out.get("inconclusive") is True


def test_404_then_recovers_is_absent_only_if_persistent():
    # a single 404 is authoritative (endpoint absent) — no retry needed to believe it
    calls = {"n": 0}
    def send(m, u, h, b):
        calls["n"] += 1
        return {"status": 404, "headers": {}, "body": ""}
    out = hb.probe_lead_reachable("https://h.test/x", send_fn=send, retries=1)
    assert out["worth"] is False
    assert calls["n"] == 1                 # authoritative status short-circuits retries


def test_absent_lead_is_skipped_not_hunted(tmp_path):
    """Orchestrator wiring: a lead whose concrete path 404s must be skipped (no hunt
    LLM spent, a lead_unreachable event emitted), while a sibling lead that answers
    200 is hunted. Reclaims the 39%-surface_reached=False waste at the source."""
    from amaterasu.agent import orchestrator as O
    from amaterasu.agent.provider import FakeProvider

    def runner_fn(tool, target):
        class _R:
            stdout = "a.t.com\n" if tool == "subfinder" else ""
        return _R()

    # /live answers 200 (hunt it); /ghost 404s (invented path -> skip)
    def send(method, url, headers, body):
        status = 404 if "/ghost" in url else 200
        return {"status": status, "headers": {}, "body": ""}

    seed = [{"url": "https://a.t.com/live", "host": "a.t.com", "param": "q",
             "vuln_class": "idor", "impact_tier": 1},
            {"url": "https://a.t.com/ghost", "host": "a.t.com", "param": "q",
             "vuln_class": "idor", "impact_tier": 1}]
    provider = FakeProvider(['```json\n[]\n```'] * 4)

    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
          seed_surface=seed, phases=["recon", "hunt"], max_hunts=20,
          always_on=False, payload_forge=False, reachability_send_fn=send)

    events = (tmp_path / "t.com" / "events.jsonl").read_text()
    hunt_prompts = [c for c in provider.calls if "# THIS LEAD:" in c]
    assert '"lead_unreachable"' in events, "the 404 lead was not gated"
    assert any("/ghost" in c for c in
               [l for l in events.splitlines() if "lead_unreachable" in l]), \
        "the gated lead should be /ghost"
    # the dead lead must never have been hunted
    assert not any("/ghost" in c for c in hunt_prompts), "spent a hunt on a 404 lead"
    # the live lead is still hunted
    assert any("/live" in c for c in hunt_prompts), "the reachable lead was not hunted"


def test_lead_probe_inconclusive_still_hunts(tmp_path):
    """A lead whose probe is refused by the egress guard is inconclusive -> hunted
    anyway (never skip a lead for OUR transport)."""
    from amaterasu.agent import orchestrator as O
    from amaterasu.agent.provider import FakeProvider

    def runner_fn(tool, target):
        class _R:
            stdout = "a.t.com\n" if tool == "subfinder" else ""
        return _R()

    def refused(method, url, headers, body):
        return {"status": 0, "headers": {}, "body": "", "refused": "egress-leak"}

    seed = [{"url": "https://a.t.com/maybe", "host": "a.t.com", "param": "q",
             "vuln_class": "xss", "impact_tier": 1}]
    provider = FakeProvider(['```json\n[]\n```'] * 2)
    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
          seed_surface=seed, phases=["recon", "hunt"], max_hunts=20,
          always_on=False, payload_forge=False, reachability_send_fn=refused)

    hunt_prompts = [c for c in provider.calls if "# THIS LEAD:" in c]
    assert any("/maybe" in c for c in hunt_prompts), \
        "an inconclusive (egress-refused) lead probe must not skip the lead"
