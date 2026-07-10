from amaterasu.agent.pivots import Worklist, make_lead
from amaterasu.agent.strategist import TargetTheory
from amaterasu.agent.strategist_effects import PendingLeads, apply_theory_effects


def _wl(*leads):
    return Worklist(list(leads), is_tested=lambda k: False, in_scope=lambda h: True)


def test_pending_add_and_drain_is_per_host():
    p = PendingLeads()
    p.add("b.acme.com", [make_lead(url="https://b.acme.com/x", host="b.acme.com")])
    assert p.drain("a.acme.com") == []
    got = p.drain("b.acme.com")
    assert len(got) == 1 and got[0].host == "b.acme.com"
    assert p.drain("b.acme.com") == []              # cleared after drain


def test_apply_effects_boosts_kills_and_routes_spawns():
    here = make_lead(url="https://a.acme.com/1", host="a.acme.com", vuln_class="xss")
    wl = _wl(here)
    pending = PendingLeads()
    theory = TargetTheory.from_reply({
        "strategy": {"focus_class": "ssrf", "deprioritized": ["xss"]},
        "next_leads": [
            {"host": "a.acme.com", "url": "https://a.acme.com/img", "param": "u", "vuln_class": "ssrf"},
            {"host": "b.acme.com", "url": "https://b.acme.com/x", "param": "q", "vuln_class": "ssrf"}]})
    out = apply_theory_effects(theory, worklist=wl, pending=pending, current_host="a.acme.com")
    assert out["killed"] == 1                         # xss dropped
    assert out["spawned_here"] == 1                   # a.acme.com lead into worklist
    assert out["spawned_pending"] == 1               # b.acme.com lead into pending
    assert wl.pop().vuln_class == "ssrf"             # the spawned focus lead is hunted
    assert len(pending.drain("b.acme.com")) == 1


def test_apply_effects_out_of_scope_spawn_here_is_gated():
    wl = Worklist([], is_tested=lambda k: False, in_scope=lambda h: h == "a.acme.com")
    pending = PendingLeads()
    theory = TargetTheory.from_reply({"next_leads": [
        {"host": "a.acme.com", "url": "https://evil.com/x", "param": "q", "vuln_class": "ssrf"}]})
    # url host (evil.com) is out of scope -> dropped, never enqueued to worklist OR pending
    out = apply_theory_effects(theory, worklist=wl, pending=pending, current_host="a.acme.com")
    assert out["spawned_here"] == 0
    assert out["spawned_pending"] == 0          # NOT parked in pending either
    assert wl.pop() is None
    assert pending.drain("evil.com") == []      # scope gate dropped it
