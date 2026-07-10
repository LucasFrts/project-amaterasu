from amaterasu.agent.strategist import TargetTheory
from amaterasu.agent.strategist_effects import reorder_hosts


def test_focus_host_rises_above_higher_raw_score():
    remaining = [{"host": "hi.acme.com"}, {"host": "lo.acme.com"}]
    # hi has higher raw score, but lo has the focus class in suspected
    scores = {"hi.acme.com": 0.9, "lo.acme.com": 0.1}
    states = {"hi.acme.com": {"suspected": [{"vuln_class": "xss"}]},
              "lo.acme.com": {"suspected": [{"vuln_class": "ssrf"}]}}
    theory = TargetTheory.from_reply({"strategy": {"focus_class": "ssrf"}})
    out = reorder_hosts(remaining, theory,
                        score_fn=lambda h: scores[h],
                        subdomain_state_fn=lambda h: states[h])
    assert [r["host"] for r in out] == ["lo.acme.com", "hi.acme.com"]


def test_no_theory_preserves_order():
    remaining = [{"host": "a"}, {"host": "b"}]
    out = reorder_hosts(remaining, None, score_fn=lambda h: 0.0,
                        subdomain_state_fn=lambda h: {})
    assert out == remaining


def test_empty_focus_preserves_order():
    remaining = [{"host": "a"}, {"host": "b"}]
    theory = TargetTheory.from_reply({"strategy": {"why": "no focus"}})
    out = reorder_hosts(remaining, theory, score_fn=lambda h: 0.0,
                        subdomain_state_fn=lambda h: {})
    assert out == remaining
