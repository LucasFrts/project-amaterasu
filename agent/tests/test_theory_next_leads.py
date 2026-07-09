from amaterasu.agent.strategist import TargetTheory, reflect_body


def test_next_leads_parsed_and_truncated():
    reply = {"strategy": {"focus_class": "SSRF", "deprioritized": ["XSS", "csrf"]},
             "next_leads": [
                 {"host": "a.acme.com", "url": "https://a.acme.com/img", "param": "u",
                  "vuln_class": "ssrf", "why": "next.js image proxy"},
                 {"host": "b.acme.com", "url": "https://b.acme.com/x", "param": "q",
                  "vuln_class": "ssrf", "why": "same stack"},
                 {"host": "c.acme.com", "url": "https://c.acme.com/y", "param": "r",
                  "vuln_class": "ssrf", "why": "same"},
                 {"host": "d.acme.com", "url": "https://d.acme.com/z", "param": "s",
                  "vuln_class": "ssrf", "why": "overflow past cap"}]}
    t = TargetTheory.from_reply(reply)
    assert len(t.next_leads) == 3                 # truncated to THEORY_MAX_SPAWN
    assert t.next_leads[0]["host"] == "a.acme.com"


def test_boost_and_drop_accessors_normalize():
    t = TargetTheory.from_reply({"strategy": {"focus_class": "SSRF",
                                              "deprioritized": ["XSS", "CSRF"]}})
    assert t.boost_class() == "SSRF"
    assert t.drop_classes() == {"xss", "csrf"}


def test_next_leads_absent_or_malformed_is_empty():
    assert TargetTheory.from_reply({"strategy": {"focus_class": "x"}}).next_leads == []
    assert TargetTheory.from_reply({"next_leads": "nope"}).next_leads == []
    assert TargetTheory.from_reply({"next_leads": [1, "x", {"host": "h", "url": "u"}]}
                                   ).next_leads == [{"host": "h", "url": "u"}]


def test_reflect_body_advertises_next_leads_no_chrome():
    body = reflect_body("h", "DIGEST", [])
    assert "next_leads" in body
    assert "chrome" not in body.lower()
