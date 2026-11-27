"""Vuln-class focus filter: restrict a hunt/eval to chosen classes (family-folded),
so budget is spent only on them. Empty focus == no restriction."""
from amaterasu.agent.class_focus import parse_focus, in_focus, filter_leads


def test_parse_empty_is_no_restriction():
    assert parse_focus("") == frozenset()
    assert parse_focus(None) == frozenset()
    assert in_focus("xss", parse_focus("")) is True          # no focus -> all pass
    assert in_focus("", parse_focus("")) is True


def test_parse_folds_tokens_to_families():
    # a category name and its member fold to the SAME family bucket
    from amaterasu.agent.finding_gate import family_of
    f = parse_focus("broken-access-control")
    assert family_of("idor") in f and family_of("auth-bypass") in f


def test_parse_splits_comma_and_semicolon_and_trims():
    f = parse_focus(" xss , injection ; broken-access-control ")
    assert in_focus("xss", f) and in_focus("sqli", f) and in_focus("idor", f)


def test_in_focus_matches_member_of_focused_category():
    f = parse_focus("broken-access-control")
    assert in_focus("idor", f) is True          # member of the access family
    assert in_focus("auth-bypass", f) is True
    assert in_focus("xss", f) is False          # a different family is excluded


def test_in_focus_injection_family_covers_members():
    f = parse_focus("injection")
    assert in_focus("sqli", f) is True
    assert in_focus("xxe", f) is True or in_focus("ssrf", f) is True
    assert in_focus("xss", f) is False


def test_in_focus_classless_lead_is_out_when_focus_set():
    f = parse_focus("xss")
    assert in_focus("", f) is False             # focused run drops classless seeds
    assert in_focus(None, f) is False


def test_in_focus_xss_focus_matches_dom_and_reflected():
    f = parse_focus("xss")
    assert in_focus("xss", f) is True
    assert in_focus("dom-xss", f) is True       # same family


def test_filter_leads_keeps_only_focused_dicts():
    leads = [{"vuln_class": "xss", "url": "a"},
             {"vuln_class": "sqli", "url": "b"},
             {"vuln_class": "idor", "url": "c"},
             {"vuln_class": "", "url": "d"}]
    out = filter_leads(leads, parse_focus("xss,broken-access-control"))
    urls = {l["url"] for l in out}
    assert urls == {"a", "c"}                   # xss + idor(access); sqli + classless dropped


def test_filter_leads_no_focus_returns_all_unchanged():
    leads = [{"vuln_class": "xss"}, {"vuln_class": ""}]
    assert filter_leads(leads, frozenset()) == leads


def test_filter_leads_supports_objects_with_attr():
    class L:
        def __init__(self, vc): self.vuln_class = vc
    leads = [L("xss"), L("sqli")]
    out = filter_leads(leads, parse_focus("xss"))
    assert len(out) == 1 and out[0].vuln_class == "xss"


def test_filter_leads_survives_garbage():
    leads = [None, 42, {"vuln_class": "xss"}]
    out = filter_leads(leads, parse_focus("xss"))
    assert {id(x) for x in out} <= {id(l) for l in leads}   # no raise; subset


# ---- phase pruning under focus ---------------------------------------------
from amaterasu.agent.class_focus import phases_for_focus

_ALL = ["recon", "fingerprint", "triage", "battery", "explore_bot",
        "cve_analyst", "hunt", "auth_hunt", "strix_exploit", "validate", "report"]


def test_phases_no_focus_unchanged():
    assert phases_for_focus(frozenset(), _ALL) == _ALL
    assert phases_for_focus(None, _ALL) == _ALL


def test_phases_xss_drops_authhunt_cve_explore():
    out = phases_for_focus(parse_focus("xss"), _ALL)
    assert "hunt" in out and "validate" in out and "battery" in out
    assert "auth_hunt" not in out      # xss is not the access family
    assert "cve_analyst" not in out    # dropped under any focus
    assert "explore_bot" not in out    # business-logic, not xss
    assert "strix_exploit" in out      # candidate-gated, kept


def test_phases_access_focus_keeps_authhunt_and_explore():
    out = phases_for_focus(parse_focus("broken-access-control"), _ALL)
    assert "auth_hunt" in out          # access family -> authz phase warranted
    assert "explore_bot" in out        # access family -> business-logic warranted
    assert "cve_analyst" not in out    # still dropped under focus


def test_phases_injection_drops_the_three():
    out = phases_for_focus(parse_focus("injection"), _ALL)
    assert "hunt" in out and "battery" in out
    assert "auth_hunt" not in out and "cve_analyst" not in out and "explore_bot" not in out


def test_phases_preserve_order_and_unknown_kept():
    weird = ["recon", "hunt", "a_new_phase", "report"]
    out = phases_for_focus(parse_focus("xss"), weird)
    assert out == weird                # nothing conditional here -> all kept, in order
