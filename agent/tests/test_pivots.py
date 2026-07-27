from amaterasu.agent import pivots


def _wl(seeds=(), tested=(), scope=("t.example.com",)):
    return pivots.Worklist(
        list(seeds),
        is_tested=lambda k: k in set(tested),
        in_scope=lambda h: h in set(scope))


def test_pop_order_impact_before_low_value():
    lo = pivots.make_lead(url="https://t.example.com/a", host="t.example.com",
                          vuln_class="open-redirect", case="ranked")
    hi = pivots.make_lead(url="https://t.example.com/b", host="t.example.com",
                          vuln_class="rce", case="ranked")
    wl = _wl([lo, hi])
    assert wl.pop().vuln_class == "rce"
    assert wl.pop().vuln_class == "open-redirect"
    assert wl.pop() is None


def test_concrete_catalog_lead_outranks_bare_misconfig_baseline():
    """A concrete mined endpoint (real surface) must be hunted before a bare always-on
    misconfig class baseline. The money endpoint below is business-logic (impact_weight
    0.0) with matrix rank_boost, vs an info-disclosure baseline carrying base_conf 0.3 —
    without folding rank_boost + concreteness in, the generic baseline wins and the real
    surface gets ~1% of the budget (the observed failure)."""
    catalog = pivots.make_lead(
        url="https://t.example.com/api/front/users/1/payouts/settings",
        host="t.example.com", vuln_class="business-logic",
        seed={"source": "js_api_miner", "rank_boost": 3})
    baseline = pivots.make_lead(
        url="https://t.example.com/", host="t.example.com",
        vuln_class="info-disclosure", seed={"confidence": 0.3})
    # lower priority pops first (min-heap)
    assert catalog.priority < baseline.priority
    wl = _wl([baseline, catalog])
    assert wl.pop().vuln_class == "business-logic"   # concrete money endpoint first


def test_push_rejects_over_depth_cap():
    wl = _wl()
    deep = pivots.make_lead(url="https://t.example.com/x", host="t.example.com",
                            vuln_class="xss", case="pivot",
                            depth=pivots.config.PIVOT_DEPTH_CAP + 1)
    assert wl.push(deep) is False
    assert len(wl) == 0


def test_push_rejects_out_of_scope():
    wl = _wl()
    bad = pivots.make_lead(url="https://evil.org/x", host="evil.org",
                           vuln_class="xss", case="pivot")
    assert wl.push(bad) is False


def test_push_rejects_already_tested_or_queued():
    seed = pivots.make_lead(url="https://t.example.com/x", host="t.example.com",
                            param="q", vuln_class="xss", case="pivot")
    wl = _wl(tested=[seed_key := f"https://t.example.com/x|q|xss"])
    assert wl.push(seed) is False               # already tested
    wl2 = _wl()
    assert wl2.push(seed) is True               # first time
    assert wl2.push(seed) is False              # already queued


def test_key_format_matches_orchestrator():
    lead = pivots.make_lead(url="https://t.example.com/x", host="t.example.com",
                            param="q", vuln_class="xss")
    assert _wl().key(lead) == "https://t.example.com/x|q|xss"


from amaterasu.agent import config as _config


def test_lateral_discovery_emits_sibling_leads():
    parent = pivots.make_lead(
        url="https://t.example/api/users/5/profile", host="t.example",
        vuln_class="idor", case="ranked", depth=0)
    leads = pivots.lateral_discovery(parent)
    urls = {l.url for l in leads}
    # sibling admin/api surface derived from the parent path
    assert any("/admin" in u for u in urls)
    assert all(l.depth == parent.depth + 1 for l in leads)
    assert all(l.case == "pivot" for l in leads)
    assert all(l.host == parent.host for l in leads)


def test_lead_attempt_cap_is_configured():
    assert isinstance(_config.LEAD_ATTEMPT_CAP, int) and _config.LEAD_ATTEMPT_CAP >= 1
