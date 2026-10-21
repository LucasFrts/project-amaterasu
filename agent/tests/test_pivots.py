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


# ── FIX 5: Worklist fail-safe concretizes a templated {id} pivot ──────────────

def _drain_urls(wl):
    out = []
    while (lead := wl.pop()) is not None:
        out.append(lead.url)
    return out


def test_worklist_push_concretizes_templated_pivot():
    from amaterasu.agent import lead_concretize
    host = "t.example.com"
    def conc(url, h):
        return lead_concretize.concretize(url, known_ids=["7", "9"])
    tmpl = pivots.make_lead(url=f"https://{host}/rest/basket/{{id}}", host=host, vuln_class="idor")
    # cluster=False: the cluster key folds numeric ids, so with it on the variants collapse.
    wl = pivots.Worklist([], is_tested=lambda k: False, in_scope=lambda h: h == host,
                         cluster=False, concretize=conc)
    assert wl.push(tmpl) is True
    urls = _drain_urls(wl)
    assert sorted(urls) == [f"https://{host}/rest/basket/7", f"https://{host}/rest/basket/9"]
    assert all("{" not in u for u in urls)
    # flag off (concretize=None): today's behavior, one lead with the placeholder intact
    wl_off = pivots.Worklist([], is_tested=lambda k: False, in_scope=lambda h: h == host,
                             cluster=False)
    assert wl_off.push(tmpl) is True
    assert _drain_urls(wl_off) == [f"https://{host}/rest/basket/{{id}}"]


def test_worklist_push_dedups_concretized_variants_across_waves():
    from amaterasu.agent import lead_concretize
    host = "t.example.com"
    tested = {f"https://{host}/rest/basket/7||idor"}     # variant 7 already hunted earlier
    def conc(url, h):
        return lead_concretize.concretize(url, known_ids=["7", "9"])
    wl = pivots.Worklist([], is_tested=lambda k: k in tested, in_scope=lambda h: h == host,
                         cluster=False, concretize=conc)
    tmpl = pivots.make_lead(url=f"https://{host}/rest/basket/{{id}}", host=host, vuln_class="idor")
    assert wl.push(tmpl) is True
    assert _drain_urls(wl) == [f"https://{host}/rest/basket/9"]   # only the untested variant
    # re-pushing the same template queues nothing new
    assert wl.push(tmpl) is False


# ── FIX 1+4: a concretized id keeps fan-out variants cluster-distinct ────────

def _cluster_wl():
    return pivots.Worklist([], is_tested=lambda k: False,
                           in_scope=lambda h: h == "t.example.com", cluster=True)


def test_cluster_keeps_distinct_concretized_ids_separate():
    wl = _cluster_wl()
    a = pivots.make_lead(url="https://t.example.com/rest/basket/1", host="t.example.com",
                         vuln_class="idor", seed={"concretized": True, "concretized_id": "1"})
    b = pivots.make_lead(url="https://t.example.com/rest/basket/2", host="t.example.com",
                         vuln_class="idor", seed={"concretized": True, "concretized_id": "2"})
    assert wl.push(a) is True
    assert wl.push(b) is True          # distinct ids are distinct variants, not a collapse


def test_cluster_still_collapses_same_concretized_id():
    wl = _cluster_wl()
    seed = {"concretized": True, "concretized_id": "1"}
    first = pivots.make_lead(url="https://t.example.com/rest/basket/1", host="t.example.com",
                             vuln_class="idor", seed=seed)
    again = pivots.make_lead(url="https://t.example.com/rest/basket/1", host="t.example.com",
                             vuln_class="idor", seed=dict(seed))
    assert wl.push(first) is True
    assert wl.push(again) is False     # same id pushed twice still collapses to one


def test_cluster_unconcretized_leads_unchanged():
    # Plain mined endpoints with a numeric segment (no FIX-5 template, no id tag) still
    # collapse under cluster=True — the fix is additive, not a blanket digit rule.
    wl = _cluster_wl()
    assert wl.push(pivots.make_lead(url="https://t.example.com/x/1", host="t.example.com",
                                    vuln_class="idor")) is True
    assert wl.push(pivots.make_lead(url="https://t.example.com/x/2", host="t.example.com",
                                    vuln_class="idor")) is False


def test_concretized_fanout_survives_orchestrator_seed_merge_and_cluster():
    # Production path: js_api_miner-shaped items -> the REAL orchestrator._carry_seed ->
    # make_lead -> a cluster=True Worklist. All three id variants must survive.
    from amaterasu.agent.orchestrator import _carry_seed
    items = [{"url": f"https://t.example.com/rest/basket/{i}", "host": "t.example.com",
              "param": "", "vuln_class": "idor",
              "seed": {"concretized": True, "id_source": "micro_range",
                       "concretized_id": str(i)}} for i in (1, 2, 3)]
    wl = _cluster_wl()
    leads = [pivots.make_lead(url=it["url"], host=it["host"], param=it["param"],
                              vuln_class=it["vuln_class"], seed=_carry_seed(it), case="seed")
             for it in items]
    assert [wl.push(l) for l in leads] == [True, True, True]
    dup = pivots.make_lead(url="https://t.example.com/rest/basket/1", host="t.example.com",
                           param="", vuln_class="idor",
                           seed={"concretized": True, "concretized_id": "1"}, case="seed")
    assert wl.push(dup) is False
