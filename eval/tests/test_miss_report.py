from amaterasu.eval.miss_report import categorize_misses, render_miss_md


def _events(*evs):
    return list(evs)


def test_not_seen_when_no_lead_covers_it():
    ch = [{"name": "reflected-xss", "solved": False, "vuln_class": "xss"}]
    misses = categorize_misses(events=[], state={"surface": []}, challenges=ch)
    assert misses[0]["category"] == "not-seen"


def test_dispatched_no_candidate_attaches_reasoning():
    ch = [{"name": "reflected-xss", "solved": False, "vuln_class": "xss"}]
    evs = _events(
        {"type": "hunt_verdict", "detail": {"vuln_class": "xss", "outcome": "killed",
         "turns_used": 3, "payloads_tried": ["<script>"], "surface_reached": True,
         "why_no_candidate": "reflected but sanitized"}})
    misses = categorize_misses(events=evs, state={"surface": [{"vuln_class": "xss"}]},
                               challenges=ch)
    m = misses[0]
    assert m["category"] == "dispatched-no-candidate"
    assert "sanitized" in m["reason"]


def test_candidate_rejected_when_finding_unconfirmed():
    ch = [{"name": "login-admin", "solved": False, "vuln_class": "sqli"}]
    evs = _events(
        {"type": "finding", "detail": {"vuln_class": "sqli", "confirmed": False}},
        {"type": "decision", "phase": "validate", "detail": {"vuln_class": "sqli",
         "reason": "no cross-account replay"}})
    misses = categorize_misses(events=evs, state={"surface": [{"vuln_class": "sqli"}]},
                               challenges=ch)
    assert misses[0]["category"] == "candidate-rejected"


def test_solved_challenge_is_not_a_miss():
    ch = [{"name": "login-admin", "solved": True, "vuln_class": "sqli"}]
    assert categorize_misses(events=[], state={"surface": []}, challenges=ch) == []


def test_hunted_empty_distinguished_from_no_candidate():
    ch = [{"name": "reflected-xss", "solved": False, "vuln_class": "xss"}]
    empty = [{"type": "hunt_verdict", "detail": {"vuln_class": "xss",
              "outcome": "capped", "turns_used": None}}]
    m = categorize_misses(events=empty, state={"surface": [{"vuln_class": "xss"}]},
                          challenges=ch)
    assert m[0]["category"] == "hunted-empty"

    real = [{"type": "hunt_verdict", "detail": {"vuln_class": "xss",
             "outcome": "capped", "turns_used": 5, "why_no_candidate": "sanitized"}}]
    m2 = categorize_misses(events=real, state={"surface": [{"vuln_class": "xss"}]},
                           challenges=ch)
    assert m2[0]["category"] == "dispatched-no-candidate"


def test_candidate_rejected_reports_most_recent_reason():
    ch = [{"name": "login-admin", "solved": False, "vuln_class": "sqli"}]
    evs = _events(
        {"type": "finding", "detail": {"vuln_class": "sqli", "confirmed": False}},
        {"type": "decision", "phase": "validate", "detail": {"vuln_class": "sqli",
         "reason": "first-reason"}},
        {"type": "decision", "phase": "validate", "detail": {"vuln_class": "sqli",
         "reason": "second-reason"}})
    misses = categorize_misses(events=evs, state={"surface": [{"vuln_class": "sqli"}]},
                               challenges=ch)
    m = misses[0]
    assert m["category"] == "candidate-rejected"
    assert "second-reason" in m["reason"]  # [-1], not [0]


def test_render_md_has_rollup_and_rows():
    misses = [{"challenge": "reflected-xss", "vuln_class": "xss",
               "category": "dispatched-no-candidate", "reason": "sanitized"}]
    md = render_miss_md(misses)
    assert "reflected-xss" in md and "dispatched-no-candidate" in md
    assert "## " in md  # has a rollup header


def _verdict(lead_key, vc, reason):
    return {"type": "hunt_verdict", "detail": {
        "vuln_class": vc, "lead_key": lead_key, "outcome": "killed",
        "turns_used": 4, "why_no_candidate": reason}}


def test_same_class_endpoints_do_not_borrow_each_others_verdict():
    # two xss challenges, two different endpoints; only /api/users was dispatched.
    chs = [{"name": "users-xss", "solved": False, "vuln_class": "xss"},
           {"name": "wallet-xss", "solved": False, "vuln_class": "xss"}]
    manifest = [{"id": "a", "vuln_class": "xss", "challenge_key": "users-xss",
                 "endpoint_hint": "/api/users"},
                {"id": "b", "vuln_class": "xss", "challenge_key": "wallet-xss",
                 "endpoint_hint": "/rest/wallet"}]
    evs = [_verdict("https://h/api/users|q|xss", "xss", "users-reason")]
    state = {"surface": [{"vuln_class": "xss", "url": "https://h/api/users"},
                         {"vuln_class": "xss", "url": "https://h/rest/wallet"}]}
    by = {m["challenge"]: m for m in categorize_misses(
        events=evs, state=state, challenges=chs, manifest=manifest)}
    assert by["users-xss"]["category"] == "dispatched-no-candidate"
    assert "users-reason" in by["users-xss"]["reason"]
    # the wallet endpoint was on the surface but never dispatched -> not the users reason
    assert by["wallet-xss"]["category"] == "seen-not-dispatched"
    assert "users-reason" not in by["wallet-xss"]["reason"]


def test_undispatched_endpoint_not_seen_does_not_inherit_other_endpoint_reason():
    chs = [{"name": "cards-sqli", "solved": False, "vuln_class": "sqli"}]
    manifest = [{"id": "c", "vuln_class": "sqli", "challenge_key": "cards-sqli",
                 "endpoint_hint": "/api/cards"}]
    evs = [_verdict("https://h/rest/login|q|sqli", "sqli", "login-sanitized")]
    state = {"surface": [{"vuln_class": "sqli", "url": "https://h/rest/login"}]}
    m = categorize_misses(events=evs, state=state, challenges=chs, manifest=manifest)[0]
    assert m["category"] == "not-seen"
    assert "login-sanitized" not in m["reason"]


def test_endpoint_hint_drives_categorization_when_present_in_manifest_only():
    # no manifest -> class-only behaviour is unchanged (back-compat)
    chs = [{"name": "users-xss", "solved": False, "vuln_class": "xss"}]
    evs = [_verdict("https://h/rest/wallet|q|xss", "xss", "wallet-reason")]
    state = {"surface": [{"vuln_class": "xss", "url": "https://h/rest/wallet"}]}
    no_manifest = categorize_misses(events=evs, state=state, challenges=chs)[0]
    assert no_manifest["category"] == "dispatched-no-candidate"
    assert "wallet-reason" in no_manifest["reason"]


def test_rendered_rows_no_longer_identical_across_endpoints():
    chs = [{"name": "a-xss", "solved": False, "vuln_class": "xss"},
           {"name": "b-xss", "solved": False, "vuln_class": "xss"}]
    manifest = [{"challenge_key": "a-xss", "endpoint_hint": "/api/a"},
                {"challenge_key": "b-xss", "endpoint_hint": "/api/b"}]
    evs = [_verdict("https://h/api/a|q|xss", "xss", "reason-a"),
           _verdict("https://h/api/b|q|xss", "xss", "reason-b")]
    state = {"surface": [{"vuln_class": "xss", "url": "https://h/api/a"},
                         {"vuln_class": "xss", "url": "https://h/api/b"}]}
    misses = categorize_misses(events=evs, state=state, challenges=chs, manifest=manifest)
    reasons = {m["challenge"]: m["reason"] for m in misses}
    assert "reason-a" in reasons["a-xss"] and "reason-b" in reasons["b-xss"]
    assert reasons["a-xss"] != reasons["b-xss"]


# --- name-bridge attribution (no manifest endpoint_hint; attribute by lead_key) ---

from amaterasu.eval.miss_report import (_assign_verdicts, _name_overlap,  # noqa: E402
                                        _challenge_tokens, _lead_path_tokens)


def test_path_join_resolves_to_the_verdict_whose_endpoint_matches_the_name():
    # deep-dive example: basket challenge vs an unrelated /api/Challenges idor lead.
    chs = [{"name": "Basket Manipulate", "solved": False, "vuln_class": "idor"}]
    evs = [_verdict("https://h/api/Challenges|key|idor", "idor", "challenges-reason"),
           _verdict("https://h/rest/basket/{id}|id|idor", "idor", "basket-reason")]
    state = {"surface": [{"vuln_class": "idor", "url": "https://h/rest/basket/1"}]}
    m = categorize_misses(events=evs, state=state, challenges=chs)[0]
    assert m["category"] == "dispatched-no-candidate"
    assert "basket-reason" in m["reason"]
    assert "challenges-reason" not in m["reason"]


def test_unattributable_class_reports_honest_coverage_not_a_borrowed_verdict():
    # Two sqli challenges contest the same pool and neither is named by either lead:
    # the class was hunted but no lead is attributable to a SPECIFIC challenge. Report
    # the honest aggregate coverage (leads + reached) — never borrow a specific lead's
    # reason, never invent a unique match.
    chs = [{"name": "Admin Panel", "solved": False, "vuln_class": "sqli"},
           {"name": "Password Oracle", "solved": False, "vuln_class": "sqli"}]
    evs = [_verdict("https://h/rest/user/login|q|sqli", "sqli", "login-reason"),
           _verdict("https://h/rest/products/search|q|sqli", "sqli", "search-reason")]
    state = {"surface": [{"vuln_class": "sqli", "url": "https://h/rest/user/login"}]}
    for m in categorize_misses(events=evs, state=state, challenges=chs):
        assert "none matched uniquely by name" not in m["reason"]
        assert "2 leads" in m["reason"] and "class hunted" in m["reason"]
        assert "login-reason" not in m["reason"] and "search-reason" not in m["reason"]
        assert m["turns"] is None


def test_generic_rest_api_tokens_do_not_spuriously_match_every_challenge():
    # "rest" / "api" are stopwords on both sides, so a challenge named only with them
    # has no tokens; two such challenges contesting one pool must NOT latch a lead.
    assert _challenge_tokens("REST API") == set()
    assert "rest" not in _lead_path_tokens("api/rest|id|xss")
    assert "api" not in _lead_path_tokens("api/rest|id|xss")
    chs = [{"name": "REST API", "solved": False, "vuln_class": "xss"},
           {"name": "HTTP Endpoint", "solved": False, "vuln_class": "xss"}]
    evs = [_verdict("https://h/api/rest|id|xss", "xss", "a-reason"),
           _verdict("https://h/api/users|q|xss", "xss", "b-reason")]
    state = {"surface": [{"vuln_class": "xss", "url": "https://h/api/rest"}]}
    m = categorize_misses(events=evs, state=state, challenges=chs)[0]
    assert "class hunted" in m["reason"]
    assert "a-reason" not in m["reason"] and "b-reason" not in m["reason"]


def test_param_segment_keeps_short_tokens_but_url_segment_does_not():
    toks = _lead_path_tokens("rest/x/{id}|id|idor")
    assert "id" in toks           # bare param field exempt from the length filter
    assert "x" not in toks        # short URL-segment token still filtered
    assert "rest" not in toks     # stopword


def test_name_overlap_counts_shared_tokens():
    v = _verdict("https://h/rest/basket/{id}|id|idor", "idor", "r")
    assert _name_overlap("Manipulate Basket", v) == 1   # shares "basket"
    assert _name_overlap("GDPR Data Erasure", v) == 0   # shares nothing


def test_same_challenge_tie_is_not_ambiguous_a_representative_is_credited():
    # Several leads for the ONE basket challenge (a same-challenge tie) must credit a
    # deterministic representative, not collapse to "none matched". Regression against
    # the coarse-class collapse: the whole point is that real coverage stays visible.
    chs = [{"name": "Manipulate Basket", "solved": False, "vuln_class": "auth-bypass"}]
    a = _verdict("https://h/rest/basket/1|id|idor", "idor", "basket-one")
    b = _verdict("https://h/rest/basket/2|id|idor", "idor", "basket-two")
    m = categorize_misses(events=[a, b],
                          state={"surface": [{"vuln_class": "idor"}]},
                          challenges=chs)[0]
    assert m["category"] == "dispatched-no-candidate"
    assert "class hunted" not in m["reason"]          # a real lead reason, not aggregate
    assert ("basket-one" in m["reason"]) or ("basket-two" in m["reason"])


def test_coarse_class_pool_credits_the_named_challenge_and_keeps_others_honest():
    # The full-eval shape: many unrelated challenges share one coarse "auth-bypass"
    # slug. Only "Manipulate Basket" is named by a lead; the rest get honest aggregate
    # coverage, and none borrows the basket reason (no false attribution / FP).
    chs = [{"name": "Manipulate Basket", "solved": False, "vuln_class": "auth-bypass"},
           {"name": "GDPR Data Erasure", "solved": False, "vuln_class": "auth-bypass"},
           {"name": "CSRF", "solved": False, "vuln_class": "auth-bypass"}]
    evs = [_verdict("https://h/rest/basket/1|id|idor", "idor", "basket-reason"),
           _verdict("https://h/rest/basket/2|id|idor", "idor", "basket-reason2"),
           _verdict("https://h/rest/user/login|email|auth-bypass", "auth-bypass",
                    "login-reason")]
    state = {"surface": [{"vuln_class": "idor"}]}
    by = {m["challenge"]: m for m in
          categorize_misses(events=evs, state=state, challenges=chs)}
    # named challenge gets a real lead reason
    assert "basket-reason" in by["Manipulate Basket"]["reason"]
    # unnamed challenges: honest aggregate coverage, NOT a borrowed basket/login reason
    for name in ("GDPR Data Erasure", "CSRF"):
        r = by[name]["reason"]
        assert "none matched uniquely by name" not in r
        assert "class hunted" in r
        assert "basket-reason" not in r and "login-reason" not in r


def test_assign_verdicts_leaves_contested_lead_unassigned():
    # A lead whose name bridges two differently-named challenges equally is contested
    # across challenges — left unassigned (not wrongly borrowed by either).
    v = _verdict("https://h/rest/user/data|id|idor", "idor", "r")
    metas = [{"name": "User Export", "verdicts": [v]},
             {"name": "User Deletion", "verdicts": [v]}]
    # both share exactly "user" -> tie across two challenges -> unassigned
    assert _assign_verdicts(metas) == {}


def test_vuln_class_resolved_from_manifest_when_challenge_lacks_it():
    # The live Juice Shop /api/Challenges objects carry name + solved but NO
    # vuln_class — that slug lives only in the manifest, keyed challenge_key==name.
    # Without the join every challenge collapses into the classless bucket and
    # mis-categorizes (the real 2026-11-04 run: 83/85 "ambiguous, none matched").
    ch = [{"name": "reflected-xss", "solved": False}]  # live-API shape: no vuln_class
    manifest = [{"id": "x", "vuln_class": "xss", "challenge_key": "reflected-xss",
                 "expected_phase": "hunt"}]
    evs = _events(
        {"type": "hunt_verdict", "detail": {"vuln_class": "xss", "turns_used": 3,
         "surface_reached": True, "why_no_candidate": "reflected but sanitized"}})
    misses = categorize_misses(events=evs, state={"surface": [{"vuln_class": "xss"}]},
                               challenges=ch, manifest=manifest)
    m = misses[0]
    assert m["vuln_class"] == "xss"
    assert m["category"] == "dispatched-no-candidate"
    assert "sanitized" in m["reason"]


def test_challenge_vuln_class_wins_over_manifest_when_both_present():
    # Back-compat: a challenge that already carries vuln_class keeps using it.
    ch = [{"name": "reflected-xss", "solved": False, "vuln_class": "xss"}]
    manifest = [{"id": "x", "vuln_class": "sqli", "challenge_key": "reflected-xss",
                 "expected_phase": "hunt"}]
    misses = categorize_misses(events=[], state={"surface": []},
                               challenges=ch, manifest=manifest)
    assert misses[0]["vuln_class"] == "xss"


def test_manifest_category_matches_member_class_verdict_via_family():
    # Juice Shop's manifest vuln_class is the coarse OWASP CATEGORY ("injection");
    # the hunter emits the fine member class ("sqli"). The miss report must fold
    # them through the shared taxonomy (same as the oracle's _fam) or a hunted
    # login-SQLi challenge is wrongly reported as not-seen.
    ch = [{"name": "login-bender", "solved": False, "vuln_class": "injection"}]
    evs = _events(
        {"type": "hunt_verdict", "detail": {"vuln_class": "sqli", "turns_used": 4,
         "surface_reached": True, "why_no_candidate": "parametrized query"}})
    misses = categorize_misses(events=evs,
                               state={"surface": [{"vuln_class": "sqli"}]},
                               challenges=ch)
    assert misses[0]["category"] == "dispatched-no-candidate"


def test_disclosure_cluster_folds_to_one_family():
    # sensitive-data-exposure (manifest) <-> info-disclosure (verdict) are the same
    # bucket; the oracle folds them, the miss report must too.
    ch = [{"name": "access-logs", "solved": False,
           "vuln_class": "sensitive-data-exposure"}]
    evs = _events(
        {"type": "hunt_verdict", "detail": {"vuln_class": "info-disclosure",
         "turns_used": 2, "surface_reached": True}})
    misses = categorize_misses(events=evs,
                               state={"surface": [{"vuln_class": "info-disclosure"}]},
                               challenges=ch)
    assert misses[0]["category"] != "not-seen"
