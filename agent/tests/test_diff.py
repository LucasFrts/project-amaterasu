from amaterasu.agent import diff


def test_body_similarity_identical_json_key_order_independent():
    a = '{"id": 5, "owner": "A"}'
    b = '{"owner": "A", "id": 5}'
    assert diff.body_similarity(a, b) == 1.0


def test_body_similarity_disjoint_is_low():
    assert diff.body_similarity('{"a":1}', '{"zzz":9}') < 0.34


def test_body_similarity_both_empty_is_one():
    assert diff.body_similarity("", "") == 1.0


def test_body_similarity_one_empty_is_zero():
    assert diff.body_similarity("", '{"a":1}') == 0.0


def test_owner_tokens_keeps_long_ids_drops_short():
    inst = {"url": "https://x.test/api/orders/8412?order_id=7731"}
    toks = diff.owner_tokens(inst)
    assert "8412" in toks and "7731" in toks
    # a too-short ref is not owner-unique (avoids coincidental-collision false positives)
    assert diff.owner_tokens({"url": "https://x.test/a/5?ref=42"}) == set()


def _inst():
    return {"url": "https://x.test/api/orders/8412", "baseline_status": 200}


BASE = '{"id": 8412, "owner": "alice", "total": 99}'


def test_classify_strong_idor_cross_sees_owner_object():
    cross = {"status": 200, "body": BASE}          # B got A's object verbatim
    out = diff.classify(instance=_inst(), baseline_body=BASE, cross=cross)
    assert len(out) == 1
    v = out[0]
    assert v["vuln_class"] == "idor" and v["replay_as"] == "cross"
    # single-request (no own-object baseline) caps at weak — strong needs the
    # different-owner confirmation the dual-context sweep supplies.
    assert v["confidence"] == "weak" and v["owner_token_present"] is True


def test_classify_none_when_cross_denied():
    cross = {"status": 403, "body": "forbidden"}
    assert diff.classify(instance=_inst(), baseline_body=BASE, cross=cross) == []


def test_classify_weak_when_owner_token_absent():
    # 200 + high body-sim but the owner's id is NOT in the body -> could be a
    # generic page everyone sees; downgrade to weak, don't cry IDOR. (Baseline is
    # long enough that dropping one token keeps sim >= threshold — that is the point:
    # near-identical body, missing owner token => weak, not strong.)
    base = ('{"id":8412,"owner":"alice","total":99,"city":"paris",'
            '"status":"open","note":"hello world foo bar"}')
    generic = base.replace("8412", "0")            # same page shape, owner id absent
    cross = {"status": 200, "body": generic}
    inst = {"url": "https://x.test/api/orders/8412", "baseline_status": 200}
    out = diff.classify(instance=inst, baseline_body=base, cross=cross)
    assert len(out) == 1 and out[0]["confidence"] == "weak"
    assert out[0]["owner_token_present"] is False


def test_classify_unauth_bac():
    unauth = {"status": 200, "body": BASE}
    out = diff.classify(instance=_inst(), baseline_body=BASE, unauth=unauth)
    assert len(out) == 1
    assert out[0]["vuln_class"] == "bac" and out[0]["replay_as"] == "unauth"
    assert out[0]["confidence"] == "strong"


def test_classify_both_cross_and_unauth():
    resp = {"status": 200, "body": BASE}
    out = diff.classify(instance=_inst(), baseline_body=BASE, cross=resp, unauth=resp)
    assert {v["vuln_class"] for v in out} == {"idor", "bac"}


def test_classify_short_ref_collision_not_strong():
    # high body-sim (only the owner name differs) AND ref 42 appears in the body,
    # but 42/9 are too short to be owner-unique -> must NOT reach strong.
    inst = {"url": "https://x.test/api/orders/9?ref=42", "baseline_status": 200}
    base = ('{"id":9,"owner":"alice","total":42,"city":"paris",'
            '"status":"open","note":"hello world foo bar"}')
    cross = {"status": 200, "body": base.replace("alice", "bob")}   # different owner
    out = diff.classify(instance=inst, baseline_body=base, cross=cross)
    idor = [v for v in out if v["vuln_class"] == "idor"]
    assert idor and idor[0]["confidence"] != "strong"
    assert idor[0]["owner_token_present"] is False


def test_classify_own_object_control_kills_false_idor():
    # cross returns a 200 body that matches BOTH the owner baseline AND the OTHER
    # user's own object -> it's B seeing its own thing, not A's. Must be downgraded.
    inst = {"url": "https://x.test/api/orders/8412", "baseline_status": 200}
    owner_base = '{"id":8412,"owner":"alice","total":99,"note":"hello world"}'
    b_own = owner_base                                   # A and B objects look identical
    cross = {"status": 200, "body": b_own}
    out = diff.classify(instance=inst, baseline_body=owner_base, cross=cross,
                        own_other_body=b_own)
    idor = [v for v in out if v["vuln_class"] == "idor"]
    # own-object control caps to weak (LLM reviews) rather than auto-dropping.
    assert idor and idor[0]["confidence"] == "weak"


def test_classify_strong_idor_survives_when_differs_from_own():
    # cross matches A's object AND differs from B's own object -> genuine IDOR.
    inst = {"url": "https://x.test/api/orders/8412", "baseline_status": 200}
    owner_base = '{"id":8412,"owner":"alice","total":99}'
    b_own = '{"id":5001,"owner":"bob","total":7}'         # B's own object is different
    cross = {"status": 200, "body": owner_base}
    out = diff.classify(instance=inst, baseline_body=owner_base, cross=cross,
                        own_other_body=b_own)
    idor = [v for v in out if v["vuln_class"] == "idor"]
    assert idor and idor[0]["confidence"] == "strong"
    assert idor[0]["differs_from_own"] is True


def test_owner_tokens_excludes_redaction_placeholder():
    inst = {"url": "https://x.test/a/8412?sig=%3Credacted%3E"}
    assert "<redacted>" not in diff.owner_tokens(inst)
    assert "8412" in diff.owner_tokens(inst)
