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


def test_owner_tokens_from_path_id_and_query_ref():
    inst = {"url": "https://x.test/api/orders/8412?order_id=77"}
    toks = diff.owner_tokens(inst)
    assert "8412" in toks and "77" in toks
