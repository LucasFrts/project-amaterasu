from amaterasu.eval.gen_juiceshop_specs import gen_specs


def test_gen_specs_groups_by_category_and_filters_stars():
    ch = [
        {"name": "Login Admin", "category": "Injection", "difficulty": 2},
        {"name": "DOM XSS", "category": "XSS", "difficulty": 1},
        {"name": "Hard One", "category": "XSS", "difficulty": 5},
    ]
    out = gen_specs(ch, max_stars=3)
    assert set(out) == {"injection", "xss"}
    assert [e["challenge_key"] for e in out["xss"]] == ["DOM XSS"]      # 5★ dropped
    e = out["injection"][0]
    assert e["vuln_class"] == "injection" and e["expected_phase"] == "hunt"
    assert e["challenge_key"] == "Login Admin" and e["difficulty"] == 2
