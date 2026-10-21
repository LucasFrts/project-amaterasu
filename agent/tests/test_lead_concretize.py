"""FIX 5: templated `{id}` leads are concretized before dispatch (agent/lead_concretize.py).

Pure + offline: no network, no LLM. The catalog/worklist integration tests live in
test_js_api_miner.py and test_pivots.py.
"""
from amaterasu.agent import config
from amaterasu.agent import js_api_miner as M
from amaterasu.agent.lead_concretize import concretize, has_placeholder, known_ids_for

BASKET = "https://t.example.com/rest/basket/{id}"


def test_has_placeholder_detects_all_forms():
    assert has_placeholder("https://x.com/a/{id}")
    assert has_placeholder("https://x.com/a/{userId}/b")
    assert has_placeholder("https://x.com/a/{}")
    assert not has_placeholder("https://x.com/rest/basket/2")


def test_concretize_no_placeholder_passthrough():
    assert concretize("https://x.com/rest/basket/2") == ["https://x.com/rest/basket/2"]


def test_concretize_known_ids_wins_over_micro_range():
    assert concretize(BASKET, known_ids=["7", "9"]) == [
        "https://t.example.com/rest/basket/7",
        "https://t.example.com/rest/basket/9",
    ]


def test_concretize_fallback_micro_range():
    out = concretize(BASKET)
    assert out == [f"https://t.example.com/rest/basket/{i}"
                   for i in range(1, config.JS_CATALOG_ID_FALLBACK_RANGE + 1)]


def test_concretize_caps_known_ids_at_max_per_lead():
    out = concretize(BASKET, known_ids=["1", "2", "3", "4", "5"])
    assert len(out) == config.KNOWN_ID_MAX_PER_LEAD


def test_concretize_substitutes_every_placeholder_occurrence():
    assert concretize("https://x.com/a/{id}/b/{id}", known_ids=["5"]) == [
        "https://x.com/a/5/b/5"]


def test_known_ids_for_matches_normalized_template():
    inst = [
        {"method": "GET", "path": "/rest/basket/:id", "url": "https://t.example.com/rest/basket/4", "params": []},
        {"method": "GET", "path": "/rest/products/:id/reviews",
         "url": "https://t.example.com/rest/products/9/reviews", "params": []},
    ]
    assert known_ids_for(BASKET, inst) == ["4"]                       # same template
    assert known_ids_for("https://t.example.com/rest/products/{id}/reviews", inst) == ["9"]
    assert known_ids_for("https://t.example.com/rest/users/{id}", inst) == []  # other endpoint
    assert known_ids_for(BASKET, inst, method="POST") == []           # method must match


def test_concretize_fail_open_on_bad_regex_input():
    assert concretize(None) == []
    assert concretize("") == []
    assert known_ids_for(None, None) == []
    assert known_ids_for("https://x.com/{id}", [None, 5, {"path": 3}]) == []
    assert concretize(BASKET, micro_range="not-an-int") == []        # never raises


def test_kill_switch_restores_pre_fix_catalog_output(monkeypatch):
    monkeypatch.setattr(config, "LEAD_CONCRETIZE_ENABLED", False)
    cat = [{"method": "GET", "path": "/rest/basket/{id}", "sensitive": False, "params": []}]
    items = M.catalog_to_surface(cat, "t.example.com", base_url="https://t.example.com")
    assert items and all(s["url"] == "https://t.example.com/rest/basket/{id}" for s in items)
    assert all("seed" not in s for s in items)
