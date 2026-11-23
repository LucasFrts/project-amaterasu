from amaterasu.agent.xss_surface import enumerate_injection_points


def test_enumerate_emits_xss_item_for_reflective_param():
    surface = [{"url": "https://x/rest/products/search?q=", "method": "GET"}]
    out = enumerate_injection_points(surface)
    assert any(i["vuln_class"] == "xss" and "q" in i["params"] for i in out)
    assert all(i["source"] == "xss-surface" for i in out)


def test_enumerate_skips_endpoint_with_no_xss_class():
    surface = [{"url": "https://x/static/logo.png", "method": "GET"}]
    assert enumerate_injection_points(surface) == []


def test_enumerate_dedups():
    surface = [{"url": "https://x/s?q=", "method": "GET"},
               {"url": "https://x/s?q=", "method": "GET"}]
    out = enumerate_injection_points(surface)
    pairs = [(i["url"], p) for i in out for p in i["params"]]
    assert pairs and len(set(pairs)) == len(pairs)


def test_enumerate_does_not_reemit_already_param_bearing_item():
    surface = [{"url": "https://x/s", "method": "GET", "params": ["q"], "vuln_class": "xss"}]
    assert enumerate_injection_points(surface) == []


def test_enumerate_survives_garbage_items():
    assert enumerate_injection_points([None, 5, {"url": None}, {}]) == []
