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


# ---- body-field XSS lead generation (api-only / stored XSS) ----------------
from amaterasu.agent.xss_surface import enumerate_body_injection_points


def test_body_enum_emits_xss_lead_for_string_field_of_mutating_endpoint():
    surface = [{"url": "https://x/api/reviews", "method": "POST",
                "body_shape": {"comment": "str", "rating": "int"},
                "content_type": "application/json"}]
    out = enumerate_body_injection_points(surface)
    fields = {i["body_field"] for i in out}
    assert "comment" in fields          # string field -> xss lead
    assert "rating" not in fields       # int field -> IIV's domain, not xss
    lead = next(i for i in out if i["body_field"] == "comment")
    assert lead["vuln_class"] == "xss" and lead["method"] == "POST"
    assert lead["source"] == "xss-surface-body"
    assert lead["content_type"] == "application/json"


def test_body_enum_skips_non_mutating_method():
    surface = [{"url": "https://x/api/x", "method": "GET",
                "body_shape": {"comment": "str"}}]
    assert enumerate_body_injection_points(surface) == []


def test_body_enum_skips_items_without_body_shape():
    surface = [{"url": "https://x/api/x", "method": "POST"},
               {"url": "https://x/api/y", "method": "POST", "body_shape": {}}]
    assert enumerate_body_injection_points(surface) == []


def test_body_enum_dedups_by_url_method_field():
    surface = [{"url": "https://x/api/r", "method": "POST", "body_shape": {"c": "str"}},
               {"url": "https://x/api/r", "method": "POST", "body_shape": {"c": "str"}}]
    out = enumerate_body_injection_points(surface)
    assert len([i for i in out if i["body_field"] == "c"]) == 1


def test_body_enum_survives_garbage():
    surface = [None, 42, {"url": "https://x/a", "method": "POST", "body_shape": "nope"},
               {"method": "POST", "body_shape": {"c": "str"}}]  # missing url
    # no raise; the only well-formed item lacks a url -> skipped
    assert isinstance(enumerate_body_injection_points(surface), list)
