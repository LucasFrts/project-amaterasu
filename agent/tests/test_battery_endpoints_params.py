"""Regression: `_battery_endpoints` must preserve a surface item's own params.

The 2026-11-20 impact crash (23% -> 2%) was `_battery_endpoints` deriving each
battery endpoint SOLELY from the surface item's URL via `url_to_endpoint`, which
parses only the URL query string. Mined / js / openapi / crawl surface items carry
their params (and body_shape / content_type) in dedicated FIELDS, not baked into
the URL — so every param was dropped, the battery bound only tech-sig templates
(no sqli/xss/ssti/IIV/XXE), produced no authz candidates, impact_validation never
ran, and the authed+injection classes all scored 0.
"""
from amaterasu.agent import orchestrator as orch
from amaterasu.agent.battery.assemble import assemble


class _SD:
    def __init__(self, surface):
        self.state = {"surface": surface, "fingerprint": {}}


def test_params_field_is_merged_into_battery_endpoint():
    # URL is param-LESS; the param lives only in the item's `params` field.
    sd = _SD([{"url": "http://h/api/Challenges", "method": "GET", "params": ["key"]}])
    eps = orch._battery_endpoints(sd, "http://h")
    ep = next(e for e in eps if e["url"] == "http://h/api/Challenges")
    assert "key" in (ep.get("params") or [])


def test_singular_param_field_also_merged():
    sd = _SD([{"url": "http://h/s", "method": "GET", "param": "q"}])
    eps = orch._battery_endpoints(sd, "http://h")
    assert "q" in (eps[0].get("params") or [])


def test_same_url_param_variants_unioned_not_dropped():
    # /x seen once bare, once with ?a, once with ?b — all three params survive.
    sd = _SD([
        {"url": "http://h/x", "method": "GET", "params": []},
        {"url": "http://h/x", "method": "GET", "params": ["a"]},
        {"url": "http://h/x", "method": "GET", "params": ["b"]},
    ])
    eps = orch._battery_endpoints(sd, "http://h")
    xs = [e for e in eps if e["url"] == "http://h/x"]
    assert len(xs) == 1                      # still deduped to one endpoint
    assert {"a", "b"} <= set(xs[0].get("params") or [])


def test_body_shape_and_content_type_carried():
    sd = _SD([{"url": "http://h/api/Feedbacks", "method": "POST",
               "body_shape": {"comment": "str"}, "content_type": "application/json"}])
    ep = orch._battery_endpoints(sd, "http://h")[0]
    assert ep.get("body_shape") == {"comment": "str"}
    assert ep.get("content_type") == "application/json"


def test_param_endpoints_now_bind_injection_templates():
    # end-to-end: a param-carrying surface item must let the battery assemble
    # injection scenarios (the whole point — was 0 before the fix).
    sd = _SD([
        {"url": "http://h/rest/products/search", "method": "GET", "params": ["q"]},
        {"url": "http://h/profile", "method": "GET", "params": ["username"]},
    ])
    eps = orch._battery_endpoints(sd, "http://h")
    scs = assemble(host="h", fingerprint={}, endpoints=eps, suspected=[], in_scope=["h"])
    classes = {s.vuln_class for s in scs}
    assert "sqli" in classes or "xss" in classes
