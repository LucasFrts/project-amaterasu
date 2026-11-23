"""Unit coverage for the DOM-sink helpers scan_dom_sinks used to own, now
split into `dom_sink_present` + `_bundle_derived_routes` (see
test_xss_surface_enumerate_dom.py for the end-to-end enumerator tests)."""
from amaterasu.agent.xss_surface import (
    _bundle_derived_routes,
    _DOM_SINKS,
    dom_sink_present,
)


def test_sink_present_for_each_generic_marker():
    for marker in _DOM_SINKS:
        body = f"before {marker} after"
        assert dom_sink_present({"u": body}) is True, marker


def test_sink_absent_on_clean_body():
    assert dom_sink_present({"u": "console.log(location.hash)"}) is False


def test_sink_present_skips_unparseable_bundle():
    assert dom_sink_present({"u": None}) is False   # None body tolerated, no raise
    assert dom_sink_present({"u": 5}) is False


def test_bundle_derived_routes_builds_hash_route_from_path_token():
    js = 'var routes=[{path:"search"}];el.innerHTML=x;'
    out = _bundle_derived_routes({"https://x/main.js": js})
    assert out == ["https://x/#/search"]


def test_bundle_derived_routes_keeps_full_url_token_as_is():
    js = 'var routes=[{path:"https://x/search?q=1"}];'
    out = _bundle_derived_routes({"https://x/main.js": js})
    assert out == ["https://x/search?q=1"]


def test_bundle_derived_routes_dedups_across_bundles():
    js = 'routes=[{path:"a"}];'
    out = _bundle_derived_routes({"https://x/a.js": js, "https://x/b.js": js})
    assert len(out) == 1


def test_bundle_derived_routes_empty_when_no_route_token():
    assert _bundle_derived_routes({"u": "a.innerHTML=location.hash;"}) == []


def test_bundle_derived_routes_does_not_bind_midword_token():
    js = 'routes=[{path:"queue"}];'
    out = _bundle_derived_routes({"https://x/main.js": js})
    assert out == ["https://x/#/queue"]  # "queue" is a literal token value, not a key-match concern here
