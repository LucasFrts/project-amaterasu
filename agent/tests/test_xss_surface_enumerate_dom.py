"""TDD for the sink-presence DOM-XSS route enumerator (replaces the dead
source->sink static data-flow heuristic — see xss_surface.py module docstring
for the real juice-shop diagnosis: bypassSecurityTrustHtml x9 + innerHTML x23,
NO location.hash, so the old scan_dom_sinks always returned [] on a real
Angular SPA bundle)."""
from amaterasu.agent.xss_surface import (
    _COMMON_QUERY_PARAMS,
    dom_sink_present,
    enumerate_dom_route_candidates,
)

# Real-juice-shop-SHAPED fixture (generic host, no juice-shop literals): a
# minified Angular DomSanitizer HTML-trust bypass + innerHTML, NO
# location.hash anywhere -- this is exactly the bundle shape the old
# source->sink heuristic went 0-for-0 on.
_ANGULAR_SHAPED_BUNDLE = (
    'function x(e){return e.bypassSecurityTrustHtml(e.rawHtml)}'
    'var y=function(e){e.innerHTML=x(e)};'
)
_CLEAN_BUNDLE = 'console.log("nothing dangerous here");function noop(){return 1}'


def test_dom_sink_present_true_on_angular_trust_bypass():
    assert dom_sink_present({"https://h.test/main.js": _ANGULAR_SHAPED_BUNDLE}) is True


def test_dom_sink_present_false_on_clean_bundle():
    assert dom_sink_present({"https://h.test/main.js": _CLEAN_BUNDLE}) is False


def test_dom_sink_present_resilient_to_garbage():
    assert dom_sink_present({"u": None}) is False
    assert dom_sink_present({"u": 5}) is False
    assert dom_sink_present({}) is False
    assert dom_sink_present(None) is False


def test_enumerate_emits_candidate_when_sink_present():
    bundles = {"https://h.test/main.js": _ANGULAR_SHAPED_BUNDLE}
    out = enumerate_dom_route_candidates(["https://h.test/search"], bundles)
    assert out
    assert all(c["vuln_class"] == "dom-xss" and c["source"] == "dom-sink-probe" for c in out)
    assert any(c["param"] in _COMMON_QUERY_PARAMS for c in out)


def test_enumerate_empty_when_no_sink():
    out = enumerate_dom_route_candidates(["https://h.test/search"], {"u": _CLEAN_BUNDLE})
    assert out == []


def test_enumerate_uses_route_carried_param_keys_not_wordlist():
    bundles = {"u": _ANGULAR_SHAPED_BUNDLE}
    out = enumerate_dom_route_candidates(["https://h.test/search?zzz=1"], bundles)
    params = {c["param"] for c in out}
    assert params == {"zzz"}


def test_enumerate_dedups_by_route_and_param():
    bundles = {"u": _ANGULAR_SHAPED_BUNDLE}
    out = enumerate_dom_route_candidates(
        ["https://h.test/search?q=1", "https://h.test/search?q=2"], bundles)
    pairs = [(c["url"], c["param"]) for c in out]
    assert len(pairs) == len(set(pairs))


def test_enumerate_caps_total_candidates():
    bundles = {"u": _ANGULAR_SHAPED_BUNDLE}
    routes = [f"https://h.test/r{i}" for i in range(50)]
    out = enumerate_dom_route_candidates(routes, bundles, cap=5)
    assert len(out) <= 5


def test_fragment_route_yields_navigable_probe_url_carrying_param():
    """A hash/fragment SPA route (`http://h.test/#/search`) must still yield a
    candidate whose url, once run through the EXISTING xss_dom_oracle pipeline
    (_injection_point/_probe_url), produces a probe_url that actually carries
    the marker value AND still navigates to the right fragment route."""
    from amaterasu.agent.xss_dom_oracle import xss_dom_check

    bundles = {"u": _ANGULAR_SHAPED_BUNDLE}
    out = enumerate_dom_route_candidates(["https://h.test/#/search"], bundles)
    cand = next(c for c in out if c["param"] == "q")

    captured = {}

    def fake_oracle(url, probe):
        captured["url"] = url
        captured["probe"] = probe
        return {"global_set": True}

    class Gate:
        def allows(self, url):
            return "h.test" in url

    res = xss_dom_check(cand, scope_gate=Gate(), dom_oracle_fn=fake_oracle)
    assert res and res["executed"] is True
    probe_url = captured["url"]
    assert "q=" in probe_url
    assert "/search" in probe_url  # the fragment route survived


# --- breadth-first priority: a reflective sink on a LATE route must not be
#     starved by an EARLY param-less route's full-wordlist explosion ----------

def test_enumerate_breadth_first_reaches_late_route_top_param():
    """Regression (2026-11-29 DOM-XSS executed=0): depth-first per-route param
    explosion let TWO early param-less routes (13 wordlist params each) eat the
    whole cap before the real reflective sink route (late in route order) was
    ever reached. Every route's TOP param (`q`) must get a slot before any
    route's 2nd-tier param, so a late `#/search` still lands inside the cap."""
    bundles = {"u": _ANGULAR_SHAPED_BUNDLE}
    routes = [f"https://h.test/#/{r}" for r in
              ["", "about", "contact", "login", "register", "basket",
               "track", "score", "wall", "complain", "chat", "deluxe",
               "wallet", "address", "payment", "orders", "recycle", "search"]]
    out = enumerate_dom_route_candidates(routes, bundles, cap=24)
    # Breadth-first invariant: every route's TOP param (`q`) is emitted in round 1,
    # before ANY route's 2nd-tier param — so the late `#/search` route's `q`
    # candidate lands within the first `len(routes)` slots, never starved by an
    # early route's full-wordlist explosion.
    round1 = out[:len(routes)]
    assert any("search" in c["url"] and c["param"] == "q" for c in round1), \
        "late-route reflective sink (#/search?q=) not front-loaded in round 1"
    assert all(c["param"] == "q" for c in round1), \
        "round 1 must be the top param (`q`) across all routes, not one route's wordlist"


def test_enumerate_keyed_routes_lead_over_wordlist_guesses():
    """A route that already CARRIES a param key is an observed sink, stronger
    than any wordlist guess on a param-less route — it must rank first."""
    bundles = {"u": _ANGULAR_SHAPED_BUNDLE}
    routes = ["https://h.test/#/" + ("x" * 3) + f"{i}" for i in range(20)]
    routes.append("https://h.test/#/results?token=abc")  # keyed, LAST
    out = enumerate_dom_route_candidates(routes, bundles, cap=24)
    assert out[0]["param"] == "token" and "results" in out[0]["url"], \
        "keyed (observed-sink) route must lead the wordlist guesses"
