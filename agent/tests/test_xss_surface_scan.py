from amaterasu.agent.xss_surface import scan_dom_sinks


def test_scan_emits_dom_candidate_for_source_to_sink_pair():
    # a bundle that reads location.hash's `q` and writes it to innerHTML, with a route
    js = 'var q=new URLSearchParams(location.hash.slice(1)).get("q");el.innerHTML=q;'
    out = scan_dom_sinks({"https://x/main.js": js}, routes=["https://x/#/search?q="])
    assert any(c["vuln_class"] == "dom-xss" and c["param"] == "q"
               and c["source"] == "dom-sink" and c["url"] for c in out)


def test_scan_no_sink_no_candidate():
    assert scan_dom_sinks({"u": "console.log(location.hash)"}, routes=["https://x/#/a"]) == []


def test_scan_dom_sinks_skips_unparseable_bundle():
    assert scan_dom_sinks({"u": None}, routes=[]) == []   # None body tolerated, no raise


def test_scan_dom_sinks_dedups():
    # same resolvable source->sink in two bundles => same (url,param) => one candidate
    js = 'var q=new URLSearchParams(location.hash.slice(1)).get("q");a.innerHTML=q;b.innerHTML=q;'
    out = scan_dom_sinks({"u1": js, "u2": js}, routes=["https://x/#/search?q="])
    assert len(out) >= 1
    keys = {(c["url"], c["param"]) for c in out}
    assert len(out) == len(keys)   # no duplicate (url,param)
    assert keys == {("https://x/#/search?q=", "q")}


def test_scan_drops_candidate_when_no_route_derivable():
    js = 'a.innerHTML=location.hash;'
    assert scan_dom_sinks({"u": js}, routes=[]) == []   # no route -> no lead (honest bound)
