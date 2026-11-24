"""Task 4: `xss_surface.run()` wired into the orchestrator's per-host hunt loop.

Integration via `O.run(...)` (mirrors `test_phase_auth_hunt_routing.py`'s
Apex-bootstrap / FakeProvider / `_events` harness): a seeded fingerprint
carries one JS bundle URL; a fake `body_fn` (injected through the
`_xss_surface_body_fn` seam) serves bundle text carrying a generic DOM
source->sink pair plus an inline route-table token for the same param key, so
`xss_surface.run` stashes exactly one dom-xss candidate on
`sd.state["xss_dom_sink_candidates"]`. `xss_dom_oracle.xss_dom_check` is
monkeypatched to a fixed `executed=True` verdict (so the test never drives a
real browser), proving that the merged `dom_cands` path through
`_battery_bridge` -> `_route_dom_xss_leads` reaches `_validate_candidate` --
the 7-Q gate seam.
"""
import json

from amaterasu.agent import orchestrator as O
from amaterasu.agent import xss_dom_oracle as XDO
from amaterasu.agent.provider import FakeProvider

# an innerHTML sink (sink-presence trigger, see xss_surface.py module
# docstring) plus an inline `path:` route-table token carrying a full URL
# (incl. its own "q" param) -- `_bundle_derived_routes` resolves a route from
# this WITHOUT needing a persisted crawl-routes.json. A relative path token
# would instead be built as a same-host `#/<path>` route by
# `_bundle_derived_routes`, which is also in-scope -- a full URL is used here
# only to pin the "already-a-URL" branch of that helper.
_BUNDLE_JS = (
    'el.innerHTML=x;'
    'var routes=[{path:"https://h.test/search?q=1"}];'
)


def _bootstrap_apex(tmp_path, host="h.test"):
    base = tmp_path / "targets"
    apex = O.Apex(base / host)
    apex.add_subdomain(host, live=True, tech=["nginx"], tier="core")
    sd = apex.subdomain(host)
    # fp["js"]["bundles"] -- the real resolved <script src> bundle-URL list the
    # fingerprint phase now persists (fix follow-up). fp["js"]["endpoints"] is a
    # DIFFERENT field (API paths mined FROM INSIDE a bundle's text, not bundle
    # URLs) and is deliberately left pointing at a decoy path below so a
    # regression back to sourcing from "endpoints" would starve this fixture.
    sd.set_fingerprint({
        "server": {"cve": []},
        "js": {"endpoints": [f"https://{host}/rest/decoy-not-a-bundle-url"],
               "bundles": [f"https://{host}/main.js"], "sourcemaps": [], "secrets": []},
        "client": {},
    })
    apex.save()
    return base, host


def _reflect(method, url, headers, body):
    return {"status": 200, "headers": {}, "body": ""}


def _events(apex_dir):
    return [json.loads(l) for l in
            (apex_dir / "events.jsonl").read_text(encoding="utf-8").splitlines()
            if l.strip()]


def test_xss_surface_run_wired_and_dom_candidate_reaches_validate(tmp_path, monkeypatch):
    base, host = _bootstrap_apex(tmp_path)

    monkeypatch.setattr(O, "_xss_surface_body_fn", lambda host: (lambda url: _BUNDLE_JS))
    monkeypatch.setattr(
        XDO, "xss_dom_check",
        lambda cand, *, scope_gate, dom_oracle_fn: {"ran": True, "executed": True})

    validated = []

    def _rec_validate(cand, **kw):
        validated.append(cand)
        return True

    monkeypatch.setattr(O, "_validate_candidate", _rec_validate)

    prov = FakeProvider([])
    apex = O.run(host, in_scope=[host], base=base, provider=prov,
                 runner_fn=lambda *a, **k: {"exit_code": 0, "raw": ""},
                 query_fn=lambda *a, **k: [], phases=["battery", "validate"],
                 battery_send_fn=_reflect)

    sd = apex.subdomain(host)
    assert sd.state.get("xss_dom_sink_candidates"), \
        "xss_surface.run never stashed a dom-sink candidate"

    ev = _events(apex.dir)
    xss_events = [e for e in ev if e["type"] == "subsystem"
                  and e["detail"].get("name") == "xss_surface"]
    assert xss_events, "xss_surface subsystem event was never emitted"
    assert xss_events[0]["detail"].get("ran") is True

    dom_validated = [c for c in validated
                      if (c.get("battery_evidence") or {}).get("otype") == "dom-xss"]
    assert dom_validated, "the dom-sink candidate never reached _validate_candidate"


def _bootstrap_apex_reflective(tmp_path, host="h.test"):
    """A host with a reflective-param surface endpoint already seeded (no JS
    bundles). This is the REFLECTED arm of the lane:
    `enumerate_injection_points` turns the seeded `.../search?q=` endpoint into
    a param-bearing `xss` lead -- no bundle fetch needed."""
    base = tmp_path / "targets"
    apex = O.Apex(base / host)
    apex.add_subdomain(host, live=True, tech=["nginx"], tier="core")
    sd = apex.subdomain(host)
    sd.set_fingerprint({
        "server": {"cve": []},
        "js": {"endpoints": [], "bundles": [], "sourcemaps": [], "secrets": []},
        "client": {},
    })
    sd.add_surface([{"url": f"https://{host}/rest/products/search?q=", "method": "GET"}])
    apex.save()
    return base, host


def test_reflected_xss_lead_reaches_battery_endpoints(tmp_path, monkeypatch):
    """I1 regression: the lane's REFLECTED `source="xss-surface"` output must be
    present in sd.state["surface"] BEFORE the battery assembles its endpoints
    (`_battery_endpoints` reads that same list). Pre-fix the lane ran inside the
    HUNT phase, AFTER `_battery_endpoints` had already been called during the
    battery phase, so this capture was empty and the reflected enumerator output
    reached no consumer in-run. This test FAILS against that ordering and PASSES
    once the lane runs at the START of the battery phase.

    Captures what `_battery_endpoints` sees by wrapping it (the sanctioned proof
    per the fix brief); the key assertion is that a `source="xss-surface"` lead
    is already in the surface the battery reads."""
    base, host = _bootstrap_apex_reflective(tmp_path)
    # the reflected arm needs no bundle fetch -- keep it fully offline.
    monkeypatch.setattr(O, "_xss_surface_body_fn", lambda host: None)
    # ...and genuinely offline through validate: the DOM oracle is irrelevant to
    # the reflected-surface ordering this test proves, so keep it inert instead of
    # letting validate lazily spawn a REAL chrome-devtools-mcp (a latent fragility
    # that only passed pre-render-settle-poll because its single read returned fast).
    monkeypatch.setattr(XDO, "xss_dom_check",
                        lambda cand, *, scope_gate, dom_oracle_fn: None)

    seen = {"surface": [], "eps": []}
    _real_be = O._battery_endpoints

    def _capturing_be(sd, base_url):
        # snapshot the surface the battery reads AT THE MOMENT it assembles
        seen["surface"].extend(sd.state.get("surface", []) or [])
        eps = _real_be(sd, base_url)
        seen["eps"].extend(eps)
        return eps

    monkeypatch.setattr(O, "_battery_endpoints", _capturing_be)

    O.run(host, in_scope=[host], base=base, provider=FakeProvider([]),
          runner_fn=lambda *a, **k: {"exit_code": 0, "raw": ""},
          query_fn=lambda *a, **k: [], phases=["battery", "validate"],
          battery_send_fn=_reflect)

    reflected = [s for s in seen["surface"]
                 if s.get("source") == "xss-surface" and s.get("vuln_class") == "xss"]
    assert reflected, \
        "reflected xss-surface lead never reached _battery_endpoints (phase misordering)"
    assert any("q" in (s.get("params") or []) for s in reflected)
    # the battery actually assembled an endpoint carrying that reflective param
    assert any("q" in (e.get("params") or []) for e in seen["eps"])


def test_production_body_fn_is_a_callable_not_none():
    assert callable(O._xss_surface_body_fn("h.test"))


def test_bundle_urls_source_reads_bundles_and_sourcemaps_not_endpoints(tmp_path, monkeypatch):
    """Pins the real field-source fix: bundle_urls must come from
    fp["js"]["bundles"] + fp["js"]["sourcemaps"] -- never fp["js"]["endpoints"]
    (API paths mined FROM a bundle, not bundle URLs). A regression back to
    the "endpoints" field would surface the decoy path here instead."""
    base, host = _bootstrap_apex(tmp_path)
    apex = O.Apex(base / host)
    sd = apex.subdomain(host)
    fp = sd.state["fingerprint"]
    fp["js"]["sourcemaps"] = [f"https://{host}/main.js.map"]
    sd.set_fingerprint(fp)
    apex.save()

    captured = {}

    def _fake_run(sd, *, bundle_urls, **kw):
        captured["bundle_urls"] = list(bundle_urls)
        return {"endpoints_added": 0, "dom_candidates": [], "ran": True}

    monkeypatch.setattr(O.xss_surface, "run", _fake_run)

    O.run(host, in_scope=[host], base=base, provider=FakeProvider([]),
          runner_fn=lambda *a, **k: {"exit_code": 0, "raw": ""},
          query_fn=lambda *a, **k: [], phases=["battery", "validate"],
          battery_send_fn=_reflect)

    assert "bundle_urls" in captured
    assert set(captured["bundle_urls"]) == {
        f"https://{host}/main.js", f"https://{host}/main.js.map"}
    assert f"https://{host}/rest/decoy-not-a-bundle-url" not in captured["bundle_urls"]


def test_crawl_routes_json_is_read_and_filtered_to_host(tmp_path, monkeypatch):
    """`_crawl_seed_surface` persists crawl_live's own `routes` list to
    `crawl-routes.json` (see the orchestrator edit); `_run_xss_surface_lane`
    must read it back and pass this host's slice into `xss_surface.run`,
    proving the --crawl route source (part (a) of the fix) is actually wired,
    not just the bundle-text-derived fallback (part (b))."""
    base, host = _bootstrap_apex(tmp_path)
    apex = O.Apex(base / host)
    (apex.dir / "crawl-routes.json").write_text(
        json.dumps([f"https://{host}/#/search", "https://other-host.test/#/decoy"]),
        encoding="utf-8")

    monkeypatch.setattr(O, "_xss_surface_body_fn", lambda h: (lambda url: "x"))

    captured = {}

    def _fake_run(sd, *, routes, **kw):
        captured["routes"] = list(routes)
        return {"endpoints_added": 0, "dom_candidates": [], "ran": True}

    monkeypatch.setattr(O.xss_surface, "run", _fake_run)

    O.run(host, in_scope=[host], base=base, provider=FakeProvider([]),
          runner_fn=lambda *a, **k: {"exit_code": 0, "raw": ""},
          query_fn=lambda *a, **k: [], phases=["battery", "validate"],
          battery_send_fn=_reflect)

    assert captured["routes"] == [f"https://{host}/#/search"]
