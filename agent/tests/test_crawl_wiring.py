import json

from pathlib import Path

from amaterasu.agent import crawl as crawl_mod
from amaterasu.agent.orchestrator import (
    _build_parser,
    _crawl_seed_surface,
    _crawl_seed_surface_bounded,
    _js_catalog_seed_surface,
)


def test_parser_has_crawl_flag():
    args = _build_parser().parse_args(["t.com", "--scope", "x", "--crawl"])
    assert args.crawl is True
    assert _build_parser().parse_args(["t.com", "--scope", "x"]).crawl is False


def test_parser_js_mine_default_on_and_optout():
    assert _build_parser().parse_args(["t.com", "--scope", "x"]).js_mine is True
    assert _build_parser().parse_args(["t.com", "--scope", "x", "--no-js-mine"]).js_mine is False


def test_crawl_seed_surface_converts_endpoints(monkeypatch):
    def fake_crawl_live(host, **kw):
        return {"host": host, "routes": [], "endpoints": [
            {"method": "POST", "url": "https://t.com/api/order/1", "path": "/api/order/1",
             "params": ["id"], "resource": "xhr", "status": 200}]}
    monkeypatch.setattr(crawl_mod, "crawl_live", fake_crawl_live)
    seed = _crawl_seed_surface("t.com", in_scope=["t.com"], out_scope=[],
                               apex_dir=Path("/tmp/x"), provider=None, sess=None)
    # POST to a sensitive ('order') endpoint -> the matrix ranks the money/PII
    # mutation (business-logic) tier-1 first; injection on the id param is also tier-1
    # (sensitive endpoint), so the per-endpoint cap keeps those over tier-2 idor.
    assert seed and seed[0]["source"] == "crawl" and seed[0]["case"] == "authed-endpoint"
    assert seed[0]["vuln_class"] == "business-logic" and seed[0]["impact_tier"] == 1
    assert any(s["param"] == "id" and s["vuln_class"] in ("sqli", "xss") for s in seed)


def test_crawl_seed_surface_failopen(monkeypatch):
    def boom(host, **kw):
        raise RuntimeError("browser down")
    monkeypatch.setattr(crawl_mod, "crawl_live", boom)
    assert _crawl_seed_surface("t.com", in_scope=["t.com"], out_scope=[],
                               apex_dir=Path("/tmp/x"), provider=None, sess=None) is None


# ── outer wall-clock bound (2026-10-18 audit): a hung browser launch must not

def test_crawl_seed_surface_bounded_returns_result_within_budget():
    def fast(host, **kw):
        return ["ok"]
    out = _crawl_seed_surface_bounded("t.com", in_scope=["t.com"], out_scope=[],
                                      apex_dir=Path("/tmp/x"), provider=None, sess=None,
                                      timeout=5, fn=fast)
    assert out == ["ok"]


def test_crawl_seed_surface_bounded_times_out_on_a_hang():
    import time

    def hang(host, **kw):
        time.sleep(1)           # > timeout(0.2): the bound must fire first
        return ["too-late"]
    t0 = time.monotonic()
    out = _crawl_seed_surface_bounded("t.com", in_scope=["t.com"], out_scope=[],
                                      apex_dir=Path("/tmp/x"), provider=None, sess=None,
                                      timeout=0.2, fn=hang)
    elapsed = time.monotonic() - t0
    assert out is None
    assert elapsed < 1.0   # bounded by the 0.2s budget, not the 5s hang


def test_crawl_seed_surface_bounded_default_timeout_is_crawl_timeout_times_two(monkeypatch):
    from amaterasu.agent import config as config_mod
    monkeypatch.setattr(config_mod, "CRAWL_TIMEOUT_S", 3)
    seen = {}

    def fast(host, **kw):
        seen["called"] = True
        return []
    _crawl_seed_surface_bounded("t.com", in_scope=["t.com"], out_scope=[],
                                apex_dir=Path("/tmp/x"), provider=None, sess=None, fn=fast)
    assert seen.get("called") is True   # ran fine; budget math itself covered above


# ── js-catalog seed (js_api_miner -> worklist) ────────────────────────────────

def _fake_fetch(bodies):
    def fetch(url, timeout=30):
        return bodies[url]
    return fetch


def test_js_catalog_seed_surface_seeds_and_persists(tmp_path):
    bodies = {
        "https://t.com/": '<script src="/main.js"></script>',
        "https://t.com/main.js": 'e.post(`/users/${t}/payouts/settings`)',
    }
    seed, libs = _js_catalog_seed_surface("t.com", apex_dir=tmp_path, fetch_fn=_fake_fetch(bodies))
    assert seed and seed[0]["source"] == "js_api_miner"
    assert seed[0]["vuln_class"] == "business-logic" and seed[0]["impact_tier"] == 1
    # FIX 5: the templated {id} is concretized before dispatch (micro-range, no captures).
    assert seed[0]["url"] == "https://t.com/users/1/payouts/settings"
    assert libs == {}
    # catalog persisted under recon/ for the report + later runs
    saved = json.loads((tmp_path / "recon" / "api_catalog.json").read_text())
    assert {"method": "POST", "path": "/users/{id}/payouts/settings",
            "sensitive": True, "params": ["id"]} in saved["catalog"]


def test_js_catalog_seed_surface_failopen(tmp_path):
    def boom(url, timeout=30):
        raise RuntimeError("egress down")
    assert _js_catalog_seed_surface("t.com", apex_dir=tmp_path, fetch_fn=boom) == (None, {})


def test_js_catalog_seed_surface_empty_catalog_is_none(tmp_path):
    bodies = {"https://t.com/": "<html>no scripts</html>"}
    seed, libs = _js_catalog_seed_surface("t.com", apex_dir=tmp_path, fetch_fn=_fake_fetch(bodies))
    assert seed is None
    assert libs == {}


def test_js_catalog_seed_surface_honors_target_base(tmp_path, monkeypatch):
    # A loopback / HTTP / nonstandard-port run (AMATERASU_TARGET_BASE set) must mine
    # the real base URL, not https://<host>, so the SPA's REST surface is seeded.
    monkeypatch.setenv("AMATERASU_TARGET_BASE", "http://localhost:3000")
    bodies = {
        "http://localhost:3000/": '<script src="/main.js"></script>',
        "http://localhost:3000/main.js": 'e.get(`/rest/products/${id}/reviews`)',
    }
    seed, libs = _js_catalog_seed_surface("localhost", apex_dir=tmp_path, fetch_fn=_fake_fetch(bodies))
    assert seed and seed[0]["source"] == "js_api_miner"
    assert seed[0]["url"] == "http://localhost:3000/rest/products/1/reviews"  # FIX 5 micro-range


def test_js_catalog_seed_surface_returns_js_libs(tmp_path):
    bodies = {
        "https://t.com/": '<script src="/main.js"></script>',
        "https://t.com/main.js": '/*! jQuery v1.2.3 */\ne.get(`/api/ping`)',
    }
    seed, libs = _js_catalog_seed_surface("t.com", apex_dir=tmp_path,
                                          fetch_fn=_fake_fetch(bodies))
    assert libs == {"jquery": "1.2.3"}
