from amaterasu.agent import orchestrator as O


def test_anon_nav_seed_tags_unauth_and_bounds(monkeypatch):
    seen = {}

    def fake_crawl_live(host, **k):
        seen["session"] = k.get("session")
        seen["max_depth"] = k.get("max_depth")
        return {"endpoints": [{"method": "GET", "path": "/search",
                               "url": f"https://{host}/search", "params": ["q"]}],
                "secrets": []}

    monkeypatch.setattr(O.crawl_mod, "crawl_live", fake_crawl_live)
    out = O._anon_nav_seed("h.test", apex_dir="/t", in_scope=["h.test"],
                           out_scope=[], provider=None)
    assert out and all(it["auth_level"] == "unauth" for it in out)
    assert all(it["source"] == "crawl" for it in out)
    assert seen["session"] is None          # anonymous — no AuthContext


def test_anon_nav_seed_fail_open(monkeypatch):
    def boom(host, **k):
        raise RuntimeError("browser down")
    monkeypatch.setattr(O.crawl_mod, "crawl_live", boom)
    assert O._anon_nav_seed("h.test", apex_dir="/t", in_scope=["h.test"],
                            out_scope=[], provider=None) == []
