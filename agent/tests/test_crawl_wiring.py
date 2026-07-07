from pathlib import Path

from amaterasu.agent import crawl as crawl_mod
from amaterasu.agent.orchestrator import _build_parser, _crawl_seed_surface


def test_parser_has_crawl_flag():
    args = _build_parser().parse_args(["t.com", "--scope", "x", "--crawl"])
    assert args.crawl is True
    assert _build_parser().parse_args(["t.com", "--scope", "x"]).crawl is False


def test_crawl_seed_surface_converts_endpoints(monkeypatch):
    def fake_crawl_live(host, **kw):
        return {"host": host, "routes": [], "endpoints": [
            {"method": "POST", "url": "https://t.com/api/order/1", "path": "/api/order/1",
             "params": ["id"], "resource": "xhr", "status": 200}]}
    monkeypatch.setattr(crawl_mod, "crawl_live", fake_crawl_live)
    seed = _crawl_seed_surface("t.com", in_scope=["t.com"], out_scope=[],
                               apex_dir=Path("/tmp/x"), provider=None, sess=None)
    assert seed and seed[0]["vuln_class"] == "idor" and seed[0]["source"] == "crawl"
    assert seed[0]["param"] == "id" and seed[0]["case"] == "authed-endpoint"


def test_crawl_seed_surface_failopen(monkeypatch):
    def boom(host, **kw):
        raise RuntimeError("browser down")
    monkeypatch.setattr(crawl_mod, "crawl_live", boom)
    assert _crawl_seed_surface("t.com", in_scope=["t.com"], out_scope=[],
                               apex_dir=Path("/tmp/x"), provider=None, sess=None) is None
