from __future__ import annotations
from amaterasu.agent.analog_precise import analog_precise_surface


def _fp():
    return {"server": {"versions": {"nginx": "1.2", "kibana": "9.5.5"}, "tech": ["kibana"]}}


def _fake_mine(path):
    return {"routes": [{"path": "/exp", "method": "POST", "file": "r.js",
                        "line": 2, "gated_by": "config.experimental"}],
            "sinks": [], "authz_gaps": []}


def test_resolves_catalog_product_clones_mines_retags(tmp_path):
    seen = {}
    def resolve(product, version):
        seen.setdefault("products", []).append(product)
        return {"org_repo": "elastic/kibana", "ref": "v9.5.5"} if product == "kibana" else None
    def clone(ref, **kw): return tmp_path / "clone"
    items = analog_precise_surface(
        _fp(), "target.com", base_url="https://target.com", sandbox=False,
        egress="proxy", cache_dir=tmp_path, resolve_fn=resolve, clone_fn=clone,
        mine_fn=_fake_mine)
    assert items, "expected analog leads"
    for it in items:
        assert it["source"] == "analog-precise"
        assert it["analog_repo"] == "elastic/kibana@v9.5.5"
        assert it["url"].startswith("https://target.com")   # real target, not the repo
        assert it["source_grounded"] is True                # exemption/hypotheses apply
    # nginx (no catalog) skipped, kibana resolved
    assert "kibana" in seen["products"]


def test_sandbox_returns_none(tmp_path):
    items = analog_precise_surface(
        _fp(), "t.com", base_url="https://t.com", sandbox=True, egress="proxy",
        cache_dir=tmp_path, resolve_fn=lambda *a: {"org_repo": "x/y", "ref": "v1"},
        clone_fn=lambda *a, **k: tmp_path, mine_fn=_fake_mine)
    assert items is None


def test_no_catalog_hit_returns_none(tmp_path):
    items = analog_precise_surface(
        {"server": {"versions": {"bespoke": "1.0"}}}, "t.com", base_url="https://t.com",
        sandbox=False, egress="proxy", cache_dir=tmp_path,
        resolve_fn=lambda *a: None, clone_fn=lambda *a, **k: tmp_path, mine_fn=_fake_mine)
    assert items is None


def test_clone_none_returns_none(tmp_path):
    items = analog_precise_surface(
        _fp(), "t.com", base_url="https://t.com", sandbox=False, egress="proxy",
        cache_dir=tmp_path, resolve_fn=lambda p, v: ({"org_repo": "elastic/kibana",
                                                       "ref": "v9.5.5"} if p == "kibana" else None),
        clone_fn=lambda *a, **k: None, mine_fn=_fake_mine)
    assert items is None
