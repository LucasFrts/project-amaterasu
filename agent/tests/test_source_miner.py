"""Task 1 — deterministic source miner (routes / sinks / authz-gaps).

Pure-python recursive scan (os.walk + re); `scan_fn` is the injected I/O seam
(default yields (relpath, lineno, text) for every line). ripgrep is NOT required
(binary absent in this env — see ledger Setup Ruling)."""
from __future__ import annotations

from amaterasu.agent.source_miner import mine_source


def _write(tmp_path, rel, text):
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def test_extracts_gated_route(tmp_path):
    _write(tmp_path, "routes.js",
           "if (config.experimental) {\n"
           "  router.post('/agent_builder/install', installHandler);\n"
           "}\n")
    cat = mine_source(tmp_path)
    routes = cat["routes"]
    hit = [r for r in routes if r["path"] == "/agent_builder/install"]
    assert hit, f"route not extracted: {routes}"
    r = hit[0]
    assert r["method"] == "POST"
    assert r["gated_by"] == "config.experimental"
    assert r["line"] == 2
    assert r["file"].endswith("routes.js")


def test_extracts_ssrf_sink(tmp_path):
    _write(tmp_path, "proxy.js",
           "function proxy(req){\n"
           "  return axios.get(req.query.url);\n"
           "}\n")
    cat = mine_source(tmp_path)
    sinks = [s for s in cat["sinks"] if s["vuln_class"] == "ssrf"]
    assert sinks, f"no ssrf sink: {cat['sinks']}"
    s = sinks[0]
    assert s["line"] == 2
    assert s["file"].endswith("proxy.js")
    assert "axios.get" in s["snippet"]


def test_authz_gap(tmp_path):
    _write(tmp_path, "admin.js",
           "router.get('/admin/stats', authMiddleware, statsHandler);\n"
           "router.get('/admin/secret', secretHandler);\n")
    cat = mine_source(tmp_path)
    gaps = [g["path"] for g in cat["authz_gaps"]]
    assert "/admin/secret" in gaps
    assert "/admin/stats" not in gaps


def test_missing_rg_fails_open():
    def boom(_root):
        raise FileNotFoundError("rg not found")
    cat = mine_source("/nonexistent", scan_fn=boom)
    assert cat == {"routes": [], "sinks": [], "authz_gaps": []}


def test_empty_dir(tmp_path):
    cat = mine_source(tmp_path)
    assert cat == {"routes": [], "sinks": [], "authz_gaps": []}


# ── Task 2: source_catalog_to_surface ─────────────────────────────────────────
from amaterasu.agent.source_miner import source_catalog_to_surface
from amaterasu.agent.js_api_miner import catalog_to_surface

_PARITY_KEYS = {"url", "host", "param", "vuln_class", "impact_tier",
                "rank_boost", "method", "resource", "case", "source"}
_ADDED_KEYS = {"evidence", "gated_by", "source_grounded", "sub_type"}


def test_surface_shape_parity():
    cat = {"routes": [{"path": "/proxy", "method": "POST", "file": "a.js",
                       "line": 3, "gated_by": None}],
           "sinks": [{"file": "a.js", "line": 4, "vuln_class": "ssrf",
                      "param": "url", "nearest_route": "/proxy",
                      "snippet": "axios.get(req.query.url)"}],
           "authz_gaps": []}
    # reference keys from the js_api_miner producer
    ref = catalog_to_surface([{"path": "/proxy", "method": "POST"}], "x.com")[0]
    surface, class_only = source_catalog_to_surface(cat, "x.com")
    assert surface, "expected at least one surface item"
    for it in surface:
        assert _PARITY_KEYS <= set(it), f"missing parity keys: {_PARITY_KEYS - set(it)}"
        assert _ADDED_KEYS <= set(it), f"missing added keys: {_ADDED_KEYS - set(it)}"
        assert it["source_grounded"] is True
    assert _PARITY_KEYS <= set(ref)  # sanity: reference really has them


def test_gated_route_subtype():
    cat = {"routes": [
        {"path": "/exp/install", "method": "POST", "file": "r.js", "line": 2,
         "gated_by": "config.experimental"},
        {"path": "/user/avatar", "method": "GET", "file": "r.js", "line": 9,
         "gated_by": None}],
        "sinks": [], "authz_gaps": []}
    surface, _ = source_catalog_to_surface(cat, "x.com")
    by_path = {it["resource"]: it for it in surface}
    assert by_path["/exp/install"]["sub_type"] == "gated_off"
    assert by_path["/exp/install"]["gated_by"] == "config.experimental"
    assert by_path["/user/avatar"]["sub_type"] == "reachable"


def test_class_only_sink():
    cat = {"routes": [], "authz_gaps": [],
           "sinks": [{"file": "util.js", "line": 10, "vuln_class": "rce",
                      "param": "", "nearest_route": None,
                      "snippet": "eval(data)"}]}
    surface, class_only = source_catalog_to_surface(cat, "x.com")
    assert not surface, f"class-only sink must not emit a surface item: {surface}"
    assert any(c["vuln_class"] == "rce" for c in class_only)
    assert all("url" not in c for c in class_only)


def test_url_builds_against_base():
    cat = {"routes": [{"path": "/api/x", "method": "GET", "file": "a.js",
                       "line": 1, "gated_by": None}],
           "sinks": [], "authz_gaps": []}
    surface, _ = source_catalog_to_surface(cat, "localhost",
                                           base_url="http://localhost:3000")
    assert surface[0]["url"].startswith("http://localhost:3000/")
    assert "/api/x" in surface[0]["url"]
