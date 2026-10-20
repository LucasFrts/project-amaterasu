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
