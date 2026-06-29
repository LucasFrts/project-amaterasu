import importlib.util
import json
from pathlib import Path

_DEP = Path(__file__).resolve().parent.parent.parent / "dependencies"


def _load(mod):
    spec = importlib.util.spec_from_file_location(mod, _DEP / f"{mod}.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_diff_responses_flags_significant_change():
    rd = _load("response_differ")
    base = {"status": 200, "body": "hello world " * 20, "elapsed_ms": 100.0}
    var = {"status": 500, "body": "error", "elapsed_ms": 120.0}
    d = rd.diff_responses(base, var)
    assert d["status_changed"] is True
    assert d["significant"] is True


def test_diff_responses_ignores_noise():
    rd = _load("response_differ")
    base = {"status": 200, "body": "hello world", "elapsed_ms": 100.0}
    var = {"status": 200, "body": "hello world", "elapsed_ms": 103.0}
    d = rd.diff_responses(base, var)
    assert d["significant"] is False
    assert d["similarity"] == 1.0


def test_sspp_payloads_cover_proto_keys():
    s = _load("sspp_probe")
    blobs = s.sspp_payloads()
    flat = json.dumps(blobs)
    assert "__proto__" in flat
    assert "constructor" in flat
    assert len(blobs) >= 3


def test_detect_sspp_flags_510():
    s = _load("sspp_probe")
    assert s.detect_sspp(200, 510) is True
    assert s.detect_sspp(200, 200) is False
    assert s.detect_sspp(500, 500) is False   # already erroring → not a signal


def test_find_cspt_sinks_detects_fetch_with_path_input():
    c = _load("cspt_finder")
    js = 'const id = location.hash.slice(1); fetch(`/api/items/${id}/info`).then(r=>r.json())'
    hits = c.find_cspt_sinks(js)
    assert any(h["sink"] == "fetch" for h in hits)


def test_find_cspt_sinks_ignores_static_fetch():
    c = _load("cspt_finder")
    js = 'fetch("/api/static/config.json")'
    assert c.find_cspt_sinks(js) == []


def test_rank_candidates_orders_by_source_agreement():
    o = _load("origin_ip_unmask")
    ranked = o.rank_candidates({
        "crtsh": ["1.1.1.1", "2.2.2.2"],
        "dns_history": ["2.2.2.2"],
        "favicon": ["2.2.2.2", "3.3.3.3"],
    })
    assert ranked[0]["ip"] == "2.2.2.2"
    assert ranked[0]["score"] == 3
    assert set(ranked[0]["sources"]) == {"crtsh", "dns_history", "favicon"}


def test_rank_candidates_empty():
    o = _load("origin_ip_unmask")
    assert o.rank_candidates({"crtsh": [], "dns_history": [], "favicon": []}) == []
