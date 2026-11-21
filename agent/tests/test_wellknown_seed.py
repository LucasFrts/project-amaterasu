"""Deterministic well-known / redirect-param recon seeder (`wellknown_seed`).

Pure + injectable: the only network seam (`http_fn`) and the scope gate
(`allow_fn`) are injected, so no real network is touched here and `--mock` stays
safe. Scope fail-closed, bounded, read-only GET, and ALWAYS emits one subsystem
health event so the seeder can never read as silently dead.
"""
from __future__ import annotations

import json

from amaterasu.agent import wellknown_seed as ws
from amaterasu.agent.telemetry import EventLog


def _http(live_paths):
    """http_fn(url) -> {"status","body"}: 200 for a known live path, else 404."""
    def fn(url):
        for p in live_paths:
            if p in url:
                return {"status": 200, "body": "x"}
        return {"status": 404, "body": ""}
    return fn


def _allow_all(url):
    return True


def _subsystem_events(apex_dir, name):
    path = apex_dir / "events.jsonl"
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        if rec.get("type") == "subsystem" and rec.get("detail", {}).get("name") == name:
            out.append(rec)
    return out


def test_wellknown_file_hit_seeds_info_disclosure(tmp_path):
    items = ws.probe_and_seed(
        "https://example.com", "example.com",
        allow_fn=_allow_all, http_fn=_http(["/.well-known/security.txt"]),
        elog=EventLog(tmp_path))
    files = [it for it in items if it["case"] == "wellknown-file"]
    assert files, "a live well-known file must seed an info-disclosure lead"
    it = files[0]
    assert it["vuln_class"] == "info-disclosure"
    assert it["source"] == "wellknown-probe"
    assert it["url"].endswith("/.well-known/security.txt")
    assert it["param"] == ""
    assert it["host"] == "example.com"


def test_redirect_param_endpoint_seeds_open_redirect(tmp_path):
    # a live redirect-style endpoint -> an open-redirect lead with a generic
    # redirect param set, so the battery's open-redirect template binds to it.
    items = ws.probe_and_seed(
        "https://example.com", "example.com",
        allow_fn=_allow_all, http_fn=_http(["/login"]),
        elog=EventLog(tmp_path))
    red = [it for it in items if it["case"] == "redirect-param"]
    assert red, "a live redirect endpoint must seed an open-redirect lead"
    it = red[0]
    assert it["vuln_class"] == "open-redirect"
    assert it["param"] in ws.REDIRECT_PARAMS
    assert it["param"] in it["params"]
    # the param rides in the url query so url_to_endpoint / _battery_endpoints
    # recover it and the battery binds + injects into it.
    assert f"{it['param']}=" in it["url"]


def test_scope_fail_closed_probes_nothing(tmp_path):
    # allow_fn denies everything -> not a single GET, nothing seeded.
    def _boom(url):
        raise AssertionError("must not GET an out-of-scope url")
    items = ws.probe_and_seed(
        "https://evil.example.com", "evil.example.com",
        allow_fn=lambda u: False, http_fn=_boom, elog=EventLog(tmp_path))
    assert items == []


def test_bounded_probe_count(tmp_path):
    seen = []
    def fn(url):
        seen.append(url)
        return {"status": 404, "body": ""}
    ws.probe_and_seed(
        "https://example.com", "example.com",
        allow_fn=_allow_all, http_fn=fn, elog=EventLog(tmp_path),
        max_probes=5)
    assert len(seen) <= 5


def test_only_read_only_get(tmp_path):
    methods = []
    def fn(url, method="GET"):
        methods.append(method)
        return {"status": 404, "body": ""}
    # http_fn is called positionally with the url only (GET is the only verb the
    # seeder ever issues); accepting a kw method here just proves none is passed.
    ws.probe_and_seed(
        "https://example.com", "example.com",
        allow_fn=_allow_all, http_fn=fn, elog=EventLog(tmp_path))
    assert methods == ["GET"] * len(methods)


def test_always_emits_subsystem_event(tmp_path):
    ws.probe_and_seed(
        "https://example.com", "example.com",
        allow_fn=_allow_all, http_fn=_http([]), elog=EventLog(tmp_path))
    events = _subsystem_events(tmp_path, "wellknown_seed")
    assert events, "wellknown_seed must emit a subsystem event on every run"
    detail = events[-1]["detail"]
    assert "probed" in detail and "seeded" in detail


def test_emits_subsystem_event_even_on_total_http_failure(tmp_path):
    elog = EventLog(tmp_path)
    def _boom(url):
        raise RuntimeError("network down")
    items = ws.probe_and_seed(
        "https://example.com", "example.com",
        allow_fn=_allow_all, http_fn=_boom, elog=elog)
    assert items == []  # fail-open: every probe errored, nothing seeded
    events = _subsystem_events(tmp_path, "wellknown_seed")
    assert events, "the seeder must still record itself even when every GET fails"


def test_dead_endpoints_seed_nothing(tmp_path):
    # everything 404s -> no surface items, but the run is still recorded.
    items = ws.probe_and_seed(
        "https://example.com", "example.com",
        allow_fn=_allow_all, http_fn=_http([]), elog=EventLog(tmp_path))
    assert items == []
