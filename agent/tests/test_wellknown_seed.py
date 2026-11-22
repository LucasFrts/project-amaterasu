"""Deterministic well-known / redirect-param recon seeder (`wellknown_seed`).

Pure + injectable: the only network seam (`http_fn`) and the scope gate
(`allow_fn`) are injected, so no real network is touched here and `--mock` stays
safe. Scope fail-closed, bounded, read-only GET, and ALWAYS emits one subsystem
health event so the seeder can never read as silently dead.

The `http_fn` seam returns {"status", "body", "content_type"} -- the seeder uses
all three to distinguish a REAL exposed file from a host's catch-all 200 page
(soft-404 baseline + content-sanity), so a clean oracle-200 is NOT enough to
seed a bogus lead.
"""
from __future__ import annotations

import json

from amaterasu.agent import wellknown_seed as ws
from amaterasu.agent.telemetry import EventLog


def _http(live, *, baseline_status=404, baseline_body="", baseline_ct="text/html",
          live_body="secret=1\n", live_ct="text/plain", live_status=200):
    """http_fn(url) -> response dict. A path in `live` returns a materially
    different (status/body/content-type) response from the soft-404 baseline the
    seeder probes first; every other path (incl. the random baseline) returns the
    baseline."""
    def fn(url):
        for p in live:
            if p in url:
                return {"status": live_status, "body": live_body,
                        "content_type": live_ct}
        return {"status": baseline_status, "body": baseline_body,
                "content_type": baseline_ct}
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
        allow_fn=_allow_all, http_fn=_http(["/.env"]),
        elog=EventLog(tmp_path))
    files = [it for it in items if it["case"] == "wellknown-file"]
    assert files, "a live well-known file must seed an info-disclosure lead"
    it = files[0]
    assert it["vuln_class"] == "info-disclosure"
    assert it["source"] == "wellknown-probe"
    assert it["url"].endswith("/.env")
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
    # Fix #5: the seeded url carries NO pre-filled marker value, so the battery
    # executor injects its payload cleanly (`?next=<payload>`) instead of
    # appending a duplicate (`next=amtrsurecon&next=<payload>`). The param is
    # recovered from the `param`/`params` FIELDS by `_battery_endpoints`.
    assert ws._MARKER not in it["url"]
    assert "?" not in it["url"]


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
        return {"status": 404, "body": "", "content_type": "text/html"}
    ws.probe_and_seed(
        "https://example.com", "example.com",
        allow_fn=_allow_all, http_fn=fn, elog=EventLog(tmp_path),
        max_probes=5)
    assert len(seen) <= 5


def test_only_read_only_get(tmp_path):
    methods = []
    def fn(url, method="GET"):
        methods.append(method)
        return {"status": 404, "body": "", "content_type": "text/html"}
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


# ── anti-regression: the seeder's own liveness/content/baseline discipline ────

def test_catch_all_200_host_seeds_zero_files(tmp_path):
    """A soft-404 / catch-all host that answers 200 with the SAME page for EVERY
    path (including the random baseline) must seed ZERO files -- otherwise it
    bloats the worklist with ~15 bogus info-disclosure leads. Mirrors
    nxdomain_probe's 'materially different from the edge default' discipline."""
    def fn(url):
        return {"status": 200, "body": "<!doctype html><title>home</title>",
                "content_type": "text/html"}
    items = ws.probe_and_seed(
        "https://example.com", "example.com",
        allow_fn=_allow_all, http_fn=fn, elog=EventLog(tmp_path))
    files = [it for it in items if it["case"] == "wellknown-file"]
    assert files == [], "a catch-all 200 host must not seed any well-known file"


def test_html_body_for_config_file_is_not_seeded(tmp_path):
    """A `.env` that 200s with an HTML body is a catch-all/SPA page, not the real
    file -- content-sanity must reject it (a config/VCS file is never HTML)."""
    def fn(url):
        if "/.env" in url:
            return {"status": 200, "body": "<!DOCTYPE html><html><body>app</body></html>",
                    "content_type": "text/html"}
        return {"status": 404, "body": "nope", "content_type": "text/plain"}
    items = ws.probe_and_seed(
        "https://example.com", "example.com",
        allow_fn=_allow_all, http_fn=fn, elog=EventLog(tmp_path))
    envs = [it for it in items if it["url"].endswith("/.env")]
    assert envs == [], "an HTML-bodied .env is a catch-all page, not an exposed file"


def test_file_that_redirects_is_not_seeded(tmp_path):
    """A well-known FILE is live only on a 2xx. A 3xx (e.g. /.env -> /login) is
    NOT an exposed file and must not be seeded."""
    def fn(url):
        if "/.env" in url:
            return {"status": 302, "body": "", "content_type": "text/html"}
        return {"status": 404, "body": "", "content_type": "text/html"}
    items = ws.probe_and_seed(
        "https://example.com", "example.com",
        allow_fn=_allow_all, http_fn=fn, elog=EventLog(tmp_path))
    envs = [it for it in items if it["url"].endswith("/.env")]
    assert envs == [], "a 3xx file is a redirect, not an exposed file"


def test_redirect_endpoint_still_lives_on_3xx(tmp_path):
    """A redirect-style ENDPOINT (not a file) is present on a 2xx OR 3xx -- the
    endpoint existing is enough to seed the oracle-gated open-redirect lead."""
    def fn(url):
        if "/login" in url:
            return {"status": 302, "body": "", "content_type": "text/html"}
        return {"status": 404, "body": "", "content_type": "text/html"}
    items = ws.probe_and_seed(
        "https://example.com", "example.com",
        allow_fn=_allow_all, http_fn=fn, elog=EventLog(tmp_path))
    red = [it for it in items if it["case"] == "redirect-param"]
    assert red, "a 3xx redirect endpoint must still seed an open-redirect lead"


def test_public_by_design_files_and_ftp_removed():
    """Fix #3: public-by-design files (a 200 is the intended state, not a
    disclosure) and the Juice-Shop-flavored /ftp path are gone -- seeding them is
    pure FP noise and violates feedback_generic_over_juiceshop."""
    joined = "\n".join(ws.WELLKNOWN_FILES)
    for banned in ("security.txt", "robots.txt", "sitemap.xml", "crossdomain.xml",
                   "clientaccesspolicy.xml", "/ftp"):
        assert banned not in joined, f"{banned} must be removed from WELLKNOWN_FILES"
    # the genuinely-sensitive set is kept.
    for kept in ("/.env", "/.git/config", "/.svn/entries", "/.DS_Store",
                 "/package.json.bak", "/backup.zip", "/backup.sql",
                 "/web.config", "/.htaccess"):
        assert kept in ws.WELLKNOWN_FILES


def test_http_fn_never_fetches_a_redirect_location(tmp_path):
    """Even when a probed path returns a 3xx whose Location points at an
    out-of-scope host, the seeder NEVER issues a GET against that Location -- it
    only ever probes its own scope-gated, self-constructed URLs (the no-follow
    guarantee that fix #1 enforces at the network seam)."""
    fetched = []
    def fn(url):
        fetched.append(url)
        # pretend every path 302s off to an attacker host
        return {"status": 302, "body": "",
                "content_type": "text/html",
                "location": "https://evil.attacker.example/pwn"}
    ws.probe_and_seed(
        "https://example.com", "example.com",
        allow_fn=_allow_all, http_fn=fn, elog=EventLog(tmp_path))
    assert fetched, "the seeder must have probed its own urls"
    assert all("example.com" in u for u in fetched)
    assert not any("evil.attacker.example" in u for u in fetched)
