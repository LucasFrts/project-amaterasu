"""Orchestrator wiring for the well-known / redirect-param recon seeder
(`_wellknown_seed_surface`): fetch is scope-gated + injectable, the seeded
items fold into the same seed-surface worklist the js/openapi/nxdomain seeds
do, and every failure path degrades to None (fingerprint surface only)."""
from __future__ import annotations

from amaterasu.agent import orchestrator as orch


def _http(live_paths):
    def fn(url):
        for p in live_paths:
            if p in url:
                return {"status": 200, "body": "x"}
        return {"status": 404, "body": ""}
    return fn


def test_wellknown_seed_folds_into_worklist(tmp_path):
    seed = orch._wellknown_seed_surface(
        "example.com", apex_dir=tmp_path, in_scope=["example.com"],
        out_scope=[], http_fn=_http(["/.well-known/security.txt", "/login"]),
        base_url="https://example.com")
    assert seed, "expected well-known-seeded surface items"
    assert all(it["source"] == "wellknown-probe" for it in seed)
    classes = {it["vuln_class"] for it in seed}
    assert "info-disclosure" in classes
    assert "open-redirect" in classes


def test_wellknown_seed_scope_gated_fail_closed(tmp_path):
    # in_scope does NOT cover the apex -> ScopeGate denies every url -> nothing
    # is fetched and nothing is seeded.
    def fetch(url):
        raise AssertionError("must not fetch an out-of-scope url")
    seed = orch._wellknown_seed_surface(
        "evil.example.com", apex_dir=tmp_path, in_scope=["only.other.com"],
        out_scope=[], http_fn=fetch, base_url="https://evil.example.com")
    assert seed is None


def test_wellknown_seed_fail_open_no_hits(tmp_path):
    seed = orch._wellknown_seed_surface(
        "example.com", apex_dir=tmp_path, in_scope=["example.com"],
        out_scope=[], http_fn=_http([]), base_url="https://example.com")
    assert seed is None


def test_cli_flag_default_on():
    # The flag exists and defaults ON (mirror --no-nxdomain-probe / --no-openapi-mine).
    ns = orch._build_parser().parse_args(["example.com", "--scope", "x"])
    assert ns.wellknown_probe is True


def test_cli_flag_turns_off():
    ns = orch._build_parser().parse_args(
        ["example.com", "--scope", "x", "--no-wellknown-probe"])
    assert ns.wellknown_probe is False
