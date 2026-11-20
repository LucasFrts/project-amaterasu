"""NXDOMAIN-reachable internal-vhost recon probe (the "Dennys" recon tip).

An in-scope hostname that does NOT resolve (NXDOMAIN) can still be a live
INTERNAL vhost behind the target's edge IP: send it as the `Host:` header to
that edge IP and compare the response to the default/baseline edge response. A
materially-different, repeatable response = a reachable internal vhost -> seed
it into the hunt surface (same shape as the js/openapi miners), tagged
`source=nxdomain-probe`.

All seams (DNS resolver, HTTP) are injected -- no real network here.
"""
from __future__ import annotations

from amaterasu.agent import nxdomain_probe as nx


# ── fakes ─────────────────────────────────────────────────────────────────────

def _allow_example(host: str) -> bool:
    """Scope gate: only *.example.com is in scope (fail-closed on anything else)."""
    h = (host or "").lower()
    return h == "example.com" or h.endswith(".example.com")


def _resolver(resolving: set[str]):
    """resolver_fn(host) -> True iff the host resolves (has a DNS record)."""
    return lambda host: (host or "").lower() in resolving


def _http(responses: dict, *, record: list | None = None, default=None):
    """http_fn(edge_ip, host_header) -> {'status', 'body'} keyed on host_header."""
    def _fn(edge_ip, host_header):
        if record is not None:
            record.append((edge_ip, host_header))
        if host_header in responses:
            return responses[host_header]
        if default is not None:
            return default
        raise AssertionError(f"unexpected host_header probed: {host_header}")
    return _fn


# a response that is the edge's generic "no such vhost" default page
_DEFAULT = {"status": 404, "body": "<html><head><title>404 Not Found</title></head>"
                                   "<body>default backend - 404</body></html>"}


# ── candidate selection ─────────────────────────────────────────────────────

def test_candidate_hosts_only_in_scope_nxdomain():
    # live.example.com resolves (normal public host) -> NOT a candidate
    # internal.example.com is NXDOMAIN + in scope            -> candidate
    # evil.other.com is NXDOMAIN but OUT of scope             -> rejected (fail-closed)
    in_patterns = ["example.com", "live.example.com", "internal.example.com",
                   "*.example.com", "/api/path", "evil.other.com"]
    cands = nx.candidate_hosts(
        in_patterns,
        allow_fn=_allow_example,
        resolver_fn=_resolver({"live.example.com", "example.com"}),
    )
    assert "internal.example.com" in cands
    assert "live.example.com" not in cands        # resolves -> skip
    assert "evil.other.com" not in cands          # out of scope -> skip
    assert "*.example.com" not in cands           # wildcard -> skip
    assert all("/" not in c for c in cands)       # no path entries


def test_candidate_hosts_fail_closed_without_allow_fn():
    cands = nx.candidate_hosts(["internal.example.com"],
                               allow_fn=None,
                               resolver_fn=_resolver(set()))
    assert cands == []


# ── probe → surface ─────────────────────────────────────────────────────────

def test_live_internal_vhost_is_surfaced():
    live_body = ("<html><title>Admin Console</title><h1>Internal Billing API</h1>"
                 "<a href=/admin>admin</a></html>")
    http = _http({"internal.example.com": {"status": 200, "body": live_body}},
                 default=_DEFAULT)
    seed = nx.probe_internal_vhosts(
        ["internal.example.com"], "203.0.113.9",
        http_fn=http, apex="example.com")
    assert seed, "a live internal vhost should surface at least one lead"
    assert all(it["source"] == "nxdomain-probe" for it in seed)
    assert all(it["case"] == "internal-vhost" for it in seed)
    assert all(it["host"] == "internal.example.com" for it in seed)
    # carries the edge IP it was reached through, for the validation chain
    assert any(it.get("seed", {}).get("edge_ip") == "203.0.113.9" for it in seed)


def test_identical_to_default_is_not_surfaced():
    # the candidate returns the exact default edge page -> no internal vhost
    http = _http({}, default=_DEFAULT)  # every host -> default
    seed = nx.probe_internal_vhosts(
        ["internal.example.com"], "203.0.113.9",
        http_fn=http, apex="example.com")
    assert seed == []


def test_different_status_is_material():
    # same-ish body but a different status code is a material difference
    http = _http({"internal.example.com":
                  {"status": 200, "body": _DEFAULT["body"]}},
                 default=_DEFAULT)
    seed = nx.probe_internal_vhosts(
        ["internal.example.com"], "203.0.113.9",
        http_fn=http, apex="example.com")
    assert seed, "a different status vs baseline is a material difference"


def test_flapping_response_not_surfaced():
    # first probe differs from baseline, second probe == baseline -> unstable,
    # not a real vhost (guards against a random/rotating default page).
    seq = iter([
        {"status": 200, "body": "something totally different the first time"},
        dict(_DEFAULT),
    ])

    def http(edge_ip, host_header):
        if host_header == "internal.example.com":
            return next(seq)
        return dict(_DEFAULT)

    seed = nx.probe_internal_vhosts(
        ["internal.example.com"], "203.0.113.9",
        http_fn=http, apex="example.com", repeat=True)
    assert seed == []


def test_no_edge_ip_is_noop():
    calls = []
    http = _http({}, record=calls, default=_DEFAULT)
    seed = nx.probe_internal_vhosts(
        ["internal.example.com"], None, http_fn=http, apex="example.com")
    assert seed == []
    assert calls == []            # nothing probed


def test_no_candidates_is_noop():
    calls = []
    http = _http({}, record=calls, default=_DEFAULT)
    seed = nx.probe_internal_vhosts([], "203.0.113.9", http_fn=http)
    assert seed == []
    assert calls == []


def test_baseline_failure_is_noop():
    def http(edge_ip, host_header):
        raise TimeoutError("edge unreachable")

    seed = nx.probe_internal_vhosts(
        ["internal.example.com"], "203.0.113.9",
        http_fn=http, apex="example.com")
    assert seed == []


def test_seed_surface_end_to_end_scope_gated():
    # the convenience entry: in_patterns -> candidates -> probe -> surface.
    # out-of-scope NXDOMAIN host must never be probed (fail-closed).
    calls = []
    live_body = "<title>Internal</title><h1>secret dashboard</h1>"
    http = _http({"internal.example.com": {"status": 200, "body": live_body}},
                 record=calls, default=_DEFAULT)
    seed = nx.seed_surface(
        ["internal.example.com", "evil.other.com"],
        "203.0.113.9",
        http_fn=http,
        allow_fn=_allow_example,
        resolver_fn=_resolver(set()),  # both NXDOMAIN
        apex="example.com")
    assert seed and all(it["host"] == "internal.example.com" for it in seed)
    probed_hosts = {h for _, h in calls}
    assert "evil.other.com" not in probed_hosts   # out of scope -> never probed
