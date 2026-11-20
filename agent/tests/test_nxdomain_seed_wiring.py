"""Orchestrator wiring for the NXDOMAIN internal-vhost recon probe.

`_nxdomain_seed_surface` resolves the apex edge IP, probes in-scope NON-resolving
hostnames as Host: headers against it, and returns hunt-surface items for the
reachable internal vhosts. All seams injected; no real network here.
"""
from amaterasu.agent import orchestrator as orch


def _resolver(resolving: set):
    # True iff the host resolves in public DNS (so NOT a NXDOMAIN candidate).
    return lambda h: h in resolving


def _http(vhost_bodies: dict):
    # http_fn(edge_ip, host_header) -> {"status","body"}.
    def fn(edge_ip, host_header):
        if host_header.startswith("nx-baseline-"):
            return {"status": 404, "body": "default edge: no such vhost"}
        if host_header in vhost_bodies:
            return {"status": 200, "body": vhost_bodies[host_header]}
        return {"status": 404, "body": "default edge: no such vhost"}
    return fn


def test_internal_vhost_seeded(tmp_path):
    surface = orch._nxdomain_seed_surface(
        "example.com", apex_dir=tmp_path,
        in_scope=["example.com", "internal-admin.example.com"],
        edge_ip="203.0.113.10",
        http_fn=_http({"internal-admin.example.com": "INTERNAL ADMIN CONSOLE " * 40}),
        resolver_fn=_resolver({"example.com"}))  # only the apex resolves
    assert surface
    assert any(it["url"].startswith("https://internal-admin.example.com")
               for it in surface)
    assert all(it["source"] == "nxdomain-probe" for it in surface)
    # recon artifact written
    assert (tmp_path / "recon" / "nxdomain_vhosts.json").exists()


def test_no_edge_ip_returns_none(tmp_path):
    out = orch._nxdomain_seed_surface(
        "example.com", apex_dir=tmp_path, in_scope=["x.example.com"],
        edge_ip_fn=lambda apex: None,
        http_fn=_http({}), resolver_fn=_resolver(set()))
    assert out is None


def test_resolving_host_not_treated_as_internal(tmp_path):
    # a host that resolves in public DNS is a normal recon host, never probed here
    out = orch._nxdomain_seed_surface(
        "example.com", apex_dir=tmp_path,
        in_scope=["public.example.com"],
        edge_ip="203.0.113.10",
        http_fn=_http({"public.example.com": "INTERNAL " * 40}),
        resolver_fn=_resolver({"public.example.com"}))
    assert out is None


def test_probe_exception_fails_open(tmp_path):
    def _boom(edge_ip, host_header):
        raise RuntimeError("edge unreachable")
    out = orch._nxdomain_seed_surface(
        "example.com", apex_dir=tmp_path, in_scope=["nx.example.com"],
        edge_ip="203.0.113.10", http_fn=_boom, resolver_fn=_resolver(set()))
    assert out is None
