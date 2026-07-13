"""Recon must never emit an invalid hostname. A host with whitespace or absurd
length (e.g. policy prose that slipped through as a scope pattern) previously
became a subdomain and crashed the blackboard with 'File name too long' when it
built a per-host state dir.
"""
from amaterasu.agent import recon


def test_valid_host_accepts_normal_hosts():
    assert recon._valid_host("stripchat.com")
    assert recon._valid_host("go.stripchat.com")
    assert recon._valid_host("a-b.c.example.co.uk")


def test_valid_host_rejects_whitespace():
    assert not recon._valid_host("by participating in this program you agree")
    assert not recon._valid_host("go stripchat.com")


def test_valid_host_rejects_overlong():
    assert not recon._valid_host("a" * 60 + "." + "b" * 250 + ".com")


def test_valid_host_rejects_empty_or_dotless():
    assert not recon._valid_host("")
    assert not recon._valid_host("randomword")


def test_valid_host_accepts_localhost_loopback_exemption():
    # localhost is a deliberate loopback exemption (needed to seed the eval
    # harness's local target) — not a general dotless-hostname allowance.
    assert recon._valid_host("localhost")


class _Res:
    def __init__(self, stdout="", ran=True, stderr=""):
        self.stdout, self.ran, self.stderr = stdout, ran, stderr


def test_discover_drops_invalid_host_even_if_gate_allows():
    """A permissive gate that would allow a junk 'host' must still not yield it —
    the validity guard fires independently of scope."""
    class AllowAll:
        in_patterns = ["*.x.test"]
        def allows(self, url):
            return True

    def runner_fn(tool, target):
        # subfinder-style output with one good host and one prose line
        return _Res(stdout="api.x.test\nby participating you agree to the terms\n")

    hosts = [h for h, _ in recon.discover("x.test", AllowAll(), runner_fn=runner_fn)]
    assert "api.x.test" in hosts
    assert all(" " not in h for h in hosts)
