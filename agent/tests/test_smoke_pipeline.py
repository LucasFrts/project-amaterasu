"""Live-wiring smoke: drive the REAL run() (real default vpn_check_fn built by
egress_guard, real _build_runner_fn-style runner injection, real phase machine +
gates) with ONLY the lowest network primitives faked. This is the harness that
would have caught C1 — it does NOT inject vpn_check_fn."""
import pathlib
import tempfile

from amaterasu.agent import egress_guard, orchestrator
from amaterasu.agent.provider import FakeProvider


class _Res:
    def __init__(self, out=""):
        self.stdout = out


def _runner_fn(tool, target):
    # subfinder yields one in-scope host; everything else is empty.
    return _Res("api.acme.com\n") if tool == "subfinder" else _Res("")


def _fake_http_get(real_ip, vpn_ip):
    # proxy=None -> real IP; proxy set -> exit IP seen through the tier.
    def _get(url, *, proxy=None, timeout=5.0):
        return real_ip if proxy is None else vpn_ip
    return _get


def _fake_docker_exec(returncode, vpn_ip):
    # The proxy-tier egress check now docker-execs INSIDE the arsenal container:
    #   ["docker","exec",C,"true"]            -> reachability  (returncode)
    #   ["docker","exec",C,"curl",...,echo]   -> exit IP       (stdout = vpn_ip)
    def _run(argv, *a, **k):
        class _P:
            pass
        p = _P()
        p.returncode = returncode
        p.stdout = vpn_ip if "curl" in argv else ""
        p.stderr = ""
        return p
    return _run


def _run_once(monkeypatch, *, nc_rc, real_ip, vpn_ip):
    monkeypatch.setattr(egress_guard, "_http_get", _fake_http_get(real_ip, vpn_ip))
    monkeypatch.setattr(egress_guard.subprocess, "run",
                        _fake_docker_exec(nc_rc, vpn_ip))
    with tempfile.TemporaryDirectory() as d:
        return orchestrator.run(
            "acme.com", in_scope=["*.acme.com"], base=pathlib.Path(d),
            provider=FakeProvider([]), runner_fn=_runner_fn,
            query_fn=lambda t: [], phases=["recon", "fingerprint"],
            egress="proxy")   # no vpn_check_fn -> real egress_guard path


def test_smoke_healthy_egress_discovers_hosts(monkeypatch):
    apex = _run_once(monkeypatch, nc_rc=0, real_ip="1.1.1.1", vpn_ip="9.9.9.9")
    hosts = [s["host"] for s in apex.state["subdomains"]]
    assert "api.acme.com" in hosts        # recon ran: reachable + exit != real


def test_smoke_unreachable_egress_skips_recon(monkeypatch):
    apex = _run_once(monkeypatch, nc_rc=1, real_ip="1.1.1.1", vpn_ip="9.9.9.9")
    assert apex.state["subdomains"] == []  # gate tripped: unreachable


def test_smoke_leaking_egress_skips_recon(monkeypatch):
    # nc succeeds (reachable) but exit IP == real IP -> leak -> gate must trip.
    apex = _run_once(monkeypatch, nc_rc=0, real_ip="1.1.1.1", vpn_ip="1.1.1.1")
    assert apex.state["subdomains"] == []  # proves the LEAK check is wired, not just reachability
