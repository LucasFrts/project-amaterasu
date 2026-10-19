"""Until the egress iptables seal lands, the strix_exploit auto-phase runs ONLY
against a loopback/eval target (no external host to leak the real IP to) and on
the DIRECT egress (the proxy path to localhost:PORT hits the known loopback-proxy
hang). A real target is skipped."""
from amaterasu.agent import orchestrator


def test_strix_gate_loopback_runs_direct():
    assert orchestrator._strix_egress_or_skip("http://localhost:3000") == "direct"
    assert orchestrator._strix_egress_or_skip("http://127.0.0.1:8080") == "direct"


def test_strix_gate_real_target_skips():
    assert orchestrator._strix_egress_or_skip("https://real.example.com") is None
    assert orchestrator._strix_egress_or_skip("http://10.0.0.5") is None
