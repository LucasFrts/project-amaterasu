"""The vendored cbb ScopeChecker can't match bare IPs, so a loopback-IP target
(localhost resolved to 127.0.0.1, or ::1) was wrongly DENIED even when localhost
is in scope — breaking self-hosted/loopback hunting. ScopeGate now treats a
loopback address as localhost: allowed IFF localhost is in scope, fail-closed
for every non-loopback IP (no CIDR widening)."""
from amaterasu.agent.scope_gate import ScopeGate


def test_loopback_ip_allowed_when_localhost_in_scope():
    g = ScopeGate(["localhost"], [])
    assert g.allows("https://localhost:5601") is True        # the name (checker)
    assert g.allows("https://127.0.0.1:5601") is True        # IPv4 loopback
    assert g.allows("http://127.0.0.1") is True
    assert g.allows("https://127.5.9.9:9200") is True        # 127/8 is all loopback
    assert g.allows("https://[::1]:9200") is True            # IPv6 loopback


def test_non_loopback_ip_still_denied():
    g = ScopeGate(["localhost"], [])
    assert g.allows("https://8.8.8.8") is False
    assert g.allows("https://10.0.0.5:9200") is False        # no CIDR widening


def test_loopback_ip_denied_when_localhost_not_in_scope():
    g = ScopeGate(["example.com"], [])                        # localhost NOT in scope
    assert g.allows("https://127.0.0.1:5601") is False       # fail-closed
    assert g.allows("https://[::1]") is False
