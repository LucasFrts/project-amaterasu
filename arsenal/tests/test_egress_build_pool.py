from amaterasu.arsenal.egress.build_pool import build_pool
from amaterasu.arsenal.egress.vpngate import Relay
import base64


def test_build_pool_writes_ovpn_and_matching_haproxy(tmp_path, monkeypatch):
    import amaterasu.arsenal.egress.build_pool as bp
    monkeypatch.setattr(bp, "OVPN_POOL_DIR", tmp_path / "ovpn")
    monkeypatch.setattr(bp, "HAPROXY_CFG", tmp_path / "haproxy.cfg")
    relays = [Relay("1.1.1.1", "US", 9, 9, base64.b64encode(b"A").decode()),
              Relay("2.2.2.2", "NL", 9, 9, base64.b64encode(b"B").decode())]
    ovpns, cfg = build_pool(relays)
    assert [p.name for p in ovpns] == ["relay-0.ovpn", "relay-1.ovpn"]
    text = cfg.read_text()
    assert "server egress_0 egress-1:8888 check" in text
    assert "server egress_1 egress-2:8888 check" in text
