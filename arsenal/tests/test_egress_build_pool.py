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


def test_backends_are_clamped_to_pool_size(tmp_path, monkeypatch):
    """Backend count followed the number of .ovpn files on disk, so a stale pool
    (5 leftover configs vs 3 compose services) renders backends for egress-4/5 that
    docker cannot resolve — haproxy then crash-loops and the whole egress is down."""
    from amaterasu.arsenal.egress import build_pool as bp
    from amaterasu.arsenal.egress.config import POOL_SIZE
    written = [tmp_path / f"relay-{i}.ovpn" for i in range(POOL_SIZE + 2)]
    monkeypatch.setattr(bp, "write_pool", lambda relays, d: written)
    monkeypatch.setattr(bp, "OVPN_POOL_DIR", tmp_path)
    monkeypatch.setattr(bp, "HAPROXY_CFG", tmp_path / "haproxy.cfg")
    _ovpns, cfg = bp.build_pool([object()] * len(written))
    text = cfg.read_text()
    assert f"egress-{POOL_SIZE}:" in text
    assert f"egress-{POOL_SIZE + 1}:" not in text, "rendered a backend with no compose service"
