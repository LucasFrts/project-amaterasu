from amaterasu.arsenal.egress import haproxy


def test_render_includes_frontend_bind_and_roundrobin():
    cfg = haproxy.render_haproxy_cfg([("egress-1", 8888), ("egress-2", 8888)])
    assert "bind *:8888" in cfg
    assert "balance roundrobin" in cfg


def test_render_one_checked_server_per_backend():
    cfg = haproxy.render_haproxy_cfg([("egress-1", 8888), ("egress-2", 8888)])
    assert "server egress_0 egress-1:8888 check" in cfg
    assert "server egress_1 egress-2:8888 check" in cfg


def test_render_empty_backends_still_valid_skeleton():
    cfg = haproxy.render_haproxy_cfg([])
    assert "frontend egress_in" in cfg
    assert "backend egress_pool" in cfg


def test_write_haproxy_cfg_creates_file(tmp_path):
    p = haproxy.write_haproxy_cfg([("egress-1", 8888)], tmp_path / "haproxy.cfg")
    assert p.exists()
    assert "server egress_0 egress-1:8888 check" in p.read_text()
