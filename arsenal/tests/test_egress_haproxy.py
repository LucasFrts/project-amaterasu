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


def test_render_adds_a_pinned_frontend_on_its_own_port():
    cfg = haproxy.render_haproxy_cfg([("egress-1", 8888), ("egress-2", 8888)])
    assert "frontend egress_in_pinned" in cfg
    assert "bind *:8889" in cfg
    assert "default_backend egress_pinned" in cfg


def test_pinned_backend_uses_balance_first_so_the_exit_ip_is_stable():
    """`balance first` always picks the first healthy server, so every authed
    request leaves from the same relay while it stays up (and fails over if not)."""
    cfg = haproxy.render_haproxy_cfg([("egress-1", 8888), ("egress-2", 8888)])
    pinned = cfg.split("\nbackend egress_pinned")[1]
    assert "balance first" in pinned
    assert "server pinned_0 egress-1:8888 check" in pinned
    assert "server pinned_1 egress-2:8888 check" in pinned


def test_rotating_pool_is_untouched_by_the_pinned_addition():
    cfg = haproxy.render_haproxy_cfg([("egress-1", 8888)])
    pool = cfg.split("\nbackend egress_pool")[1].split("\nbackend egress_pinned")[0]
    assert "balance roundrobin" in pool
