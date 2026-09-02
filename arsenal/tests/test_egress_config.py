from amaterasu.arsenal.egress import config


def test_egress_modes_are_the_three_tiers():
    assert config.EGRESS_MODES == ("proxy", "direct", "off")


def test_proxy_url_points_at_haproxy_endpoint():
    assert config.PROXY_URL == f"http://{config.HAPROXY_HOST}:{config.HAPROXY_PORT}"


def test_pool_and_allowlist_are_sane_defaults():
    assert config.POOL_SIZE >= 1
    assert all(isinstance(c, str) and len(c) == 2 for c in config.COUNTRY_ALLOWLIST)


def test_scan_container_distinct_from_main():
    assert config.SCAN_CONTAINER != "amaterasu-arsenal"


def test_pinned_proxy_is_a_second_distinct_endpoint():
    """Authenticated traffic needs ONE stable exit IP: a Cloudflare cf_clearance
    cookie is bound to the IP that solved the challenge, so the rotating pool
    invalidates it on every request."""
    assert config.HAPROXY_PINNED_PORT != config.HAPROXY_PORT
    assert config.PROXY_URL_PINNED == f"http://{config.HAPROXY_HOST}:{config.HAPROXY_PINNED_PORT}"
