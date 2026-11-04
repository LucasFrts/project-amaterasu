from amaterasu.agent.battery.loader import host_tech, match_templates
from amaterasu.agent.battery.schema import Match, OracleSpec, Send, Template


def _tpl(tid, vuln_class="xss", tech_sig=None, param_profile=None, path_profile=None, inject_at="param"):
    return Template(
        id=tid,
        vuln_class=vuln_class,
        match=Match(tech_sig=tech_sig or ["*"], param_profile=param_profile or [], path_profile=path_profile or []),
        send=Send(inject_at=inject_at),
        oracle=OracleSpec(type="reflection"),
    )


def test_wildcard_tech_matches_any():
    t = _tpl("x", param_profile=["q"])
    eps = [{"method": "GET", "path": "/s", "params": ["q"], "url": "http://h/s?q=1"}]
    out = match_templates([t], host_tech={"server": "apache"}, endpoints=eps)
    assert len(out) == 1 and out[0][0].id == "x"


def test_glob_tech_filters():
    t = _tpl("n", tech_sig=["nginx*"], param_profile=["q"])
    eps = [{"method": "GET", "path": "/s", "params": ["q"], "url": "u"}]
    assert match_templates([t], host_tech={"server": "apache/2.4"}, endpoints=eps) == []
    assert len(match_templates([t], host_tech={"server": "nginx/1.25"}, endpoints=eps)) == 1


def test_param_profile_binds_to_endpoint():
    t = _tpl("r", param_profile=["search", "q"])
    eps = [
        {"method": "GET", "path": "/a", "params": ["id"], "url": "u1"},
        {"method": "GET", "path": "/b", "params": ["search"], "url": "u2"},
    ]
    out = match_templates([t], host_tech={}, endpoints=eps)
    assert len(out) == 1
    assert out[0][1]["path"] == "/b"
    assert out[0][1]["bound_param"] == "search"


def test_disclosure_path_template_binds_without_params():
    t = _tpl("g", vuln_class="info-disclosure", path_profile=["/.git/config"], inject_at="path")
    out = match_templates([t], host_tech={}, endpoints=[])
    assert len(out) == 1
    assert out[0][1]["path"] == "/.git/config"


def test_host_tech_lowercases_and_joins():
    ht = host_tech({"server": "NGINX/1.25", "products": ["Express"], "waf": "Cloudflare"})
    assert ht["server"] == "nginx/1.25"
    assert "express" in ht["products"]


def test_param_profile_does_not_bind_a_header_injection_point():
    """`param_profile` names QUERY-PARAM names, and `match_templates` matched it
    against `ep["params"]` without ever reading `ep["inject_at"]`. A corpus
    header point is named like a header, so `ssrf/url-param.yaml`'s profile
    (`[url, uri, host, ip, ...]`) bound the synthesized `Host` header point and
    the battery sent an SSRF url-param payload as `?Host=<internal-url>` -- a
    query param the target never reads, standing in for the host-header probe
    that the dedicated `host-header/xfh-reflect` template already owns.
    """
    t = _tpl("ssrf-url", vuln_class="ssrf", param_profile=["url", "uri", "host", "ip"])
    header_ep = {"method": "GET", "path": "/", "params": ["Host"],
                 "param": "Host", "inject_at": "header", "url": "http://h/"}
    assert match_templates([t], host_tech={"server": "nginx"}, endpoints=[header_ep]) == []


def test_param_profile_still_binds_a_real_query_param_point():
    t = _tpl("ssrf-url", vuln_class="ssrf", param_profile=["url", "uri", "host", "ip"])
    query_ep = {"method": "GET", "path": "/fetch", "params": ["url"],
                "param": "url", "inject_at": "param", "url": "http://h/fetch?url=1"}
    out = match_templates([t], host_tech={"server": "nginx"}, endpoints=[query_ep])
    assert len(out) == 1


def test_param_profile_binds_an_endpoint_with_no_inject_at_as_before():
    # `_battery_endpoints` (the non-corpus producer) emits no `inject_at` at
    # all -- that path must stay byte-identical.
    t = _tpl("ssrf-url", vuln_class="ssrf", param_profile=["url"])
    plain_ep = {"method": "GET", "path": "/fetch", "params": ["url"], "url": "http://h/f"}
    assert len(match_templates([t], host_tech={"server": "nginx"}, endpoints=[plain_ep])) == 1
