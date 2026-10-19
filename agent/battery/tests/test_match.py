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
