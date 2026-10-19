from amaterasu.agent.battery.authz_leads import detect


def test_detect_idor_candidate_numeric_path():
    eps = [{"method": "GET", "path": "/api/users/1001", "params": [], "url": "http://h/api/users/1001"}]
    out = detect(eps, host_tech={})
    assert out and out[0]["vuln_class"] == "idor"
    assert out[0]["url"] == "http://h/api/users/1001"


def test_detect_idor_candidate_id_param():
    eps = [{"method": "GET", "path": "/doc", "params": ["id"], "url": "http://h/doc?id=5"}]
    out = detect(eps, host_tech={})
    assert out and out[0]["param"] == "id"


def test_detect_ignores_non_id_endpoint():
    eps = [{"method": "GET", "path": "/api/search", "params": ["q"], "url": "http://h/api/search?q=x"}]
    out = detect(eps, host_tech={})
    assert out == []
