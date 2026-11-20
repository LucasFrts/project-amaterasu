"""account_enum_scenarios + assemble() integration for the account-enum probe."""
from amaterasu.agent.battery import assemble as asm


def _ep(url, params, path=None):
    return {"method": "GET", "url": url, "path": path or url, "params": params}


def test_account_enum_scenarios_match_auth_adjacent_with_id_param():
    eps = [
        _ep("http://h/rest/user/login", ["email", "password"], path="/rest/user/login"),
        _ep("http://h/api/check-email", ["email"], path="/api/check-email"),
        _ep("http://h/products", ["q"], path="/products"),          # not auth-adjacent
        _ep("http://h/forgot-password", ["name"], path="/forgot-password"),  # no id param
    ]
    scs = asm.account_enum_scenarios(eps, base_url="http://h",
                                     valid_identifier="victim@h.com")
    urls = {s.url for s in scs}
    assert "http://h/rest/user/login" in urls
    assert "http://h/api/check-email" in urls
    assert "http://h/products" not in urls
    assert all(s.method == "GET" and s.oracle.type == "account-enum"
               and s.valid_identifier == "victim@h.com" for s in scs)


def test_account_enum_scenarios_none_without_identifier():
    eps = [_ep("http://h/api/check-email", ["email"], path="/api/check-email")]
    assert asm.account_enum_scenarios(eps, base_url="http://h",
                                      valid_identifier=None) == []


def test_account_enum_scenarios_capped():
    eps = [_ep(f"http://h/login{i}", ["email"], path=f"/login{i}") for i in range(10)]
    scs = asm.account_enum_scenarios(eps, base_url="http://h",
                                     valid_identifier="v@h.com", cap=3)
    assert len(scs) == 3


def test_assemble_includes_account_enum_when_identifier_present():
    eps = [_ep("http://h/api/check-email", ["email"], path="/api/check-email")]
    scs = asm.assemble(host="h", fingerprint={}, endpoints=eps, suspected=[],
                       in_scope=["h"], valid_identifier="v@h.com")
    assert any(s.oracle.type == "account-enum" for s in scs)


def test_assemble_no_account_enum_without_identifier():
    eps = [_ep("http://h/api/check-email", ["email"], path="/api/check-email")]
    scs = asm.assemble(host="h", fingerprint={}, endpoints=eps, suspected=[],
                       in_scope=["h"])
    assert not any(s.oracle.type == "account-enum" for s in scs)
