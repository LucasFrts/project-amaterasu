from amaterasu.agent import impact_validation as iv


class _Gate:
    def allows(self, url):  # permissive scope gate for these unit tests
        return True


def _send_fn_unused(method, url, headers, body):  # must NOT be called on skip paths
    raise AssertionError("send_fn called on a skip path")


def test_is_authz_matches_family():
    assert iv._is_authz("IDOR") is True
    assert iv._is_authz("broken-access-control") is True
    assert iv._is_authz("xss") is False
    assert iv._is_authz("") is False


def test_build_instance_from_url():
    inst = iv._build_instance({"url": "https://h.t/api/acct/1", "method": "get"})
    assert inst == {"method": "GET", "url": "https://h.t/api/acct/1",
                    "headers": {}, "body": None}


def test_build_instance_falls_back_to_seed_url():
    inst = iv._build_instance({}, seed_url="https://h.t/x")
    assert inst["url"] == "https://h.t/x"


def test_build_instance_none_without_url():
    assert iv._build_instance({}, seed_url="") is None


def test_resolve_identities_positional():
    a, b = {"name": "alice"}, {"name": "bob"}
    owner, other = iv._resolve_identities({}, [a, b])
    assert owner is a and other is b


def test_resolve_identities_single_gives_none_other():
    a = {"name": "alice"}
    owner, other = iv._resolve_identities({}, [a])
    assert owner is a and other is None


def test_resolve_identities_honors_named_owner():
    a, b = {"name": "alice"}, {"name": "bob"}
    owner, other = iv._resolve_identities({"identity": "bob"}, [a, b])
    assert owner is b and other is a


def test_impact_check_none_on_non_authz():
    r = iv.impact_check({"vuln_class": "xss", "url": "https://h.t/x"},
                        theory=None, identities=[{"name": "a"}],
                        scope_gate=_Gate(), send_fn=_send_fn_unused)
    assert r is None


def test_impact_check_none_on_no_identities():
    r = iv.impact_check({"vuln_class": "idor", "url": "https://h.t/x"},
                        theory=None, identities=[],
                        scope_gate=_Gate(), send_fn=_send_fn_unused)
    assert r is None


def test_impact_check_none_on_no_url():
    r = iv.impact_check({"vuln_class": "idor"},
                        theory=None, identities=[{"name": "a"}],
                        scope_gate=_Gate(), send_fn=_send_fn_unused)
    assert r is None


def test_impact_check_none_on_internal_error():
    # identities not a list -> resolution raises -> fail-safe None
    r = iv.impact_check({"vuln_class": "idor", "url": "https://h.t/x"},
                        theory=None, identities=object(),
                        scope_gate=_Gate(), send_fn=_send_fn_unused)
    assert r is None
