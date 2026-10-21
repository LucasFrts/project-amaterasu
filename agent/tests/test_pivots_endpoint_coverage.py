"""Endpoint-template-aware coverage: each distinct route of a vuln_class earns its own
bounded coverage slot, and the generic floor bucket has a larger, independent cap."""
from amaterasu.agent import config
from amaterasu.agent import pivots as pv
from amaterasu.agent.pivots import Worklist, Lead

HOST = "t.example.com"


def _wl(leads):
    # cluster=False: push-time lead clustering would collapse same-template routes
    # (/a/1 and /a/2) before coverage ever sees them; these tests exercise coverage.
    return Worklist(list(leads), is_tested=lambda k: False, in_scope=lambda h: True,
                    cluster=False)


def _lead(url, vc, case="ranked"):
    return pv.make_lead(url=url, host=HOST, vuln_class=vc, case=case)


def test_endpoint_template_collapses_ids_and_drops_query():
    assert pv._endpoint_template(f"https://{HOST}/api/Users/5?x=1") == f"{HOST}/api/Users/:id"
    assert pv._endpoint_template(f"https://{HOST}/api/Users/9?x=2") == f"{HOST}/api/Users/:id"
    assert pv._endpoint_template(f"https://{HOST}/api/Cards") != pv._endpoint_template(
        f"https://{HOST}/api/Users")


def test_class_with_several_routes_gets_coverage_per_route_not_one_slot():
    # csrf is NOT a high-value class: before this change it got one coverage slot total,
    # so the lone baseline lead was served before its second and third routes.
    routes = [_lead(f"https://{HOST}/r{x}", "csrf") for x in ("a", "b", "c")]
    base = _lead(f"https://{HOST}/", "info-disclosure", case="always_on")
    wl = _wl(routes + [base])
    first_three = [wl.pop() for _ in range(3)]
    assert {l.url for l in first_three} == {l.url for l in routes}
    assert wl.pop().url == base.url


def test_same_template_is_not_recharged_as_a_new_route():
    # /a/1 and /a/2 share the template /a/:id — only one of them may take a coverage
    # slot before a different route of the same class gets its turn.
    wl = _wl([_lead(f"https://{HOST}/a/1", "sqli"),
              _lead(f"https://{HOST}/a/2", "sqli"),
              _lead(f"https://{HOST}/b/x", "sqli")])
    p1, p2 = wl.pop(), wl.pop()
    assert {pv._endpoint_template(p1.url), pv._endpoint_template(p2.url)} == {
        f"{HOST}/a/:id", f"{HOST}/b/x"}


def test_endpoint_allowance_generic_is_independently_larger():
    assert config.COVERAGE_ENDPOINTS_GENERIC > config.COVERAGE_ENDPOINTS_PER_CLASS
    wl = _wl([])
    assert wl._endpoint_allowance("generic") == config.COVERAGE_ENDPOINTS_GENERIC
    assert wl._endpoint_allowance("csrf") == config.COVERAGE_ENDPOINTS_PER_CLASS
    # a high-value class keeps its richer slot count as a floor
    assert wl._endpoint_allowance("sqli") >= config.COVERAGE_SLOTS_HIGH_VALUE


def test_generic_bucket_covered_only_after_its_larger_cap():
    gen = [_lead(f"https://{HOST}/rest/c{x}", "generic") for x in "abcdefgh"]
    wl = _wl(gen)
    for _ in range(config.COVERAGE_ENDPOINTS_GENERIC - 1):
        wl.pop()
    assert not wl._covered("generic")
    wl.pop()
    assert wl._covered("generic")


def test_per_class_cap_bounds_a_normal_class():
    routes = [_lead(f"https://{HOST}/r{x}", "csrf") for x in "abcd"]
    wl = _wl(routes)
    for _ in range(config.COVERAGE_ENDPOINTS_PER_CLASS - 1):
        wl.pop()
    assert not wl._covered("csrf")
    wl.pop()
    assert wl._covered("csrf")


def test_pop_wave_deferral_undoes_the_template_charge():
    # the second same-template sqli is deferred (class already in this wave); its
    # template charge must be returned, not left counted as a served route.
    wl = _wl([_lead(f"https://{HOST}/a/1", "sqli"),
              _lead(f"https://{HOST}/a/2", "sqli")])
    wave = wl.pop_wave(2)
    assert len(wave) == 1
    assert wl._served_eps["sqli"] == {f"{HOST}/a/:id": 1}
    assert wl.pop() is not None   # the deferred lead is still servable
