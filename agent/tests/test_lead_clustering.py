"""#4 lead clustering: collapse near-duplicate leads (same endpoint TEMPLATE x class)
to one representative before dispatch, so the breadth producers (73 hunts on one host
in the 2026-10-17 run) don't spend N hunts on /users/1, /users/2, /users/3... which
are one bug surface. Numeric/UUID/hex path segments and query VALUES are normalized;
distinct resources, versions and classes stay separate."""
from amaterasu.agent import pivots


def _wl(seeds=(), tested=(), scope=("t.example.com",), cluster=True):
    return pivots.Worklist(
        list(seeds),
        is_tested=lambda k: k in set(tested),
        in_scope=lambda h: h in set(scope),
        cluster=cluster)


def _lead(path, vc="idor", param=""):
    return pivots.make_lead(url=f"https://t.example.com{path}", host="t.example.com",
                            param=param, vuln_class=vc)


def _count(wl):
    n = 0
    while wl.pop() is not None:
        n += 1
    return n


def test_numeric_id_variants_collapse_to_one():
    wl = _wl([_lead("/users/1"), _lead("/users/2"), _lead("/users/3")])
    assert _count(wl) == 1


def test_uuid_and_hex_segments_collapse():
    wl = _wl([_lead("/order/550e8400-e29b-41d4-a716-446655440000"),
              _lead("/order/6ba7b810-9dad-11d1-80b4-00c04fd430c8"),
              _lead("/order/deadbeefdeadbeefdeadbeef")])
    assert _count(wl) == 1


def test_distinct_resources_stay_separate():
    wl = _wl([_lead("/users/1"), _lead("/orders/1"), _lead("/posts/1")])
    assert _count(wl) == 3


def test_api_versions_not_collapsed():
    wl = _wl([_lead("/api/v1/x"), _lead("/api/v2/x")])
    assert _count(wl) == 2


def test_same_template_different_class_both_kept():
    wl = _wl([_lead("/users/1", vc="idor"), _lead("/users/2", vc="xss")])
    assert _count(wl) == 2


def test_query_values_normalized_names_kept():
    # same path+param-names, differing only in values -> one cluster
    wl = _wl([_lead("/search?q=a&page=1"), _lead("/search?q=b&page=2")])
    assert _count(wl) == 1
    # a different param NAME is a different injection surface -> kept
    wl2 = _wl([_lead("/search?q=a"), _lead("/search?other=a")])
    assert _count(wl2) == 2


def test_cluster_off_keeps_all():
    wl = _wl([_lead("/users/1"), _lead("/users/2"), _lead("/users/3")], cluster=False)
    assert _count(wl) == 3


def test_exact_dedup_still_applies_when_cluster_off():
    wl = _wl([_lead("/users/1"), _lead("/users/1")], cluster=False)
    assert _count(wl) == 1
