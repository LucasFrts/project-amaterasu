from __future__ import annotations
from amaterasu.agent.analog_search import search_niche, niche_source_summary, _build_query


def _fp():
    return {"server": {"tech": ["discourse", "ruby", "postgres"], "versions": {}}}


def _sector():
    return [{"sector": "community-forum", "confidence": 0.7}]


def _fake_api(ok_items):
    def api(query, *, egress="proxy", **kw):
        api.seen_query = query
        api.seen_egress = egress
        return ok_items
    return api


def test_search_derives_query_and_ranks_by_stars():
    items = [{"full_name": "a/low", "default_branch": "main", "stars": 10},
             {"full_name": "b/high", "default_branch": "master", "stars": 900},
             {"full_name": "c/mid", "default_branch": "main", "stars": 100}]
    api = _fake_api(items)
    out = search_niche(_fp(), _sector(), k=2, api_fn=api, loopback_fn=lambda: False)
    assert [r["org_repo"] for r in out] == ["b/high", "c/mid"]   # top-2 by stars
    assert out[0]["ref"] == "master"                              # default branch kept
    assert "discourse" in api.seen_query                          # tech term in query


def test_egress_off_nonloopback_skips():
    api = _fake_api([{"full_name": "x/y", "default_branch": "main", "stars": 5}])
    assert search_niche(_fp(), _sector(), api_fn=api, egress="off",
                        loopback_fn=lambda: False) == []


def test_api_error_fails_open():
    def boom(q, **kw): raise RuntimeError("403 rate limited")
    assert search_niche(_fp(), _sector(), api_fn=boom, loopback_fn=lambda: False) == []


def test_build_query_has_no_auth_and_uses_sector():
    q = _build_query(_fp(), _sector())
    assert "community-forum" in q or "forum" in q
    assert "token" not in q.lower()   # query text carries no credential


def test_niche_summary_is_string_never_touches_surface():
    # structurally returns a string; cannot add surface
    def search(fp, sector, **kw): return [{"org_repo": "d/forum", "ref": "main"}]
    def clone(ref, **kw): return "/tmp/x"
    def mine(path): return {"routes": [{"path": "/admin", "method": "GET",
                                        "file": "r.rb", "line": 3, "gated_by": None}],
                            "sinks": [], "authz_gaps": []}
    s = niche_source_summary(_fp(), _sector(), "t.com", cache_dir="/tmp",
                             egress="proxy", k=3, search_fn=search, clone_fn=clone,
                             mine_fn=mine, loopback_fn=lambda: False)
    assert isinstance(s, str) and "d/forum" in s and "/admin" in s


def test_niche_summary_fail_open_empty():
    def search(fp, sector, **kw): return []
    s = niche_source_summary(_fp(), _sector(), "t.com", cache_dir="/tmp",
                             egress="proxy", k=3, search_fn=search,
                             clone_fn=lambda *a, **k: None, mine_fn=lambda p: {},
                             loopback_fn=lambda: False)
    assert s == ""


def test_sandbox_blocks_search_and_summary():
    # --sandbox (e.g. Juice Shop black-box validation) must NOT search/read code
    api = _fake_api([{"full_name": "x/y", "default_branch": "main", "stars": 9}])
    assert search_niche(_fp(), _sector(), api_fn=api, sandbox=True,
                        loopback_fn=lambda: False) == []
    def search(fp, sector, **kw): raise AssertionError("search must not run under sandbox")
    s = niche_source_summary(_fp(), _sector(), "t.com", cache_dir="/tmp",
                             egress="proxy", k=3, sandbox=True, search_fn=search,
                             clone_fn=lambda *a, **k: None, mine_fn=lambda p: {},
                             loopback_fn=lambda: False)
    assert s == ""


def test_search_request_has_no_authorization_header():
    from amaterasu.agent.analog_search import _search_request
    req = _search_request("discourse forum", 3)
    hdrs = {k.lower() for k in req.headers}
    assert "authorization" not in hdrs   # UNAUTH invariant — no credential ever sent
    assert "api.github.com/search/repositories" in req.full_url


def test_egress_off_loopback_also_skips():
    api = _fake_api([{"full_name": "x/y", "default_branch": "main", "stars": 5}])
    # even a loopback run must not bare-IP github
    assert search_niche(_fp(), _sector(), api_fn=api, egress="off",
                        loopback_fn=lambda: True) == []


def test_query_is_at_most_two_terms_not_overconstrained():
    # GitHub ANDs terms; 3+ terms (and a hyphenated sector slug) match ~nothing.
    from amaterasu.agent.analog_search import _build_query
    q = _build_query({"server": {"tech": ["discourse", "ruby", "rails"]}},
                     [{"sector": "community-forum"}])
    assert q == "discourse forum", q          # 1 tech + sector last-word, not 3 ANDed


def test_query_sector_only_when_no_specific_tech():
    from amaterasu.agent.analog_search import _build_query
    q = _build_query({"server": {"tech": ["ruby", "nginx"]}},  # all generic/skip
                     [{"sector": "community-forum"}])
    assert q == "community forum", q          # sector words, not ANDed with infra tech
