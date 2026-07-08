from amaterasu.agent import copilot


class _FakeBackend:
    def __init__(self, rows, details):
        self._rows = rows
        self._details = details       # {reqid: {url, headers}}
        self.detail_calls = []

    def observe_network(self, since=None):
        return self._rows

    def get_request(self, ref):
        self.detail_calls.append(ref)
        return self._details[ref]


def _in_scope(url):
    return "h.test" in url


ROWS = [
    {"reqid": 1, "method": "GET", "url": "https://h.test/api/orders/8", "status": 200},
    {"reqid": 2, "method": "GET", "url": "https://h.test/api/orders/8", "status": 200},  # dup
    {"reqid": 3, "method": "GET", "url": "https://evil.test/x", "status": 200},           # out
]
DETAILS = {
    1: {"url": "https://h.test/api/orders/8", "headers": {"Cookie": "sid=abc"}},
    3: {"url": "https://evil.test/x", "headers": {"Cookie": "leak=1"}},
}


def test_observe_dedups_and_scope_tags():
    saved = {}
    out = copilot.observe_once(
        _FakeBackend(ROWS, DETAILS), in_scope_fn=_in_scope, origin_apex="h.test",
        apex_dir="/t/apex", save_fn=lambda apex_dir, ctx: saved.update(ctx))
    urls = [(s["url"], s["in_scope"]) for s in out["surface"]]
    assert ("https://h.test/api/orders/8", True) in urls
    assert ("https://evil.test/x", False) in urls
    assert len(out["surface"]) == 2                       # reqid 2 deduped by endpoint_key


def test_observe_harvests_authcontext_only_from_in_scope():
    saved = {}
    backend = _FakeBackend(ROWS, DETAILS)
    out = copilot.observe_once(
        backend, in_scope_fn=_in_scope, origin_apex="h.test",
        apex_dir="/t/apex", save_fn=lambda apex_dir, ctx: saved.update(ctx))
    assert 3 not in backend.detail_calls                  # out-of-scope: no detail fetch
    assert saved["cookies"] == {"sid": "abc"}             # only in-scope cookie captured
    assert out["authcontext_saved"] == "copilot"


def test_observe_redacts_query_string_secret_from_surface_url():
    secret = "a" * 48                                       # 48 chars -> _looks_secret True
    rows = [{"reqid": 9, "method": "GET",
             "url": f"https://h.test/reset?access_token={secret}", "status": 200}]
    details = {9: {"url": f"https://h.test/reset?access_token={secret}", "headers": {}}}
    out = copilot.observe_once(
        _FakeBackend(rows, details), in_scope_fn=_in_scope, origin_apex="h.test",
        apex_dir="/t/apex", save_fn=lambda apex_dir, ctx: None)
    assert len(out["surface"]) == 1
    url = out["surface"][0]["url"]
    assert secret not in url                                # token redacted, not leaked
    assert out["surface"][0]["in_scope"] is True             # endpoint still tracked
    assert "/reset" in url


def test_observe_no_save_when_no_session():
    rows = [{"reqid": 5, "method": "GET", "url": "https://h.test/pub", "status": 200}]
    details = {5: {"url": "https://h.test/pub", "headers": {}}}   # no cookie/auth
    saved = []
    out = copilot.observe_once(
        _FakeBackend(rows, details), in_scope_fn=_in_scope, origin_apex="h.test",
        apex_dir="/t/apex", save_fn=lambda apex_dir, ctx: saved.append(ctx))
    assert out["authcontext_saved"] is None and saved == []
