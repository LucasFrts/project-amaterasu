from amaterasu.agent import copilot


class _Source:
    def __init__(self, rows, details):
        self._rows, self._details = rows, details
        self.detail_calls = []
    def observe_network(self, since=None):
        return self._rows
    def get_request(self, ref):
        self.detail_calls.append(ref)
        return self._details[ref]


def _in_scope(url):
    return "h.test" in url


# CDP sees endpoint A (in-scope). Burp sees A (dup) + B (in-scope, Burp-only) + evil (out).
CDP_ROWS = [{"reqid": 1, "method": "GET", "url": "https://h.test/api/a", "status": 200}]
CDP_DET = {1: {"url": "https://h.test/api/a", "headers": {"Cookie": "sid=cdp"}}}
BURP_ROWS = [
    {"reqid": 10, "method": "GET", "url": "https://h.test/api/a", "status": 200},   # dup of A
    {"reqid": 11, "method": "GET", "url": "https://h.test/api/b", "status": 200},   # Burp-only
    {"reqid": 12, "method": "GET", "url": "https://evil.test/x", "status": 200},    # out
]
BURP_DET = {
    10: {"url": "https://h.test/api/a", "headers": {}},
    11: {"url": "https://h.test/api/b", "headers": {"Cookie": "sid=burp"}},
    12: {"url": "https://evil.test/x", "headers": {"Cookie": "leak=1"}},
}


def test_merge_dedups_across_sources_and_adds_burp_only():
    cdp = _Source(CDP_ROWS, CDP_DET)
    burp = _Source(BURP_ROWS, BURP_DET)
    out = copilot.observe_once(cdp, in_scope_fn=_in_scope, origin_apex="h.test",
                               apex_dir="/t", save_fn=lambda *a, **k: None,
                               extra_sources=[burp])
    urls = {(s["url"], s["in_scope"]) for s in out["surface"]}
    assert ("https://h.test/api/a", True) in urls        # from CDP
    assert ("https://h.test/api/b", True) in urls        # Burp-only, merged in
    assert ("https://evil.test/x", False) in urls        # out-of-scope kept + tagged
    # endpoint A appears once despite both sources having it
    assert sum(1 for s in out["surface"] if s["url"] == "https://h.test/api/a") == 1


def test_merge_never_fetches_out_of_scope_detail():
    burp = _Source(BURP_ROWS, BURP_DET)
    copilot.observe_once(_Source([], {}), in_scope_fn=_in_scope, origin_apex="h.test",
                         apex_dir="/t", save_fn=lambda *a, **k: None, extra_sources=[burp])
    assert 12 not in burp.detail_calls                   # out-of-scope reqid never fetched


def test_merge_harvests_authcontext_from_any_in_scope_source():
    saved = {}
    burp = _Source(BURP_ROWS, BURP_DET)
    out = copilot.observe_once(_Source([], {}), in_scope_fn=_in_scope, origin_apex="h.test",
                               apex_dir="/t", save_fn=lambda apex_dir, ctx: saved.update(ctx),
                               extra_sources=[burp])
    assert saved.get("cookies", {}).get("sid") == "burp"  # harvested from Burp's in-scope detail
    assert out["authcontext_saved"] == "copilot"
