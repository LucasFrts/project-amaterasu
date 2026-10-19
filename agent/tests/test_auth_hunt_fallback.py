"""Raw / no-crawl authed run: live contexts exist but browser-capture yields 0
endpoints, so the authed hunt used to no-op (hunts:0) despite live sessions +
budget. build_authed_surface now falls back to re-seeding the authed surface from
the already-discovered unauth surface + emits a loud event."""
from amaterasu.agent import auth_hunt


def _no_capture(host, *, contexts):
    return {}


def _no_sweep(apex_dir, *, owner_ctx, other_ctx, scope_gate, send_fn):
    return []


class _E:
    def __init__(self):
        self.ev = []

    def emit(self, t, **k):
        self.ev.append((t, k.get("detail") or {}))


def test_fallback_seeds_authed_surface_when_capture_empty():
    e = _E()
    fallback = [{"url": "https://h.test/api/x", "param": "id", "vuln_class": "idor"}]
    items = auth_hunt.build_authed_surface(
        "h.test", apex_dir="/t", scope_gate=None, send_fn=None, live_ctxs=["userA"],
        capture_fn=_no_capture, sweep_fn=_no_sweep, fallback_surface=fallback, elog=e)
    assert any(it.get("source") == "authed-fallback"
               and it.get("auth_level") == "authed"
               and it.get("url") == "https://h.test/api/x" for it in items)
    assert any(t == "subsystem" and d.get("name") == "authed_surface_fallback"
               for t, d in e.ev)


def test_fallback_not_used_when_capture_has_endpoints():
    def capture_fn(host, *, contexts):
        return {c: {"endpoints": [{"method": "GET", "path": "/api/o/:id",
                                   "url": f"https://{host}/api/o/8"}]} for c in contexts}

    fallback = [{"url": "https://h.test/api/x", "param": "", "vuln_class": "idor"}]
    items = auth_hunt.build_authed_surface(
        "h.test", apex_dir="/t", scope_gate=None, send_fn=None, live_ctxs=["userA"],
        capture_fn=capture_fn, sweep_fn=_no_sweep, fallback_surface=fallback)
    assert items and not any(it.get("source") == "authed-fallback" for it in items)


def test_no_fallback_surface_stays_empty():
    items = auth_hunt.build_authed_surface(
        "h.test", apex_dir="/t", scope_gate=None, send_fn=None, live_ctxs=["userA"],
        capture_fn=_no_capture, sweep_fn=_no_sweep, fallback_surface=None)
    assert items == []  # nothing to seed, no crash
