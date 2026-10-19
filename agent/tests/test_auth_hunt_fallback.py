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


def test_authed_fallback_items_reconstructs_from_probe_memory():
    """A no-crawl run leaves state['surface'] empty, but probe_memory holds the
    endpoints the unauth hunt actually touched. The authed fallback must source
    from both so a surfaceless host:port target still gets an authed worklist."""
    surface = [{"url": "https://h/api/a", "param": "id", "vuln_class": "idor"}]
    probe_memory = [
        {"url": "https://h/rest/admin/cfg", "param": "", "vuln_class": "auth-bypass",
         "observed": "200 full config"},
        {"url": "https://h/rest/admin/cfg", "param": "", "vuln_class": "", "observed": ""},  # dup/empty
        {"url": "", "param": "", "vuln_class": "x", "observed": ""},                          # no url
    ]
    items = auth_hunt.authed_fallback_items(surface, probe_memory)
    urls = {it["url"] for it in items}
    assert "https://h/api/a" in urls          # surface item kept
    assert "https://h/rest/admin/cfg" in urls  # reconstructed from probe_memory
    assert sum(1 for it in items if it["url"] == "https://h/rest/admin/cfg") == 1  # deduped
    assert all(it.get("url") for it in items)  # empty-url row dropped


def test_build_authed_surface_emits_event_when_both_empty_with_live_ctxs():
    """The silent 0-hunt case: live contexts + budget but capture AND fallback both
    empty. Must emit authed_surface_fallback{reason:empty_surface} so a 0-authed-hunt
    run can't read as a clean authed pass (the Elastic hunts:0-with-2-live-contexts bug)."""
    e = _E()
    items = auth_hunt.build_authed_surface(
        "h.test", apex_dir="/t", scope_gate=None, send_fn=None, live_ctxs=["a", "b"],
        capture_fn=_no_capture, sweep_fn=_no_sweep, fallback_surface=[], elog=e)
    assert items == []
    assert any(t == "subsystem" and d.get("name") == "authed_surface_fallback"
               and d.get("reason") == "empty_surface" and d.get("seeded") == 0
               and d.get("contexts") == 2 for t, d in e.ev)
