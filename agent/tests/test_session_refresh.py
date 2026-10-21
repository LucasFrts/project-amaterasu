from amaterasu.agent import session as S
from amaterasu.agent import login_config as LC
from amaterasu.agent import session_refresh as SR
from amaterasu.agent import copilot_control as ctl


def test_live_session_is_noop(tmp_path):
    def no_refresh(ctx):
        raise AssertionError("must not refresh")
    outcome = SR.ensure_fresh(tmp_path, {"name": "u"}, probe_fn=lambda ctx: True,
                              refresh_fn=no_refresh)
    assert outcome == "live"
    assert ctl.read_control(tmp_path)["holder"] == "operator"  # untouched


def test_stale_cookie_self_heals(tmp_path):
    calls = []
    probes = iter([False, True])
    outcome = SR.ensure_fresh(tmp_path, {"name": "u"},
                              probe_fn=lambda ctx: next(probes),
                              refresh_fn=lambda ctx: calls.append(ctx))
    assert outcome == "refreshed"
    assert len(calls) == 1
    assert ctl.read_control(tmp_path)["holder"] == "operator"  # no human needed


def test_reprobe_uses_refreshed_ctx_not_stale_one(tmp_path):
    seen = []
    probes = iter([False, True])

    def probe(ctx):
        seen.append(ctx["cookies"]["cf"])
        return next(probes)
    outcome = SR.ensure_fresh(tmp_path, {"name": "u", "cookies": {"cf": "OLD"}},
                              probe_fn=probe,
                              refresh_fn=lambda ctx: {**ctx, "cookies": {"cf": "NEW"}})
    assert outcome == "refreshed"
    assert seen == ["OLD", "NEW"]


def test_token_dead_sets_operator_hold_and_emits_human_needed(tmp_path):
    events = []

    class _Elog:
        def emit(self, type, *, phase=None, detail=None, **kw):
            events.append((type, detail))
            return "e0"
    ctl.set_holder(tmp_path, "agent")  # simulate the agent already driving
    outcome = SR.ensure_fresh(tmp_path, {"name": "u"},
                              probe_fn=lambda ctx: False, refresh_fn=lambda ctx: None,
                              elog=_Elog())
    assert outcome == "human_needed"
    assert ctl.read_control(tmp_path)["holder"] == "operator"
    kinds = [t for t, _ in events]
    assert "human_needed" in kinds
    detail = dict(events[kinds.index("human_needed")][1])
    assert detail["severity"] == "critical" and detail["reason"] == "token_dead"


def test_refresh_navigates_to_login_url_and_rewrites_session(tmp_path):
    LC.save(tmp_path, {"login_url": "https://t.com/login"})
    ctx = {"name": "userA", "origin_apex": "t.com",
           "cookies": {"session": "keep", "cf_clearance": "OLD"}, "headers": {}}
    S.save(tmp_path, ctx)
    navigated = []

    def nav(url, apex, apex_dir):
        navigated.append(url)
        return [{"name": "cf_clearance", "value": "FRESHVALUE", "domain": ".t.com"}]
    refresh = SR.build_refresh_fn("t.com", tmp_path, navigate_fn=nav)
    new_ctx = refresh(ctx)
    assert navigated == ["https://t.com/login"]
    assert new_ctx["cookies"] == {"session": "keep", "cf_clearance": "FRESHVALUE"}
    assert S.load(tmp_path, "userA")["cookies"]["cf_clearance"] == "FRESHVALUE"


def test_refresh_target_prefers_login_json_probe_url(tmp_path):
    LC.save(tmp_path, {"login_url": "https://t.com/login", "probe_url": "https://t.com/app"})
    assert SR.refresh_target(tmp_path, {"origin_apex": "t.com"}) == "https://t.com/app"


def test_refresh_target_falls_back_to_origin_without_login_json(tmp_path):
    assert SR.refresh_target(tmp_path, {"origin_apex": "t.com"}) == "https://t.com/"


def test_probe_fn_uses_login_json_probe_url(tmp_path):
    LC.save(tmp_path, {"probe_url": "https://t.com/app"})
    urls = []

    def runner(url, headers):
        urls.append(url)
        return 200, "no body marker"
    probe = SR.build_probe_fn(runner_fn=runner, apex_dir=tmp_path)
    probe({"name": "u", "origin_apex": "t.com", "live_marker": "marker"})
    assert urls == ["https://t.com/app"]
