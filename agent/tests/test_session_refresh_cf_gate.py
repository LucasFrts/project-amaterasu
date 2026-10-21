"""FIX F: AMATERASU_SESSION_REFRESH_HEADLESS gates the headless self-heal; a disabled
gate escalates straight to human_needed with a distinct reason. Default '1' keeps
today's behavior."""
from amaterasu.agent import session_refresh as SR

KNOB = "AMATERASU_SESSION_REFRESH_HEADLESS"


class _Elog:
    def __init__(self):
        self.events = []

    def emit(self, name, phase=None, detail=None):
        self.events.append((name, detail))


def test_build_refresh_fn_skips_headless_when_env_disabled(monkeypatch, tmp_path):
    monkeypatch.setenv(KNOB, "0")

    def nav(url, apex, apex_dir):
        raise AssertionError("headless navigation must not be attempted")
    refresh = SR.build_refresh_fn("t.com", tmp_path, navigate_fn=nav)
    ctx = {"name": "u", "cookies": {"cf": "OLD"}, "origin_apex": "t.com"}
    assert refresh(ctx) == ctx


def test_build_refresh_fn_runs_headless_when_env_enabled_or_unset(monkeypatch, tmp_path):
    seen = []

    def nav(url, apex, apex_dir):
        seen.append(url)
        return [{"name": "sid", "value": "FRESH", "domain": ".t.com"}]

    for setting in (None, "1"):
        seen.clear()
        if setting is None:
            monkeypatch.delenv(KNOB, raising=False)
        else:
            monkeypatch.setenv(KNOB, setting)
        refresh = SR.build_refresh_fn("t.com", tmp_path, navigate_fn=nav)
        out = refresh({"name": "u", "cookies": {"cf": "OLD"}, "origin_apex": "t.com"})
        assert seen, f"headless refresh should run (env={setting!r})"
        assert out["cookies"]["sid"] == "FRESH" and out["cookies"]["cf"] == "OLD"


def test_ensure_fresh_emits_cf_disabled_reason(monkeypatch, tmp_path):
    monkeypatch.setenv(KNOB, "0")
    def nav(url, apex, apex_dir):
        raise AssertionError("headless navigation must not be attempted")
    refresh = SR.build_refresh_fn("t.com", tmp_path, navigate_fn=nav)
    elog = _Elog()
    outcome = SR.ensure_fresh(tmp_path, {"name": "u", "origin_apex": "t.com"},
                              probe_fn=lambda ctx: False, refresh_fn=refresh, elog=elog)
    assert outcome == "human_needed"
    (name, detail), = [e for e in elog.events if e[0] == "human_needed"]
    assert detail["reason"] == "cf_headless_refresh_disabled"


def test_ensure_fresh_reason_is_token_dead_when_refresh_attempted_and_failed(monkeypatch, tmp_path):
    monkeypatch.delenv(KNOB, raising=False)
    elog = _Elog()
    outcome = SR.ensure_fresh(tmp_path, {"name": "u"}, probe_fn=lambda ctx: False,
                              refresh_fn=lambda ctx: ctx, elog=elog)
    assert outcome == "human_needed"
    (name, detail), = [e for e in elog.events if e[0] == "human_needed"]
    assert detail["reason"] == "token_dead"
