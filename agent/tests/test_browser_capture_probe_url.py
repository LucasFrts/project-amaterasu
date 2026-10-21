"""FIX E (root cause): capture carries login.json probe_url/credential_label into
session.json, scope-gated against origin_apex, so `session doctor` probes the real
authed endpoint instead of the apex homepage."""
from amaterasu.agent import browser as B
from amaterasu.agent import config as _config
from amaterasu.agent import login_config
from amaterasu.agent import session as S


def test_capture_session_merges_probe_url_from_login_cfg():
    ctx = B.capture_session([], name="userA", origin_apex="x.com", cdp_cookies=[],
                            login_cfg={"probe_url": "https://x.com/api/v1/me",
                                       "credential_label": "userA"})
    assert ctx["probe_url"] == "https://x.com/api/v1/me"
    assert ctx["credential_label"] == "userA"


def test_capture_session_omits_probe_url_when_login_cfg_absent():
    ctx = B.capture_session([], name="userA", origin_apex="x.com", cdp_cookies=[],
                            login_cfg=None)
    assert "probe_url" not in ctx
    assert "credential_label" not in ctx


def test_capture_session_omits_probe_url_when_login_cfg_has_empty_value():
    cfg = login_config.normalize({})   # every key present as "" (what load() yields)
    ctx = B.capture_session([], name="userA", origin_apex="x.com", cdp_cookies=[],
                            login_cfg=cfg)
    assert "probe_url" not in ctx
    assert "credential_label" not in ctx


def test_capture_session_drops_out_of_scope_probe_url():
    ctx = B.capture_session([], name="userA", origin_apex="x.com", cdp_cookies=[],
                            login_cfg={"probe_url": "https://evil.example/collect"})
    assert "probe_url" not in ctx


def test_main_capture_handler_passes_login_cfg_to_capture_session(monkeypatch, tmp_path):
    monkeypatch.setattr(_config, "TARGETS_DIR", tmp_path)
    monkeypatch.setattr(login_config, "load", lambda d: {
        **login_config.normalize({}), "probe_url": "https://x.com/api/v1/me",
        "credential_label": "userA"})
    monkeypatch.setattr(B, "_default_cookies_fn", lambda port: [])
    monkeypatch.setattr(B, "_default_extract_fn", lambda port: [])
    monkeypatch.setattr(B, "cdp_eval", lambda port, expr: [])
    saved = []
    monkeypatch.setattr(B, "save_capture", lambda apex_dir, ctx: saved.append(ctx) or tmp_path)

    assert B.main(["capture", "x.com", "--name", "userA", "--port", "9333"]) == 0
    assert saved[0]["probe_url"] == "https://x.com/api/v1/me"
    assert saved[0]["credential_label"] == "userA"


def test_session_probe_url_uses_merged_value_end_to_end():
    ctx = B.capture_session([], name="userA", origin_apex="x.com", cdp_cookies=[],
                            login_cfg={"probe_url": "https://x.com/api/v1/me"})
    assert S.probe_url(ctx) == "https://x.com/api/v1/me"   # not the apex homepage
