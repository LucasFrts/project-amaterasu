"""FIX G: `up --capture-on NAME` shares the capture body with the `capture` subcommand
(via _do_capture) and captures only after the operator presses Enter."""
from amaterasu.agent import browser as B
from amaterasu.agent import config as _config
from amaterasu.agent import login_config


def _stub_capture_seams(monkeypatch, tmp_path, saved):
    monkeypatch.setattr(_config, "TARGETS_DIR", tmp_path)
    monkeypatch.setattr(login_config, "load", lambda d: None)
    monkeypatch.setattr(B, "_now_fn", lambda: "2026-10-21T00:00:00Z")
    monkeypatch.setattr(B, "_default_cookies_fn", lambda port: [
        {"name": "sid", "value": "abc", "domain": ".x.com"}])
    monkeypatch.setattr(B, "_default_extract_fn", lambda port: [])
    monkeypatch.setattr(B, "cdp_eval", lambda port, expr: [])
    monkeypatch.setattr(B, "save_capture", lambda apex_dir, ctx: saved.append(ctx) or tmp_path)


def test_do_capture_helper_matches_capture_subcommand_behavior(monkeypatch, tmp_path, capsys):
    saved_direct, saved_cli = [], []
    _stub_capture_seams(monkeypatch, tmp_path, saved_direct)
    B._do_capture(tmp_path, "x.com", 9333, "userA", "assisted capture")

    monkeypatch.setattr(B, "save_capture", lambda apex_dir, ctx: saved_cli.append(ctx) or tmp_path)
    assert B.main(["capture", "x.com", "--name", "userA", "--port", "9333",
                   "--note", "assisted capture"]) == 0
    assert saved_direct == saved_cli
    assert saved_cli[0]["cookies"] == {"sid": "abc"}


def test_up_capture_on_waits_for_enter_then_captures(monkeypatch, tmp_path, capsys):
    saved, prompts = [], []
    _stub_capture_seams(monkeypatch, tmp_path, saved)
    monkeypatch.setattr(B, "_HOST_IP_FN", lambda: "198.51.100.1")
    monkeypatch.setattr(B, "_default_browser_ip_fn", lambda apex, apex_dir, pats: "203.0.113.9")
    monkeypatch.setattr(B, "_SPAWN_FN", lambda argv: None)
    monkeypatch.setattr(B, "_wait_for_cdp_ready", lambda port, **kw: True)
    monkeypatch.setattr(B, "_prefill_login", lambda port, apex_dir, explicit: None)

    def fake_input(prompt=""):
        prompts.append(prompt)
        assert saved == [], "must not capture before the operator confirms"
        return ""
    monkeypatch.setattr("builtins.input", fake_input)

    assert B.main(["up", "x.com", "--port", "9333", "--capture-on", "userA"]) == 0
    assert len(prompts) == 1
    assert len(saved) == 1 and saved[0]["name"] == "userA"
