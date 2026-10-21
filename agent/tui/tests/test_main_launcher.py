from amaterasu.agent.tui import __main__ as M


def test_ensure_running_spawns_when_not_running(tmp_path, monkeypatch):
    apex_dir = tmp_path / "a.com"
    apex_dir.mkdir()
    spawned = []
    M._ensure_running("a.com", apex_dir, spawn_fn=lambda argv: spawned.append(argv),
                      is_running_fn=lambda d: False)
    assert len(spawned) == 1
    assert "a.com" in spawned[0]


def test_ensure_running_does_not_spawn_when_already_running(tmp_path, monkeypatch):
    apex_dir = tmp_path / "a.com"
    apex_dir.mkdir()
    spawned = []
    M._ensure_running("a.com", apex_dir, spawn_fn=lambda argv: spawned.append(argv),
                      is_running_fn=lambda d: True)
    assert spawned == []


def test_main_with_apex_arg_skips_picker(tmp_path, monkeypatch):
    from amaterasu.agent import config
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    (tmp_path / "a.com").mkdir()
    called = {"picker": False}
    monkeypatch.setattr(M, "_run_picker", lambda: called.__setitem__("picker", True) or None)
    monkeypatch.setattr(M, "_ensure_running", lambda *a, **k: None)
    monkeypatch.setattr(M, "CockpitApp", lambda apex: type("A", (), {"run": lambda self: None})())
    rc = M.main(["a.com"])
    assert rc == 0
    assert called["picker"] is False


def test_main_no_arg_uses_picker_then_launches(tmp_path, monkeypatch):
    from amaterasu.agent import config
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    (tmp_path / "a.com").mkdir()
    monkeypatch.setattr(M, "_run_picker", lambda: "a.com")
    ensured = []
    monkeypatch.setattr(M, "_ensure_running", lambda apex, d, **k: ensured.append(apex))
    monkeypatch.setattr(M, "CockpitApp", lambda apex: type("A", (), {"run": lambda self: None})())
    rc = M.main([])
    assert rc == 0
    assert ensured == ["a.com"]


def test_main_no_arg_picker_cancelled_returns_zero(tmp_path, monkeypatch):
    from amaterasu.agent import config
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    monkeypatch.setattr(M, "_run_picker", lambda: None)
    rc = M.main([])
    assert rc == 0
