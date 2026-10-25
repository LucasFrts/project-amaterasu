from amaterasu.agent.tui import __main__ as M
from amaterasu.agent.tui.home.launch import LaunchPlan


class _FakeHomeApp:
    """Stand-in for the real `HomeApp`: no Textual runtime, no TTY. Its
    `run()` simulates whatever the operator did on the real screen by
    reading class-level scripted outcomes, mirroring the real contract
    (`selected_apex`/`launched`, set by `run()`, read after it returns).

    For the `launched` case, `run()` itself calls the injected `spawn_fn`
    with the plan's argv -- exactly as the real `HomeApp._confirm_card`
    does -- so a test can tell whether `main` spawned a SECOND time
    (double-spawn bug) by asserting `spawned` holds exactly one argv."""

    outcome: tuple[str | None, LaunchPlan | None] = (None, None)
    received_kwargs: dict | None = None

    def __init__(self, **kwargs):
        type(self).received_kwargs = kwargs
        self.spawn_fn = kwargs.get("spawn_fn")
        self.targets_dir = kwargs.get("targets_dir")
        self.selected_apex = None
        self.launched = None

    def run(self):
        apex, plan = type(self).outcome
        if plan is not None and self.spawn_fn is not None:
            self.spawn_fn(list(plan.argv))
        self.selected_apex = apex
        self.launched = plan


def _cockpit_stub():
    calls = []

    class _A:
        def __init__(self, apex):
            calls.append(apex)

        def run(self):
            pass

    return _A, calls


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
    constructed = {"home": False}
    monkeypatch.setattr(M, "HomeApp", lambda **k: constructed.__setitem__("home", True))
    monkeypatch.setattr(M, "_ensure_running", lambda *a, **k: None)
    monkeypatch.setattr(M, "CockpitApp", lambda apex: type("A", (), {"run": lambda self: None})())
    rc = M.main(["a.com"])
    assert rc == 0
    assert constructed["home"] is False


def test_main_no_arg_runs_home_app_not_picker(tmp_path, monkeypatch):
    """No-arg `main([])` must construct `HomeApp`, not
    `picker.TargetPickerApp`, with the real `config.TARGETS_DIR`."""
    from amaterasu.agent import config
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _FakeHomeApp.outcome = (None, None)
    _FakeHomeApp.received_kwargs = None
    monkeypatch.setattr(M, "HomeApp", _FakeHomeApp)
    rc = M.main([])
    assert rc == 0
    assert _FakeHomeApp.received_kwargs is not None
    assert _FakeHomeApp.received_kwargs.get("targets_dir") == tmp_path


def test_main_home_selected_apex_no_plan_attaches_via_ensure_running(tmp_path, monkeypatch):
    """Home exits with `selected_apex` set and no plan -> `main` attaches:
    `_ensure_running` is consulted and `CockpitApp` is constructed for that
    apex."""
    from amaterasu.agent import config
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    (tmp_path / "a.com").mkdir()
    _FakeHomeApp.outcome = ("a.com", None)
    monkeypatch.setattr(M, "HomeApp", _FakeHomeApp)
    ensured = []
    monkeypatch.setattr(M, "_ensure_running", lambda apex, d, **k: ensured.append(apex))
    cockpit_cls, cockpit_calls = _cockpit_stub()
    monkeypatch.setattr(M, "CockpitApp", cockpit_cls)
    rc = M.main([])
    assert rc == 0
    assert ensured == ["a.com"]
    assert cockpit_calls == ["a.com"]


def test_main_home_launched_plan_spawns_once_then_attaches(tmp_path, monkeypatch):
    """Home exits with a `launched` plan -> that plan's argv is spawned
    exactly once (through the `spawn_fn` `main` injected into `HomeApp`,
    not a second time by `main` itself -- a double-spawn bug), and `main`
    then attaches the cockpit for that apex rather than returning to a
    shell prompt."""
    from amaterasu.agent import config
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    (tmp_path / "a.com").mkdir()
    plan = LaunchPlan(kind="hunt", argv=("python3", "-m", "x", "a.com"), summary="s")
    _FakeHomeApp.outcome = ("a.com", plan)
    monkeypatch.setattr(M, "HomeApp", _FakeHomeApp)
    ensured = []
    monkeypatch.setattr(M, "_ensure_running", lambda apex, d, **k: ensured.append(apex))
    cockpit_cls, cockpit_calls = _cockpit_stub()
    monkeypatch.setattr(M, "CockpitApp", cockpit_cls)

    rc = M.main([])

    assert rc == 0
    # Not consulted again: Home already spawned it via the injected spawn_fn.
    assert ensured == []
    assert cockpit_calls == ["a.com"]


def test_main_home_cancelled_returns_zero_nothing_spawned(tmp_path, monkeypatch):
    """Home exits with neither `selected_apex` nor `launched` (cancel) ->
    return code 0, nothing spawned, no cockpit."""
    from amaterasu.agent import config
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _FakeHomeApp.outcome = (None, None)
    monkeypatch.setattr(M, "HomeApp", _FakeHomeApp)
    cockpit_cls, cockpit_calls = _cockpit_stub()
    monkeypatch.setattr(M, "CockpitApp", cockpit_cls)
    rc = M.main([])
    assert rc == 0
    assert cockpit_calls == []


def test_main_no_arg_picker_cancelled_returns_zero(tmp_path, monkeypatch):
    from amaterasu.agent import config
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _FakeHomeApp.outcome = (None, None)
    monkeypatch.setattr(M, "HomeApp", _FakeHomeApp)
    rc = M.main([])
    assert rc == 0
