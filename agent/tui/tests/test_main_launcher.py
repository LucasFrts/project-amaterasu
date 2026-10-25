import pytest

from amaterasu.agent.tui import __main__ as M
from amaterasu.agent.tui.home.launch import LaunchPlan


@pytest.fixture(autouse=True)
def _patched_default_spawn(monkeypatch):
    """Autouse for every test in this file: `_default_spawn` is the ONLY
    path to a real detached `subprocess.Popen` reachable from here --
    `main()` passes it into `HomeApp(spawn_fn=...)` by reference, and
    `_FakeHomeApp.run()` calls that `spawn_fn` exactly like the real
    `HomeApp._confirm_card` does. Without this fixture, any test that gives
    `_FakeHomeApp.outcome` a plan fires a REAL detached process
    (`start_new_session=True`, so it outlives pytest) -- previously the only
    thing standing between this suite and that was the dummy argv
    ``('python3', '-m', 'x', 'a.com')`` dying on `ModuleNotFoundError`. A
    test asserting a spawn can request this fixture by name and read the
    list it returns."""
    calls: list[list[str]] = []
    monkeypatch.setattr(M, "_default_spawn", lambda argv: calls.append(list(argv)))
    return calls


class _FakeHomeApp:
    """Stand-in for the real `HomeApp`: no Textual runtime, no TTY. Its
    `run()` simulates whatever the operator did on the real screen by
    reading class-level scripted outcomes, mirroring the real contract
    (`selected_apex`/`launched`, set by `run()`, read after it returns).

    For the `launched` case, `run()` itself calls the injected `spawn_fn`
    with the plan's argv -- exactly as the real `HomeApp._confirm_card`
    does -- so a test can tell whether `main` spawned a SECOND time
    (double-spawn bug) by asserting the `_patched_default_spawn` fixture's
    recorder holds exactly one argv."""

    outcome: tuple[str | None, LaunchPlan | None] = (None, None)
    received_kwargs: dict | None = None

    def __init__(self, **kwargs):
        type(self).received_kwargs = kwargs
        # Indexed, not `.get` with a default: an absent `spawn_fn` injection
        # must raise here rather than be silently tolerated (Finding 8) --
        # `main` is required to inject one on every `HomeApp(...)` it builds.
        self.spawn_fn = kwargs["spawn_fn"]
        self.targets_dir = kwargs.get("targets_dir")
        self.selected_apex = None
        self.launched = None

    def run(self):
        apex, plan = type(self).outcome
        if plan is not None:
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
    (apex_dir / "program.txt").write_text("a.com\n", encoding="utf-8")
    spawned = []
    refusal = M._ensure_running(
        "a.com", apex_dir, targets_dir=tmp_path,
        spawn_fn=lambda argv: spawned.append(argv), is_running_fn=lambda d: False,
    )
    assert refusal is None
    assert len(spawned) == 1
    assert "a.com" in spawned[0]


def test_ensure_running_does_not_spawn_when_already_running(tmp_path, monkeypatch):
    apex_dir = tmp_path / "a.com"
    apex_dir.mkdir()
    spawned = []
    refusal = M._ensure_running(
        "a.com", apex_dir, targets_dir=tmp_path,
        spawn_fn=lambda argv: spawned.append(argv), is_running_fn=lambda d: True,
    )
    assert refusal is None
    assert spawned == []


def test_ensure_running_refuses_apex_with_no_program_txt(tmp_path, monkeypatch):
    """Finding 5, scenario (1): `_ensure_running` used to call
    `picker.launch_argv_for` directly with no gate, so a target directory
    with no `program.txt` (scope unknown) still spawned a real orchestrator.
    It must now route through `home_launch.plan_hunt`'s fail-closed
    preflight and refuse instead."""
    apex_dir = tmp_path / "live.com"
    apex_dir.mkdir()  # no program.txt
    spawned = []
    refusal = M._ensure_running(
        "live.com", apex_dir, targets_dir=tmp_path,
        spawn_fn=lambda argv: spawned.append(argv), is_running_fn=lambda d: False,
    )
    assert spawned == []
    assert refusal is not None
    assert "program.txt" in refusal.refusal


def test_ensure_running_refuses_empty_apex_token(tmp_path, monkeypatch):
    """Finding 5, scenario (2): an empty apex makes
    `config.TARGETS_DIR / ""` equal to `TARGETS_DIR` itself, which
    `.is_dir()` -- so the old bare `is_dir()` guard in `main` never caught
    it, and an orchestrator aimed at the whole targets/ directory with no
    apex would spawn. The fail-closed preflight's safe-token check must
    refuse it instead."""
    spawned = []
    refusal = M._ensure_running(
        "", tmp_path, targets_dir=tmp_path,
        spawn_fn=lambda argv: spawned.append(argv), is_running_fn=lambda d: False,
    )
    assert spawned == []
    assert refusal is not None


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


def test_main_with_apex_arg_refuses_without_program_txt(tmp_path, monkeypatch, capsys,
                                                          _patched_default_spawn):
    """Finding 5, scenario (1), exercised through `main` itself:
    `python3 -m amaterasu.agent.tui live.com` against a target dir with no
    `program.txt` must refuse and return nonzero, never spawn an
    unconfirmed orchestrator against unknown scope."""
    from amaterasu.agent import config
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    (tmp_path / "live.com").mkdir()  # no program.txt
    monkeypatch.setattr(M.runlock, "is_running", lambda d: False)
    rc = M.main(["live.com"])
    assert rc == 1
    assert _patched_default_spawn == []
    assert "program.txt" in capsys.readouterr().out


def test_main_no_arg_runs_home_app_not_picker(tmp_path, monkeypatch, _patched_default_spawn):
    """No-arg `main([])` must construct `HomeApp`, not
    `picker.TargetPickerApp`, with the real `config.TARGETS_DIR` -- and must
    inject `_default_spawn` itself (Finding 8: removing that injection left
    every other test in this file green, because nothing asserted it)."""
    from amaterasu.agent import config
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _FakeHomeApp.outcome = (None, None)
    _FakeHomeApp.received_kwargs = None
    monkeypatch.setattr(M, "HomeApp", _FakeHomeApp)
    rc = M.main([])
    assert rc == 0
    assert _FakeHomeApp.received_kwargs is not None
    assert _FakeHomeApp.received_kwargs.get("targets_dir") == tmp_path
    assert _FakeHomeApp.received_kwargs.get("spawn_fn") is M._default_spawn


def test_main_home_selected_apex_no_plan_attaches_when_still_running(
        tmp_path, monkeypatch, _patched_default_spawn):
    """Home exits with `selected_apex` set and no plan (plain attach --
    `_activate` only takes this path when `is_running_fn` already read True
    at keypress time) -> `main` re-checks `runlock.is_running` itself and
    attaches directly. It must NOT consult `_ensure_running`/`plan_hunt`
    here (Finding 5's resolution of the plan-text/Review-Focus conflict:
    the attach path never spawns)."""
    from amaterasu.agent import config
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    (tmp_path / "a.com").mkdir()
    _FakeHomeApp.outcome = ("a.com", None)
    monkeypatch.setattr(M, "HomeApp", _FakeHomeApp)
    monkeypatch.setattr(M.runlock, "is_running", lambda d: True)
    ensured = []
    monkeypatch.setattr(M, "_ensure_running", lambda apex, d, **k: ensured.append(apex))
    cockpit_cls, cockpit_calls = _cockpit_stub()
    monkeypatch.setattr(M, "CockpitApp", cockpit_cls)
    rc = M.main([])
    assert rc == 0
    assert ensured == []  # never consulted on the plain-attach path
    assert cockpit_calls == ["a.com"]
    assert _patched_default_spawn == []


def test_main_home_selected_apex_no_plan_run_ended_reports_and_returns(
        tmp_path, monkeypatch, capsys, _patched_default_spawn):
    """Finding 2/5: if the run ends between `_activate`'s keypress-time
    check and `main` reading `home_app.selected_apex` back (Textual
    teardown takes real wall-clock time), `main` must not silently relaunch
    a fresh, unconfirmed full hunt. It reports and returns instead."""
    from amaterasu.agent import config
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    (tmp_path / "a.com").mkdir()
    _FakeHomeApp.outcome = ("a.com", None)
    monkeypatch.setattr(M, "HomeApp", _FakeHomeApp)
    monkeypatch.setattr(M.runlock, "is_running", lambda d: False)
    cockpit_cls, cockpit_calls = _cockpit_stub()
    monkeypatch.setattr(M, "CockpitApp", cockpit_cls)
    rc = M.main([])
    assert rc == 0
    assert cockpit_calls == []
    assert _patched_default_spawn == []
    assert "ended" in capsys.readouterr().out


def test_main_home_launched_plan_spawns_once_then_attaches(tmp_path, monkeypatch,
                                                             _patched_default_spawn):
    """Home exits with a `launched` hunt plan -> that plan's argv is
    spawned exactly once (through the `spawn_fn` `main` injected into
    `HomeApp`, not a second time by `main` itself -- a double-spawn bug),
    and `main` then attaches the cockpit for that apex rather than
    returning to a shell prompt."""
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
    # Exactly one spawn, with the plan's own argv -- never a real Popen.
    assert _patched_default_spawn == [list(plan.argv)]


def test_main_home_launched_tool_plan_reports_and_returns_no_cockpit(
        tmp_path, monkeypatch, capsys, _patched_default_spawn):
    """Finding 3: `arsenal/runner.py` (what a `kind="tool"` plan spawns)
    writes no `events.jsonl`, so attaching the cockpit here would render a
    stale or unrelated hunt run instead of the tool that actually launched.
    `main` must report the spawned argv and return to the shell instead of
    constructing `CockpitApp`."""
    from amaterasu.agent import config
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    (tmp_path / "a.com").mkdir()
    plan = LaunchPlan(
        kind="tool",
        argv=("python3", "-m", "amaterasu.arsenal.runner", "run", "httpx",
              "--target", "a.com"),
        summary="s",
    )
    _FakeHomeApp.outcome = ("a.com", plan)
    monkeypatch.setattr(M, "HomeApp", _FakeHomeApp)
    cockpit_cls, cockpit_calls = _cockpit_stub()
    monkeypatch.setattr(M, "CockpitApp", cockpit_cls)

    rc = M.main([])

    assert rc == 0
    assert cockpit_calls == []
    assert _patched_default_spawn == [list(plan.argv)]
    assert "httpx" in capsys.readouterr().out


def test_main_home_launched_phases_plan_attaches_cockpit(tmp_path, monkeypatch,
                                                           _patched_default_spawn):
    """A `kind="phases"` plan is still a real orchestrator run (it writes
    `events.jsonl` same as a full hunt) -- unlike `kind="tool"`, it attaches
    the cockpit."""
    from amaterasu.agent import config
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    (tmp_path / "a.com").mkdir()
    plan = LaunchPlan(kind="phases", argv=("python3", "-m", "x", "a.com", "--phases", "recon"),
                       summary="s")
    _FakeHomeApp.outcome = ("a.com", plan)
    monkeypatch.setattr(M, "HomeApp", _FakeHomeApp)
    cockpit_cls, cockpit_calls = _cockpit_stub()
    monkeypatch.setattr(M, "CockpitApp", cockpit_cls)

    rc = M.main([])

    assert rc == 0
    assert cockpit_calls == ["a.com"]
    assert _patched_default_spawn == [list(plan.argv)]


def test_main_home_cancelled_returns_zero_nothing_spawned(tmp_path, monkeypatch,
                                                            _patched_default_spawn):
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
    assert _patched_default_spawn == []


def test_main_no_arg_picker_cancelled_returns_zero(tmp_path, monkeypatch,
                                                     _patched_default_spawn):
    from amaterasu.agent import config
    monkeypatch.setattr(config, "TARGETS_DIR", tmp_path)
    _FakeHomeApp.outcome = (None, None)
    monkeypatch.setattr(M, "HomeApp", _FakeHomeApp)
    rc = M.main([])
    assert rc == 0
    assert _patched_default_spawn == []
