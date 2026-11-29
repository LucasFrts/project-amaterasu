"""The eval target's port is configurable, not hardcoded to 3000.

`http://localhost:3000` was hardcoded in three places (the compose port publish,
the orchestrator's `--target-base`, and the harness's own health/challenge
fetches), so the benchmark could only run on a machine where :3000 was free. It
is a loopback dev port like any other -- on the operator's own box it was taken
by an unrelated app, which made the benchmark unrunnable AND made a careless run
point the whole pipeline at that app instead of Juice Shop.

One `--target-base` now feeds every consumer. It stays loopback-only
(`assert_loopback_base`): a non-loopback base would send credentialed
registrations from the bare host IP at a real target.
"""
import pytest

from amaterasu.eval import run_eval


def test_target_base_defaults_to_adapter_base():
    # The raw CLI default is now None (sentinel for "use the chosen adapter's base");
    # main() resolves `args.target_base or adapter.default_base`. For juice-shop that
    # keeps the effective default at :3000 — but VAmPI/Vulhub no longer silently run
    # against :3000 (review finding 3).
    from amaterasu.eval import adapters
    args = run_eval._build_argparser().parse_args(["juice-shop"])
    assert args.target_base is None
    assert adapters.get("juice-shop").default_base == "http://localhost:3000"


def test_target_base_is_overridable():
    args = run_eval._build_argparser().parse_args(
        ["juice-shop", "--target-base", "http://127.0.0.1:3003"])
    assert args.target_base == "http://127.0.0.1:3003"


def _capture_argv(monkeypatch, tmp_path, **kw):
    """Run _default_pipeline_fn's closure with the side effects stubbed out, and
    return the orchestrator argv it would have executed."""
    captured = {}
    monkeypatch.setattr(run_eval, "_reset_agent_workdir", lambda *a, **k: None)
    monkeypatch.setattr(run_eval, "_seed_auth_contexts", lambda *a, **k: [])
    monkeypatch.setattr(run_eval.subprocess, "run",
                        lambda argv, **k: captured.setdefault("argv", argv))
    run_eval._default_pipeline_fn(tmp_path / "scope", tmp_path, **kw)()
    return captured["argv"]


def test_pipeline_argv_carries_the_chosen_base(monkeypatch, tmp_path):
    """The orchestrator must be told the same origin the harness polls, or the run
    scores a target the pipeline never touched."""
    argv = _capture_argv(monkeypatch, tmp_path, target_base="http://127.0.0.1:3003")
    assert argv[argv.index("--target-base") + 1] == "http://127.0.0.1:3003"


def test_pipeline_argv_default_base_unchanged(monkeypatch, tmp_path):
    argv = _capture_argv(monkeypatch, tmp_path)
    assert argv[argv.index("--target-base") + 1] == "http://localhost:3000"


def test_auth_contexts_are_seeded_against_the_chosen_base(monkeypatch, tmp_path):
    """The eval users must be registered on the same Juice Shop the run attacks;
    seeding them on :3000 while the pipeline hunts :3003 yields an auth_hunt with
    no live sessions."""
    seen = {}
    monkeypatch.setattr(run_eval, "_reset_agent_workdir", lambda *a, **k: None)
    monkeypatch.setattr(run_eval, "_seed_auth_contexts",
                        lambda wd, base=None: seen.setdefault("base", base) or [])
    monkeypatch.setattr(run_eval.subprocess, "run", lambda argv, **k: None)
    run_eval._default_pipeline_fn(tmp_path / "scope", tmp_path,
                                  target_base="http://127.0.0.1:3003")()
    assert seen["base"] == "http://127.0.0.1:3003"


@pytest.mark.parametrize("base,port", [
    ("http://localhost:3000", "3000"),
    ("http://127.0.0.1:3003", "3003"),
    ("http://localhost", "3000"),        # no explicit port -> compose default
])
def test_compose_port_env_is_derived_from_the_base(base, port):
    """docker-compose publishes ${JUICE_SHOP_PORT}; the harness derives it from the
    same base, so the container and the poller can never disagree."""
    assert run_eval._compose_env(base)["JUICE_SHOP_PORT"] == port


def test_compose_publishes_the_env_port_not_a_literal():
    from pathlib import Path
    compose = (Path(run_eval.__file__).parent / "targets" / "docker-compose.yml").read_text()
    assert "JUICE_SHOP_PORT" in compose
    assert '"127.0.0.1:3000:3000"' not in compose


def test_non_loopback_base_is_refused():
    with pytest.raises(ValueError):
        run_eval._validated_base("http://juice-shop.example.com:3000")


def test_loopback_bases_are_accepted():
    for b in ("http://localhost:3003", "http://127.0.0.1:3000"):
        assert run_eval._validated_base(b) == b
