"""Task 1: BenchmarkAdapter registry — juice-shop is adapter #1, stays green."""
from __future__ import annotations


def test_cli_choices_match_registry():
    from amaterasu.eval import adapters
    from amaterasu.eval.run_eval import _build_argparser
    p = _build_argparser()
    target_action = next(a for a in p._actions if a.dest == "target")
    assert set(target_action.choices) == set(adapters.names())
    assert "juice-shop" in adapters.names()


def test_juice_shop_adapter_fields():
    from amaterasu.eval import adapters
    a = adapters.get("juice-shop")
    assert a.name == "juice-shop"
    assert a.spec_path.name == "juice-shop"
    assert "localhost" in a.default_base or a.default_base.startswith("http://127.0.0.1")
    # the containment guard needs a scope_dir and a source_clone path
    assert a.scope_file.name == "juice-shop"
    assert a.source_clone.name == "juice-shop"


def test_adapter_base_threads_to_compose_env():
    from amaterasu.eval.run_eval import _compose_env
    env = _compose_env("http://127.0.0.1:3007")
    assert env["JUICE_SHOP_PORT"] == "3007"


def test_make_fetch_challenges_is_callable():
    from amaterasu.eval import adapters
    a = adapters.get("juice-shop")
    fetch = a.make_fetch_challenges("http://localhost:3000", a.source_clone)
    assert callable(fetch)


def test_samples_during_run_flag():
    # Review finding 1: the periodic sampler fires fetch_challenges_fn every 30s.
    # juice-shop's is a cheap read-only API GET (sample OK); the behavioral oracles
    # MUTATE the target, so they must NOT be sampled mid-run (final fetch only).
    from amaterasu.eval import adapters
    assert adapters.get("juice-shop").samples_during_run is True
    assert adapters.get("vampi").samples_during_run is False
    assert adapters.get("vulhub-cve-2021-41773").samples_during_run is False


def test_target_base_defaults_to_adapter():
    # Review finding 3: with no --target-base, base must come from the chosen adapter,
    # not a hardcoded :3000 (which would run VAmPI/Vulhub against the wrong port).
    from amaterasu.eval.run_eval import _build_argparser
    p = _build_argparser()
    tb = next(a for a in p._actions if a.dest == "target_base")
    assert tb.default is None
