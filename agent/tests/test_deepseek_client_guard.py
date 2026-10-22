"""Regression guard: a non-`slow` test must never be able to build a real,
billable DeepSeek client. See conftest.py's `_no_real_deepseek_client` fixture
docstring for why — the test suite runs dozens of times per session, so an
unguarded leak here is real, repeated money spend, not just a hang/OOM risk."""
import pytest

from amaterasu.agent.deepseek import provider as ds_provider


def test_build_client_is_guarded_in_a_normal_test():
    with pytest.raises(RuntimeError, match="REAL DeepSeek client"):
        ds_provider._build_client()


def test_client_or_build_raises_instead_of_building_real_client():
    p = ds_provider.DeepSeekProvider(["api.t.com"], client=None,
                                     shell_exec=lambda *a, **k: None)
    with pytest.raises(RuntimeError, match="REAL DeepSeek client"):
        p._client_or_build()


def test_an_injected_fake_client_is_unaffected_by_the_guard():
    # The guard only intercepts _build_client() -- a test that already injects
    # its own fake client must keep working exactly as before.
    fake = object()
    p = ds_provider.DeepSeekProvider(["api.t.com"], client=fake,
                                     shell_exec=lambda *a, **k: None)
    assert p._client_or_build() is fake


@pytest.mark.slow
def test_slow_marked_test_is_exempt_from_the_guard():
    # A slow-marked test is excluded from the default run (pytest.ini's
    # `-m "not slow"`), but when explicitly selected it must NOT be blocked by
    # this fixture -- confirm _build_client is the real, unpatched function.
    import inspect
    src = inspect.getsource(ds_provider._build_client)
    assert "OpenAI" in src  # the real implementation, not the guard's raiser
