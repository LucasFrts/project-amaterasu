import pytest

from amaterasu.eval.blackbox import assert_blackbox, BlackBoxViolation


def test_passes_when_source_outside_agent_paths(tmp_path):
    workdir = tmp_path / "targets" / "localhost"
    scope = tmp_path / "scope"
    source = tmp_path / "clone" / "juice-shop"
    for p in (workdir, scope, source):
        p.mkdir(parents=True)
    assert_blackbox(agent_workdir=workdir, scope_dir=scope, source_clone=source)


def test_raises_when_source_inside_workdir(tmp_path):
    workdir = tmp_path / "targets" / "localhost"
    source = workdir / "juice-shop"
    scope = tmp_path / "scope"
    for p in (source, scope):
        p.mkdir(parents=True)
    with pytest.raises(BlackBoxViolation):
        assert_blackbox(agent_workdir=workdir, scope_dir=scope, source_clone=source)


def test_raises_when_source_inside_scope(tmp_path):
    workdir = tmp_path / "wd"
    scope = tmp_path / "scope"
    source = scope / "juice-shop"
    for p in (workdir, source):
        p.mkdir(parents=True)
    with pytest.raises(BlackBoxViolation):
        assert_blackbox(agent_workdir=workdir, scope_dir=scope, source_clone=source)
