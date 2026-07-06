from amaterasu.arsenal.registry import load_registry, index_by_name
from amaterasu.arsenal.runner import run_tool


def test_sqlmap_requires_confirmation_in_registry():
    assert index_by_name(load_registry())["sqlmap"].get("requires_confirmation") is True


def test_runner_refuses_sqlmap_without_confirm():
    res = run_tool("sqlmap", "https://h.com", (), confirm=False,
                   scope_check=lambda t, s=None: True, egress="proxy",
                   exec_fn=lambda *a, **k: (0, "", ""))
    assert res.exit_code == 125 and res.ran is False


def test_runner_runs_sqlmap_with_confirm():
    res = run_tool("sqlmap", "https://h.com", (), confirm=True,
                   scope_check=lambda t, s=None: True, egress="proxy",
                   exec_fn=lambda *a, **k: (0, "injectable", ""))
    assert res.ran is True and res.exit_code == 0
