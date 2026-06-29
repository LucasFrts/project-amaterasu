import importlib.util
import json
from pathlib import Path

_DEP = Path(__file__).resolve().parent.parent.parent / "dependencies"


def _load(mod):
    spec = importlib.util.spec_from_file_location(mod, _DEP / f"{mod}.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_diff_responses_flags_significant_change():
    rd = _load("response_differ")
    base = {"status": 200, "body": "hello world " * 20, "elapsed_ms": 100.0}
    var = {"status": 500, "body": "error", "elapsed_ms": 120.0}
    d = rd.diff_responses(base, var)
    assert d["status_changed"] is True
    assert d["significant"] is True


def test_diff_responses_ignores_noise():
    rd = _load("response_differ")
    base = {"status": 200, "body": "hello world", "elapsed_ms": 100.0}
    var = {"status": 200, "body": "hello world", "elapsed_ms": 103.0}
    d = rd.diff_responses(base, var)
    assert d["significant"] is False
    assert d["similarity"] == 1.0
