"""VAmPI adapter registration + the pipeline-gated fetch closure."""
from __future__ import annotations


def test_vampi_registered_and_fields():
    from amaterasu.eval import adapters
    assert "vampi" in adapters.names()
    a = adapters.get("vampi")
    assert a.name == "vampi"
    assert a.spec_path.name == "vampi"
    assert a.scope_file.name == "vampi"
    assert a.default_base.endswith(":5000")


def test_vampi_fetch_zero_solved_on_empty_workdir(tmp_path):
    # no state.json under the workdir => oracle sees no confirmed findings => 0 solved,
    # so the dirty-check passes and a fresh run starts clean. No live target needed.
    from amaterasu.eval import adapters
    a = adapters.get("vampi")
    fetch = a.make_fetch_challenges("http://127.0.0.1:5000", tmp_path)
    challenges = fetch()
    assert challenges, "emits one entry per vuln"
    assert all(not c["solved"] for c in challenges)
