import json
from pathlib import Path

from amaterasu.agent.memory.run_context import RunContext


def test_begin_mints_first_run_id(tmp_path):
    rc = RunContext.begin(tmp_path)
    assert rc.run_id == "run-0001"
    assert rc.run_memory_dir == tmp_path / "run-0001" / "run-memory"
    assert rc.target_memory_dir == tmp_path / "memory"
    assert json.loads((tmp_path / "runs.json").read_text())["counter"] == 1


def test_fresh_begin_increments_but_resume_reuses(tmp_path):
    first = RunContext.begin(tmp_path)                 # run-0001
    second = RunContext.begin(tmp_path)                # run-0002 (fresh)
    assert second.run_id == "run-0002"
    resumed = RunContext.begin(tmp_path, resume=True)  # reuse current
    assert resumed.run_id == "run-0002"


def test_corrupt_runs_json_recovers(tmp_path):
    (tmp_path / "runs.json").write_text("{ not json")
    rc = RunContext.begin(tmp_path)
    assert rc.run_id == "run-0001"   # corrupt marker → treated as no runs yet
