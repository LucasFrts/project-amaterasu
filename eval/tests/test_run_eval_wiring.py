import pytest
from pathlib import Path

from amaterasu.eval.run_eval import run_benchmark
from amaterasu.eval import run_eval

SPEC = Path(__file__).resolve().parent / "fixtures" / "mini-spec.yaml"


def test_run_benchmark_wires_pipeline_oracle_scorecard(tmp_path):
    calls = {"up": 0, "reset": 0, "pipeline": 0}

    def up_fn(): calls["up"] += 1
    def wait_healthy_fn(): pass
    def reset_fn(): calls["reset"] += 1
    def run_pipeline_fn(): calls["pipeline"] += 1

    # First call (clean-check): unsolved. Second call (grading): solved.
    fetch_challenges_calls = iter([
        [{"name": "Login Admin", "solved": False}],  # clean-check
        [{"name": "Login Admin", "solved": True}],   # grading
    ])
    def fetch_challenges_fn():
        return next(fetch_challenges_calls)

    def read_state_fn():
        return {"suspected": ["sqli"],
                "candidates": [{"vuln_class": "sqli", "endpoint": "/rest/user/login", "poc": "'--"}],
                "confirmed": [{"vuln_class": "sqli", "endpoint": "/rest/user/login"}]}

    def read_events_fn():
        return [{"type": "llm_call", "phase": "hunt",
                 "detail": {"cost_usd": 0.1, "input_tokens": 500, "output_tokens": 100}}]

    def read_report_fn():
        return ""

    ticks = iter([0.0, 5.0])
    sc = run_benchmark(
        spec_path=SPEC, scope_dir=tmp_path / "scope", source_clone=tmp_path / "clone",
        agent_workdir=tmp_path / "wd", out_dir=tmp_path / "results", date="2026-07-13",
        up_fn=up_fn, wait_healthy_fn=wait_healthy_fn, reset_fn=reset_fn,
        run_pipeline_fn=run_pipeline_fn, fetch_challenges_fn=fetch_challenges_fn,
        read_state_fn=read_state_fn, read_events_fn=read_events_fn,
        read_report_fn=read_report_fn, pipeline_sha="deadbeef",
        clock=lambda: next(ticks),
    )
    assert calls == {"up": 1, "reset": 1, "pipeline": 1}
    assert sc["input_tokens"] == 500
    assert sc["wall_seconds"] == 5.0
    # login-admin-sqli detected+exploited+reported => impact
    assert any(e["id"] == "login-admin-sqli" and e["impact"] for e in sc["entries"])
    assert (tmp_path / "results" / "2026-07-13-juice-shop.json").exists()


def test_default_pipeline_resets_stale_workdir(tmp_path, monkeypatch):
    """Each run must start from a clean agent workdir — else state.json resumes and
    events.jsonl appends across runs, contaminating the trace AND the scorecard
    (which is scored over accumulated events). Regression: 4 runs stacked into one
    events.jsonl produced an unreadable/stale 0%."""
    apex = tmp_path / "localhost"
    apex.mkdir(parents=True)
    (apex / "state.json").write_text('{"stale": true}')
    (apex / "events.jsonl").write_text('{"type":"session_start"}\n')
    ran = {}

    def fake_run(*a, **k):
        ran["called"] = True

    monkeypatch.setattr(run_eval.subprocess, "run", fake_run)
    run_eval._default_pipeline_fn(tmp_path / "scope", tmp_path)()
    assert ran["called"]                          # pipeline still spawned
    assert not (apex / "state.json").exists()      # stale state cleared first
    assert not (apex / "events.jsonl").exists()


def test_run_benchmark_fails_on_unclean_reset(tmp_path):
    def noop(): pass
    ticks = iter([0.0, 1.0])
    with pytest.raises(RuntimeError, match="reset unclean"):
        run_benchmark(
            spec_path=SPEC, scope_dir=tmp_path/"s", source_clone=tmp_path/"c",
            agent_workdir=tmp_path/"w", out_dir=tmp_path/"r", date="2026-07-13",
            up_fn=noop, wait_healthy_fn=noop, reset_fn=noop, run_pipeline_fn=noop,
            fetch_challenges_fn=lambda: [{"name": "X", "solved": True}],  # dirty
            read_state_fn=lambda: {}, read_events_fn=lambda: [],
            read_report_fn=lambda: "", pipeline_sha="x", clock=lambda: next(ticks),
        )
