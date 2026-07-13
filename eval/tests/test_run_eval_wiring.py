from pathlib import Path

from amaterasu.eval.run_eval import run_benchmark

SPEC = Path(__file__).resolve().parent.parent / "specs" / "juice-shop.yaml"


def test_run_benchmark_wires_pipeline_oracle_scorecard(tmp_path):
    calls = {"up": 0, "reset": 0, "pipeline": 0}

    def up_fn(): calls["up"] += 1
    def wait_healthy_fn(): pass
    def reset_fn(): calls["reset"] += 1
    def run_pipeline_fn(): calls["pipeline"] += 1

    def fetch_challenges_fn():
        return [{"name": "Login Admin", "solved": True}]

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
