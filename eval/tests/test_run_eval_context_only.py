"""Context eval (`--only <classes>`): focus the hunt on chosen vuln classes AND
score only their challenges. Saves DeepSeek by not hunting the other flows."""
import pytest

from amaterasu.eval import run_eval


def test_only_arg_parses():
    args = run_eval._build_argparser().parse_args(["juice-shop", "--only", "xss"])
    assert args.only == "xss"
    args2 = run_eval._build_argparser().parse_args(["juice-shop"])
    assert args2.only is None


def _capture_argv(monkeypatch, tmp_path, **kw):
    captured = {}
    monkeypatch.setattr(run_eval, "_reset_agent_workdir", lambda *a, **k: None)
    monkeypatch.setattr(run_eval, "_seed_auth_contexts", lambda *a, **k: [])
    monkeypatch.setattr(run_eval.subprocess, "run",
                        lambda argv, **k: captured.setdefault("argv", argv))
    run_eval._default_pipeline_fn(tmp_path / "scope", tmp_path, **kw)()
    return captured["argv"]


def test_pipeline_argv_carries_classes_when_focused(monkeypatch, tmp_path):
    argv = _capture_argv(monkeypatch, tmp_path, classes="xss,broken-access-control")
    assert argv[argv.index("--classes") + 1] == "xss,broken-access-control"


def test_pipeline_argv_omits_classes_by_default(monkeypatch, tmp_path):
    argv = _capture_argv(monkeypatch, tmp_path)
    assert "--classes" not in argv


class _StopAfterScore(Exception):
    pass


def _run_benchmark_capturing_manifest(monkeypatch, class_focus):
    """Drive run_benchmark far enough to capture the manifest handed to score_run,
    then bail — everything before scoring is stubbed to no-ops."""
    seen = {}
    mixed = [
        {"id": "dom-xss", "vuln_class": "xss", "expected_phase": "hunt", "challenge_key": "DOM XSS"},
        {"id": "admin-section", "vuln_class": "broken-access-control",
         "expected_phase": "hunt", "challenge_key": "Admin Section"},
        {"id": "sqli", "vuln_class": "injection", "expected_phase": "hunt", "challenge_key": "SQLi"},
    ]
    monkeypatch.setattr(run_eval, "load_manifest", lambda p: list(mixed))
    monkeypatch.setattr(run_eval, "assert_blackbox", lambda **k: None)

    def _score(manifest, *a, **k):
        seen["manifest"] = manifest
        raise _StopAfterScore
    monkeypatch.setattr(run_eval, "score_run", _score)

    with pytest.raises(_StopAfterScore):
        run_eval.run_benchmark(
            target="juice-shop",
            spec_path="unused", scope_dir="s", source_clone="sc", agent_workdir="w",
            out_dir="o", date="2026-11-25",
            up_fn=lambda: None, wait_healthy_fn=lambda: None, reset_fn=lambda: None,
            run_pipeline_fn=lambda: None,
            fetch_challenges_fn=lambda: [], read_state_fn=lambda: {},
            read_events_fn=lambda: [{"llm": True}], read_report_fn=lambda: "",
            pipeline_sha="x", class_focus=class_focus)
    return seen.get("manifest")


def test_manifest_filtered_to_focus(monkeypatch):
    from amaterasu.agent.class_focus import parse_focus
    m = _run_benchmark_capturing_manifest(monkeypatch, parse_focus("xss"))
    ids = {e["id"] for e in m}
    assert ids == {"dom-xss"}                 # only the xss-family challenge scored


def test_manifest_filter_category_covers_members(monkeypatch):
    from amaterasu.agent.class_focus import parse_focus
    m = _run_benchmark_capturing_manifest(monkeypatch, parse_focus("broken-access-control,injection"))
    ids = {e["id"] for e in m}
    assert ids == {"admin-section", "sqli"}   # access + injection; xss excluded


def test_no_focus_scores_full_manifest(monkeypatch):
    m = _run_benchmark_capturing_manifest(monkeypatch, None)
    assert len(m) == 3                        # unfiltered


def test_pipeline_argv_prunes_phases_under_focus(monkeypatch, tmp_path):
    # under --only xss, the orchestrator argv must drop the class-irrelevant LLM
    # phases (auth_hunt/cve_analyst/explore_bot) — the real budget saving.
    argv = _capture_argv(monkeypatch, tmp_path, classes="xss")
    phases = argv[argv.index("--phases") + 1].split(",")
    assert "hunt" in phases and "validate" in phases and "battery" in phases
    assert "auth_hunt" not in phases
    assert "cve_analyst" not in phases
    assert "explore_bot" not in phases


def test_pipeline_argv_keeps_authhunt_for_access_focus(monkeypatch, tmp_path):
    argv = _capture_argv(monkeypatch, tmp_path, classes="broken-access-control")
    phases = argv[argv.index("--phases") + 1].split(",")
    assert "auth_hunt" in phases          # access family warrants the authz phase
    assert "cve_analyst" not in phases


def test_pipeline_argv_full_phases_without_focus(monkeypatch, tmp_path):
    from amaterasu.agent import config
    argv = _capture_argv(monkeypatch, tmp_path)
    phases = argv[argv.index("--phases") + 1].split(",")
    assert phases == list(config.PHASES)   # unfocused -> canonical full list


def test_pipeline_argv_carries_max_hunts(monkeypatch, tmp_path):
    argv = _capture_argv(monkeypatch, tmp_path, classes="injection", max_hunts=12)
    assert argv[argv.index("--max-hunts") + 1] == "12"


def test_pipeline_argv_omits_max_hunts_by_default(monkeypatch, tmp_path):
    argv = _capture_argv(monkeypatch, tmp_path)
    assert "--max-hunts" not in argv


def test_max_hunts_arg_parses():
    args = run_eval._build_argparser().parse_args(["juice-shop", "--max-hunts", "15"])
    assert args.max_hunts == 15
