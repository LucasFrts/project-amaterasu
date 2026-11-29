"""Localized resume: a re-eval must be able to REUSE a prior run's mapped attack
surface (recon/crawl/battery output persisted in state.json) and start from a chosen
phase, instead of wiping and re-mapping everything. This is the token-saver — the
2026-11-29 eval hung AFTER mapping 273 surface items + 24 dom-sink candidates, all
persisted; re-running from scratch would re-spend DeepSeek on recon/triage for no new
information."""
import json

import pytest

from amaterasu.eval import run_eval
from amaterasu.agent import config


def _capture_argv(monkeypatch, tmp_path, **kw):
    """Run _default_pipeline_fn's closure with side effects stubbed; return the
    orchestrator argv it would exec, plus which reset path it took."""
    captured = {}
    monkeypatch.setattr(run_eval, "_reset_agent_workdir",
                        lambda *a, **k: captured.setdefault("reset", "full"))
    monkeypatch.setattr(run_eval, "_reset_for_resume",
                        lambda *a, **k: captured.setdefault("reset", "resume"))
    monkeypatch.setattr(run_eval, "_seed_auth_contexts", lambda *a, **k: [])
    monkeypatch.setattr(run_eval.subprocess, "run",
                        lambda argv, **k: captured.setdefault("argv", argv))
    run_eval._default_pipeline_fn(tmp_path / "scope", tmp_path, **kw)()
    return captured


def _phases_of(argv):
    return argv[argv.index("--phases") + 1].split(",")


def test_default_run_wipes_and_runs_full_pipeline(monkeypatch, tmp_path):
    cap = _capture_argv(monkeypatch, tmp_path)
    assert cap["reset"] == "full"
    assert _phases_of(cap["argv"])[0] == config.PHASES[0]   # starts at recon


def test_resume_uses_surface_preserving_reset(monkeypatch, tmp_path):
    cap = _capture_argv(monkeypatch, tmp_path, resume=True)
    assert cap["reset"] == "resume"   # NOT the full rmtree wipe


def test_from_phase_slices_pipeline_to_chosen_phase(monkeypatch, tmp_path):
    cap = _capture_argv(monkeypatch, tmp_path, resume=True, from_phase="hunt")
    phases = _phases_of(cap["argv"])
    assert phases[0] == "hunt"
    assert "recon" not in phases and "fingerprint" not in phases
    assert phases[-1] == "report"   # continues through the tail


def test_from_phase_honors_focus_pruning_and_rejects_dropped_phase(monkeypatch, tmp_path):
    # xss focus prunes cve_analyst; resuming FROM it is a user error, not a silent no-op.
    with pytest.raises(RuntimeError):
        _capture_argv(monkeypatch, tmp_path, resume=True, from_phase="cve_analyst",
                      classes="xss")


def test_reset_for_resume_keeps_surface_clears_scoring_trace(tmp_path):
    apex = tmp_path / "localhost"
    sub = apex / "localhost" / "localhost"
    sub.mkdir(parents=True)
    state = {"host": "localhost", "surface": [{"url": "u"}], "xss_dom_sink_candidates": [1]}
    (sub / "state.json").write_text(json.dumps(state))
    (apex / "events.jsonl").write_text('{"e":1}\n')
    (sub / "events.jsonl").write_text('{"e":2}\n')
    mem = apex / "localhost" / "memory"
    mem.mkdir(parents=True)
    (mem / "chroma.sqlite3").write_text("x")

    run_eval._reset_for_resume(tmp_path, reap=lambda: None)

    # surface preserved
    kept = json.loads((sub / "state.json").read_text())
    assert kept["surface"] == [{"url": "u"}] and kept["xss_dom_sink_candidates"] == [1]
    # scoring trace cleared
    assert not (apex / "events.jsonl").exists()
    assert not (sub / "events.jsonl").exists()
    assert not mem.exists()


def test_reset_for_resume_fails_loud_without_mapped_surface(tmp_path):
    (tmp_path / "localhost").mkdir()
    with pytest.raises(RuntimeError):
        run_eval._reset_for_resume(tmp_path, reap=lambda: None)


def test_build_argparser_exposes_resume_and_from(monkeypatch):
    args = run_eval._build_argparser().parse_args(
        ["juice-shop", "--resume", "--from", "hunt"])
    assert args.resume is True and args.from_phase == "hunt"
