"""Regression test for a silent sentinel-inversion bug (found via cost_report on
the 2026-10-20 Juice Shop A/B run: $24.86 instead of the ~$5-6 DeepSeek-only
target, because validate+report ran on Opus).

`_default_pipeline_fn`'s own `senior_provider: str = "none"` parameter is the
eval harness's sentinel meaning "stay DeepSeek-only, no senior/Opus routing" —
but the old argv-building code only appended `--senior-provider <value>` when
`senior_provider != "none"`. When the sentinel WAS "none" the flag was omitted
entirely, so the orchestrator CLI fell back to ITS OWN `--senior-provider`
default, which is `"claude-code"` (Opus) — the exact opposite of what "none"
was supposed to mean. Every "DeepSeek-only" eval run through this harness since
`--senior-provider` defaulted to `"claude-code"` was secretly paying for Opus on
validate/report/senior-consult.

The fix: always pass `--senior-provider` explicitly, so the harness's sentinel
can never be silently reinterpreted by a future change to the orchestrator's
own CLI default.
"""
from amaterasu.eval import run_eval


def test_senior_provider_none_passed_explicitly(tmp_path, monkeypatch):
    captured = {}

    def fake_run(argv, **k):
        captured["argv"] = argv

    monkeypatch.setattr(run_eval.subprocess, "run", fake_run)
    monkeypatch.setattr(run_eval, "_kill_orphan_agents", lambda: None)
    monkeypatch.setattr(run_eval, "_seed_auth_contexts", lambda workdir, base=None: None)

    # Default call: senior_provider sentinel defaults to "none" inside
    # _default_pipeline_fn. This must reach argv as an EXPLICIT
    # "--senior-provider none" — never by omission.
    run_eval._default_pipeline_fn(tmp_path / "scope", tmp_path)()
    argv = captured["argv"]
    assert "--senior-provider" in argv, (
        "senior_provider='none' must be passed explicitly to the orchestrator "
        "CLI, not omitted — omission silently falls back to the orchestrator's "
        "own --senior-provider default ('claude-code' / Opus), inverting the "
        "harness's 'none' sentinel into paid Opus routing.")
    assert argv[argv.index("--senior-provider") + 1] == "none"


def test_senior_provider_claude_code_still_passed_explicitly(tmp_path, monkeypatch):
    captured = {}

    def fake_run(argv, **k):
        captured["argv"] = argv

    monkeypatch.setattr(run_eval.subprocess, "run", fake_run)
    monkeypatch.setattr(run_eval, "_kill_orphan_agents", lambda: None)
    monkeypatch.setattr(run_eval, "_seed_auth_contexts", lambda workdir, base=None: None)

    run_eval._default_pipeline_fn(tmp_path / "scope", tmp_path,
                                  senior_provider="claude-code")()
    argv = captured["argv"]
    assert argv[argv.index("--senior-provider") + 1] == "claude-code"


def test_browser_driver_chrome_devtools_reaches_orchestrator_argv(tmp_path, monkeypatch):
    """The eval's --browser-driver must reach the orchestrator CLI; the
    orchestrator threads it to run()/RunState, where explore_bot's backend
    selection forces a body-capable CDP backend (agent/tests/
    test_explore_bot_phase_wiring.py)."""
    captured = {}
    monkeypatch.setattr(run_eval.subprocess, "run", lambda argv, **k: captured.update(argv=argv))
    monkeypatch.setattr(run_eval, "_kill_orphan_agents", lambda: None)
    monkeypatch.setattr(run_eval, "_seed_auth_contexts", lambda workdir, base=None: None)

    run_eval._default_pipeline_fn(tmp_path / "scope", tmp_path,
                                  browser_driver="chrome-devtools")()
    argv = captured["argv"]
    assert argv[argv.index("--browser-driver") + 1] == "chrome-devtools"
