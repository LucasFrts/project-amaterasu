"""Guardrail against the "shipped but never wired in" failure pattern, phase-
list flavor: a feature lands in `agent/config.py:PHASES` (tested, merged) but
some OTHER place that hardcodes/duplicates a `--phases` default never gets the
memo, so the phase silently never runs there.

Two real bugs already shipped exactly this shape:
  - `eval/run_eval.py`'s `_default_pipeline_fn` hardcoded a `--phases` argv
    string that predated the `battery` phase; every Juice Shop eval run since
    `battery` shipped silently ran without it (fixed 2026-10-20, commit
    `da7d3f4`, confirmed via zero "battery" events in a real run's
    events.jsonl).
  - `--senior-provider`'s `"none"` sentinel was silently dropped from argv
    instead of forwarded (a sibling pattern — see
    `test_run_eval_senior_provider_sentinel.py`).

This test enumerates the known hardcoded/derived consumers EXPLICITLY — it
does NOT introspect the whole repo for every `--phases` occurrence — so a
deliberately narrower subset (doc examples, `/amaterasu-recon`'s
`recon,fingerprint,triage`, a `--mock` smoke test) never false-positives.

When you add/remove/reorder an entry in `agent/config.py:PHASES`, run this
file. Any consumer below that is supposed to mirror the FULL pipeline and
doesn't pick up the change goes red, naming exactly which place is stale. See
CLAUDE.md's "Wiring a new phase" checklist for the authoritative list of
places a new phase/tool/capability must be threaded through.
"""
from __future__ import annotations

from pathlib import Path

from amaterasu.agent import config
from amaterasu.agent.config import _PKG


def test_phases_is_well_formed():
    # Sanity on the canonical list itself, so a malformed PHASES can't produce
    # confusing failures in the consumer checks below.
    assert config.PHASES
    assert len(config.PHASES) == len(set(config.PHASES))
    assert all(isinstance(p, str) and p for p in config.PHASES)


def test_orchestrator_cli_default_defers_to_phases():
    """`agent/orchestrator.py`'s `--phases` flag must default to `None` (never
    a hardcoded list), so an omitted flag falls through to the canonical
    `PHASES` inside `run()` instead of a CLI-local copy."""
    from amaterasu.agent.orchestrator import _build_parser
    args = _build_parser().parse_args(["apex", "--scope", "x"])
    assert args.phases is None


def test_orchestrator_run_resolves_missing_phases_by_reference():
    """Direct regression guard on the exact line that makes `run()` immune to
    this bug class: `phases = phases or PHASES`. `run()` needs a full
    apex/provider/scope harness to invoke end-to-end, so this checks the
    source for the by-reference fallback instead of exercising it — if someone
    replaces it with an inline literal phase list, this goes red."""
    src = (_PKG / "agent" / "orchestrator.py").read_text()
    assert "phases = phases or PHASES" in src, (
        "agent/orchestrator.py's run() no longer defers its default --phases "
        "to config.PHASES by reference. If it now hardcodes a phase list "
        "literal, it will silently stop picking up future phases.")


def test_dsh_bridge_cli_default_defers_to_phases():
    """`agent/dsh_bridge.py`'s `run` subcommand (the CLI facade dsh shells out
    to) must also default `--phases` to `None`, and must only forward
    `--phases` downstream when the caller actually passed one — never
    substituting a dsh_bridge-local default list."""
    from amaterasu.agent.dsh_bridge import build_parser, _pipeline_cmd
    args = build_parser().parse_args(["run", "apex"])
    assert args.phases is None
    cmd = _pipeline_cmd(args, Path("/tmp/does-not-matter"))
    assert "--phases" not in cmd


def test_eval_default_pipeline_runs_the_full_canonical_phase_list(tmp_path, monkeypatch):
    """`eval/run_eval.py`'s `_default_pipeline_fn` is the harness that
    actually shipped the battery-phase bug — unlike the CLI paths above, it
    builds its OWN `--phases` argv value, so it has no structural immunity
    and must be kept in sync by hand (or derived from config.PHASES, which is
    the fix this repo applied). Pin its argv to EXACTLY config.PHASES, in
    order, so any future drift between the two is caught immediately rather
    than discovered via a zero-events postmortem."""
    from amaterasu.eval import run_eval

    captured = {}

    def fake_run(argv, **kw):
        captured["argv"] = argv
        class _R:
            returncode = 0
        return _R()

    monkeypatch.setattr(run_eval.subprocess, "run", fake_run)
    monkeypatch.setattr(run_eval, "_reset_agent_workdir", lambda wd: None)
    monkeypatch.setattr(run_eval, "_seed_auth_contexts", lambda wd, base="http://localhost:3000": [])

    run_eval._default_pipeline_fn(tmp_path / "scope", tmp_path / "wd")()

    argv = captured["argv"]
    assert "--phases" in argv, "eval/run_eval.py's default pipeline must pass --phases explicitly"
    phases = argv[argv.index("--phases") + 1].split(",")
    assert phases == list(config.PHASES), (
        f"eval/run_eval.py's default pipeline phases {phases} have drifted "
        f"from agent/config.py:PHASES {list(config.PHASES)}. A phase was "
        f"added/removed/reordered in one place but not mirrored in the "
        f"other — this is exactly the bug fixed in commit da7d3f4 ('battery').")


def test_tui_phase_strip_reads_the_canonical_list_by_reference():
    """`agent/tui/widgets/chrome.py` renders the live cockpit's phase strip
    from `config.PHASES` directly. Guard against someone inlining a parallel
    copy of the phase list there instead of importing it.

    The phase strip moved out of `agent/tui/app.py` into this widget in the
    shell-decomposition task (Task 7, 2026-10-23) — see CLAUDE.md's wiring
    checklist item 5, updated in the same commit to point here."""
    src = (_PKG / "agent" / "tui" / "widgets" / "chrome.py").read_text()
    assert "config.PHASES" in src


def test_dsh_tool_description_names_every_phase():
    """The `dsh-tool-amaterasu` MCP tool description is an LLM-facing prose
    string (JS, not Python) with its own `recon→fingerprint→triage→...`
    arrow-list — it can't `import config.PHASES`. This asserts every phase
    name is at least a literal substring of that description, as a textual
    drift guard for the one non-Python consumer. (Found stale during the
    2026-10-21 wiring audit: it was missing `battery` and `strix_exploit`.)"""
    js_path = (_PKG / "dsh-integration" / "package" / "dsh-tool-amaterasu"
               / "lib" / "index.js")
    text = js_path.read_text()
    missing = [p for p in config.PHASES if p not in text]
    assert not missing, (
        f"dsh-tool-amaterasu's amaterasu_run tool description is missing "
        f"phase name(s) {missing} from its prose phase list — update "
        f"{js_path} to match config.PHASES.")
