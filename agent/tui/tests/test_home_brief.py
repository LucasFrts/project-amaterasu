import json

from amaterasu.agent import config
from amaterasu.agent.tui import liveness
from amaterasu.agent.tui.home import brief as B


def _row(apex="x.com", phase="hunt", subdomain_count=0, live_count=0,
         finding_count=0, last_activity=""):
    return {
        "apex": apex, "phase": phase, "subdomain_count": subdomain_count,
        "live_count": live_count, "tier_counts": {}, "finding_count": finding_count,
        "last_activity": last_activity,
    }


def _ev(ts, type_, **detail):
    return {"ts": ts, "type": type_, "detail": detail}


# -- build_brief --------------------------------------------------------------

def test_mid_hunt_headline_names_phase_and_host_count():
    row = _row(phase="hunt", subdomain_count=12, live_count=5)
    ts = "2026-10-24T10:00:00Z"
    events = [_ev(ts, "recon_done")]
    b = B.build_brief(row, state={"phase": "hunt"}, events=events,
                       running=True, now=B._parse_ts(ts) + 30)
    assert "hunt" in b.headline
    assert "12" in b.headline
    assert b.status != "stalled"
    assert "anexar" in b.next_move.lower()
    assert "iniciar" not in b.next_move.lower()


def test_stalled_run_is_visible_without_attaching():
    # last event far older than hunt's 240s threshold, orchestrator.pid still alive
    old_ts = "2026-10-24T09:00:00Z"
    now = B._parse_ts(old_ts) + 1000  # well past the hunt threshold
    events = [_ev(old_ts, "hunt_start")]
    row = _row(phase="hunt", subdomain_count=3, live_count=1)
    b = B.build_brief(row, state={"phase": "hunt"}, events=events,
                       running=True, now=now)
    assert b.status == "stalled"
    assert b.glyph == liveness.GLYPHS["stalled"]
    assert any("travad" in blk or "parado" in blk for blk in (b.blockers + (b.headline,)))


def test_limit_hit_and_human_needed_surface_verbatim_in_blockers():
    events = [
        _ev("2026-10-24T10:00:00Z", "hunt_start"),
        _ev("2026-10-24T10:05:00Z", "human_needed", reason="no_auth_session_registered",
            severity="critical"),
    ]
    row = _row(phase="auth_hunt")
    b = B.build_brief(row, state={"phase": "auth_hunt"}, events=events,
                       running=True, now=B._parse_ts("2026-10-24T10:05:30Z"))
    joined = " ".join(b.blockers)
    assert "human_needed" in joined
    assert "no_auth_session_registered" in joined
    # verbatim-sourced, not paraphrased into an invented severity word
    assert "catastrófic" not in joined.lower()


def test_state_present_no_events_says_sem_eventos_not_fabricated_zero():
    row = {"apex": "fresh.com"}
    b = B.build_brief(row, state={"phase": "recon"}, events=None,
                       running=False, now=1_793_000_000.0)
    assert "sem eventos" in b.facts
    assert not any(f.strip() == "0" for f in b.facts)


def test_empty_events_list_also_reads_as_sem_eventos():
    row = {"apex": "fresh.com"}
    b = B.build_brief(row, state={"phase": "recon"}, events=[],
                       running=False, now=1_793_000_000.0)
    assert "sem eventos" in b.facts


def test_never_run_target_via_brief_for_target(tmp_path):
    b = B.brief_for_target("never-run.com", targets_dir=tmp_path, now=1_793_000_000.0)
    assert b.apex == "never-run.com"
    assert "iniciar" in b.next_move.lower()
    assert any("nunca executado" in f or "sem eventos" in f or "não mapeado" in f or
               "nenhum" in f for f in (b.headline,) + b.facts)


def test_facts_capped_at_four_and_well_formed():
    row = _row(phase="hunt", subdomain_count=20, live_count=10)
    events = [
        _ev("2026-10-24T10:00:00Z", "recon_done"),
        _ev("2026-10-24T10:01:00Z", "finding", vuln_class="xss"),
    ]
    b = B.build_brief(row, state={"phase": "weird_future_phase"}, events=events,
                       running=True, now=B._parse_ts("2026-10-24T10:01:10Z"))
    assert len(b.facts) <= 4
    for f in b.facts:
        assert f.strip() != ""
        assert "None" not in f
        assert f.strip() != "?"
        assert "probably" not in f.lower()
        assert "provavelmente" not in f.lower()


def test_build_brief_is_pure_and_does_not_mutate_inputs():
    row = _row(phase="hunt", subdomain_count=4, live_count=2)
    state = {"phase": "hunt"}
    events = [_ev("2026-10-24T10:00:00Z", "recon_done")]
    row_copy, state_copy, events_copy = dict(row), dict(state), list(events)
    b1 = B.build_brief(row, state=state, events=events, running=True, now=1_793_000_000.0)
    b2 = B.build_brief(row, state=state, events=events, running=True, now=1_793_000_000.0)
    assert b1 == b2
    assert row == row_copy
    assert state == state_copy
    assert events == events_copy


def test_unknown_phase_in_state_renders_as_unknown_without_crashing():
    row = _row(phase="hunt")
    assert "not-a-real-phase" not in config.PHASES
    b = B.build_brief(row, state={"phase": "not-a-real-phase"}, events=None,
                       running=True, now=1_793_000_000.0)
    assert "not-a-real-phase" in b.headline or any(
        "not-a-real-phase" in f for f in b.facts)


# -- brief_for_target I/O wrapper ---------------------------------------------

def test_brief_for_target_reads_through_injected_read_fn(tmp_path):
    apex_dir = tmp_path / "wired.com"
    apex_dir.mkdir()
    state_path = apex_dir / "state.json"
    events_path = apex_dir / "events.jsonl"
    state_path.write_text(json.dumps({"phase": "triage"}), encoding="utf-8")
    events_path.write_text(json.dumps(_ev("2026-10-24T10:00:00Z", "triage_done")) + "\n",
                            encoding="utf-8")

    seen = []

    def fake_read(path):
        seen.append(path)
        try:
            return path.read_text(encoding="utf-8")
        except OSError:
            return None

    b = B.brief_for_target("wired.com", targets_dir=tmp_path, now=1_793_000_000.0,
                            read_fn=fake_read, is_running_fn=lambda d: False)
    assert state_path in seen
    assert events_path in seen
    assert b.apex == "wired.com"
