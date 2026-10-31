import json
import os

import pytest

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
                       running=True, now=B._parse_ts(ts) + 30, spawned_ts=None)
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
                       running=True, now=now, spawned_ts=None)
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
                       running=True, now=B._parse_ts("2026-10-24T10:05:30Z"), spawned_ts=None)
    joined = " ".join(b.blockers)
    assert "human_needed" in joined
    assert "no_auth_session_registered" in joined
    # verbatim-sourced, not paraphrased into an invented severity word
    assert "catastrófic" not in joined.lower()


def test_human_needed_survives_five_newer_distinct_limit_hit_markers():
    """Finding 5 (round 2): `_BLOCKER_SCAN_CAP` must bound RENDERING, not
    decide which class of blocker the operator gets to see. A
    `human_needed` at `auth_hunt` (the entire post-login surface never
    hunted -- where IDOR/cross-account authz/business-logic bugs live)
    followed by five distinct `limit_hit` rate-limit markers (an ordinary
    long run; validate/report run after auth_hunt) must not be starved out
    by a single newest-first cap over both types combined."""
    events = [
        _ev("2026-10-24T09:00:00Z", "human_needed",
            reason="sessao expirada: todo o surface autenticado nao foi cacado"),
    ] + [
        _ev(f"2026-10-24T09:0{i}:00Z", "limit_hit", marker=f"rate-limit-{i}")
        for i in range(5)
    ]
    row = _row(phase="report")
    b = B.build_brief(row, state={"phase": "report"}, events=events,
                       running=False, now=B._parse_ts("2026-10-24T09:10:00Z"),
                       spawned_ts=None)
    assert any("human_needed" in blk for blk in b.blockers)


def test_state_present_no_events_says_sem_eventos_not_fabricated_zero():
    row = {"apex": "fresh.com"}
    b = B.build_brief(row, state={"phase": "recon"}, events=None,
                       running=False, now=1_793_000_000.0, spawned_ts=None)
    assert "sem eventos" in b.facts
    assert not any(f.strip() == "0" for f in b.facts)


def test_empty_events_list_also_reads_as_sem_eventos():
    row = {"apex": "fresh.com"}
    b = B.build_brief(row, state={"phase": "recon"}, events=[],
                       running=False, now=1_793_000_000.0, spawned_ts=None)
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
                       running=True, now=B._parse_ts("2026-10-24T10:01:10Z"), spawned_ts=None)
    assert len(b.facts) <= 4
    for f in b.facts:
        assert f.strip() != ""
        assert "None" not in f
        assert f.strip() != "?"
        assert "probably" not in f.lower()
        assert "provavelmente" not in f.lower()


def test_live_count_absent_is_not_fabricated_as_a_measured_zero():
    """Task 7 minor: `live = int(live) if isinstance(live, int) else 0`
    rendered "{total} subdomínios mapeados (0 ativos)" when `live_count`
    was absent but `subdomain_count` was present -- a default-0 passing
    for a measured count, the exact conflation the module's OWN
    'sem medição de hosts' vs '0 hosts mapeados' rule (a few lines above
    this one) forbids for `subdomain_count` itself."""
    row = _row(subdomain_count=3, live_count=None)
    b = B.build_brief(row, state={"phase": "hunt"}, events=None,
                       running=False, now=1_793_000_000.0, spawned_ts=None)
    assert not any("ativos" in f for f in b.facts)
    assert any("3 subdomínios mapeados" in f for f in b.facts)


def test_build_brief_is_pure_and_does_not_mutate_inputs():
    row = _row(phase="hunt", subdomain_count=4, live_count=2)
    state = {"phase": "hunt"}
    events = [_ev("2026-10-24T10:00:00Z", "recon_done")]
    row_copy, state_copy, events_copy = dict(row), dict(state), list(events)
    b1 = B.build_brief(row, state=state, events=events, running=True, now=1_793_000_000.0, spawned_ts=None)
    b2 = B.build_brief(row, state=state, events=events, running=True, now=1_793_000_000.0, spawned_ts=None)
    assert b1 == b2
    assert row == row_copy
    assert state == state_copy
    assert events == events_copy


def test_unknown_phase_in_state_renders_as_unknown_without_crashing():
    row = _row(phase="hunt")
    assert "not-a-real-phase" not in config.PHASES
    b = B.build_brief(row, state={"phase": "not-a-real-phase"}, events=None,
                       running=True, now=1_793_000_000.0, spawned_ts=None)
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


# -- round-1 review fixes -------------------------------------------------------

def test_crashed_run_is_not_rendered_as_clean_finish():
    """Finding 1/9: a run that died mid-hunt (no session_end, stale pidfile ->
    running=False) must not read identically to a run that finished cleanly.
    Without the fix, `run_ended=not running` short-circuits `compute_status`
    straight to `inactive`/"execução encerrada" for both."""
    old_ts = "2026-10-24T09:00:00Z"
    now = B._parse_ts(old_ts) + 10_000  # far past hunt's 240s stall threshold
    events = [_ev(old_ts, "hunt_start")]
    row = _row(apex="live.com", phase="hunt", subdomain_count=3, live_count=1)
    b = B.build_brief(row, state={"phase": "hunt"}, events=events,
                       running=False, now=now, spawned_ts=None)
    assert "encerrada" not in b.headline
    assert "crash" in b.headline.lower()
    assert any("crash" in blk.lower() for blk in b.blockers)
    assert b.status == "stalled"


def test_clean_finish_and_crash_render_different_headlines():
    """Finding 5/12: `telemetry.compute_health_from` already distinguishes
    `done` from `crashed`/`token-exhausted` -- the brief must branch on it
    instead of collapsing both to "execução encerrada"."""
    old_ts = "2026-10-24T09:00:00Z"
    now = B._parse_ts(old_ts) + 10_000
    row = _row(apex="x.com", phase="hunt")

    crashed = B.build_brief(
        row, state={"phase": "hunt"}, events=[_ev(old_ts, "hunt_start")],
        running=False, now=now, spawned_ts=None
    )
    done = B.build_brief(
        row, state={"phase": "hunt"},
        events=[_ev(old_ts, "hunt_start"),
                _ev(old_ts, "session_end", reason="done")],
        running=False, now=now, spawned_ts=None
    )
    assert crashed.headline != done.headline
    assert "encerrada" in done.headline
    assert "crash" not in done.headline.lower()


def test_brief_for_target_uses_injected_state_not_a_second_disk_scan(tmp_path):
    """Finding 2: host counts must come from the SAME `state` dict `read_fn`
    supplied, not from a non-injectable `picker.scan_targets(targets_dir)`
    call against an (empty) real directory."""
    def fake_read(path):
        if path.name == "state.json":
            return json.dumps({"phase": "hunt",
                                "subdomains": [{"live": True}] * 7})
        if path.name == "events.jsonl":
            return json.dumps(_ev("2026-10-24T10:00:00Z", "finding",
                                   confirmed=True)) + "\n"
        return None

    b = B.brief_for_target("ghost.com", targets_dir=tmp_path, now=1_793_000_000.0,
                            read_fn=fake_read, is_running_fn=lambda d: True)
    assert "7" in b.headline
    assert any("7 subdomínios" in f for f in b.facts)


def test_finding_count_only_counts_confirmed_true():
    """Finding 3/11: an unvalidated hunt candidate (`detail.confirmed=False`)
    must not be counted as a confirmed finding; it is reported separately
    as an unvalidated candidate."""
    row = _row(phase="hunt")
    events = [_ev("2026-10-24T10:00:00Z", "finding", vuln_class="xss",
                   confirmed=False)]
    b = B.build_brief(row, state={"phase": "hunt"}, events=events,
                       running=True, now=B._parse_ts("2026-10-24T10:00:10Z"), spawned_ts=None)
    assert any("nenhum achado confirmado" in f for f in b.facts)
    assert not any("1 achado(s) confirmado" in f for f in b.facts)
    assert any("candidato" in f for f in b.facts)


def test_finding_count_mixed_candidates_and_one_confirmed():
    row = _row(phase="hunt")
    events = [
        _ev("2026-10-24T10:00:00Z", "finding", vuln_class="xss", confirmed=False),
        _ev("2026-10-24T10:01:00Z", "finding", vuln_class="idor", confirmed=False),
        _ev("2026-10-24T10:02:00Z", "finding", vuln_class="xss", confirmed=True),
    ]
    b = B.build_brief(row, state={"phase": "hunt"}, events=events,
                       running=True, now=B._parse_ts("2026-10-24T10:02:10Z"), spawned_ts=None)
    assert any("1 achado(s) confirmado(s)" in f for f in b.facts)
    assert any("2 candidato(s) não validado(s)" in f for f in b.facts)


def test_running_with_no_events_is_not_reported_as_stalled():
    """Finding 4 (round-1 behavior, round-2 anchor): a run just spawned
    (live pidfile, zero events yet) with a REAL, recent spawn anchor --
    the shape `brief_for_target` actually threads from the pidfile's mtime
    -- must not render the cockpit's loudest alarm. This must NOT pass by
    fabricating `now` as the anchor (that anchor can never age, so
    `liveness.STARTING_CEILING_S` could never bite); it passes because a
    5s-old real anchor is still within the starting grace."""
    row = _row(phase="recon")
    now = 1_793_000_000.0
    b = B.build_brief(row, state={"phase": "recon"}, events=None,
                       running=True, now=now, spawned_ts=now - 5.0)
    assert b.status != "stalled"
    assert not any("travad" in blk for blk in b.blockers)


def test_running_with_no_events_and_old_anchor_reads_stalled():
    """What this pins (Task 7 Ruling 5 reword): once a caller supplies a
    REAL spawn anchor, `liveness.STARTING_CEILING_S` must still be
    reachable as that anchor ages past it -- a RUNNING apex with zero
    events whose real spawn anchor is older than the ceiling reads
    `stalled`, the orchestrator wrote its pidfile and then wedged (egress
    bring-up, a browser login, a stuck LLM call).

    This test does NOT catch a reintroduced `now`-anchored fallback (that
    protection belongs to -- and is proven by mutation in --
    `test_running_with_no_spawn_anchor_at_all_reads_stalled` below, since
    the removed fallback was guarded by `effective_spawned_ts is None` and
    this test's anchor is never `None`)."""
    row = _row(phase="recon")
    now = 1_793_000_000.0
    old_anchor = now - (liveness.STARTING_CEILING_S + 30)
    b = B.build_brief(row, state={"phase": "recon"}, events=None,
                       running=True, now=now, spawned_ts=old_anchor)
    assert b.status == "stalled"


def test_running_with_no_spawn_anchor_at_all_reads_stalled():
    """A caller with no real anchor at all (`spawned_ts=None`, the state
    `brief_for_target` cannot produce for a running apex) gets the honest
    `compute_status` reading, never a fabricated healthy one -- zero
    evidence of life, by `EntityState`'s own documented precondition.

    THIS is the test that catches a reintroduced `now`-anchored fallback:
    the removed fallback (`if effective_spawned_ts is None: effective_spawned_ts
    = now`) is guarded on exactly the `spawned_ts=None` case exercised
    here, so re-adding it flips this assertion from `stalled` to
    `starting` (mutation-verified: re-injecting the fallback gives this
    test 1 failed while the old-anchor test above still passes)."""
    row = _row(phase="recon")
    b = B.build_brief(row, state={"phase": "recon"}, events=None,
                       running=True, now=1_793_000_000.0, spawned_ts=None)
    assert b.status == "stalled"


def test_absent_subdomains_key_is_not_fabricated_as_zero_hosts(tmp_path):
    """An absent (or non-list) `subdomains` key in `state.json` means
    recon never wrote one -- "no measurement taken" -- distinct from a
    present-but-empty list, which IS a real measured zero. Collapsing
    both via `or []` would render an unscanned target identically to one
    scanned and found empty.

    Regression this pins: `build_brief` derives `host_part` solely from
    `row["subdomain_count"]` -- it never calls `_subdomain_counts` (only
    `brief_for_target` does, at the real call site the diff changed). A
    version of this test that called `build_brief` directly with a
    hand-built row could not fail even if `_subdomain_counts` were
    reverted to the fabricating `state.get("subdomains") or []`, so this
    goes through `brief_for_target` with an injected `read_fn` instead,
    the way the change is actually exercised."""
    def fake_read(path):
        if path.name == "state.json":
            return json.dumps({"phase": "recon"})  # no "subdomains" key
        return None

    b = B.brief_for_target("unscanned.com", targets_dir=tmp_path,
                            now=1_793_000_000.0, read_fn=fake_read,
                            is_running_fn=lambda d: False)
    assert "0 hosts mapeados" not in b.headline
    assert "sem medição de hosts" in b.headline


def test_present_empty_subdomains_list_is_a_real_measured_zero(tmp_path):
    """The flip side of the test above: a PRESENT but empty `subdomains`
    list is an actual measurement (recon ran, found nothing), not an
    absence -- it must render as "0 hosts mapeados"/"nenhum subdomínio
    mapeado ainda", not fall into the "sem medição de hosts" branch.
    Without `_subdomain_counts`'s `isinstance(subs, list)` guard
    (collapsed via `state.get("subdomains") or []`) the two cases here and
    above would be indistinguishable."""
    def fake_read(path):
        if path.name == "state.json":
            return json.dumps({"phase": "recon", "subdomains": []})
        return None

    b = B.brief_for_target("scanned-empty.com", targets_dir=tmp_path,
                            now=1_793_000_000.0, read_fn=fake_read,
                            is_running_fn=lambda d: False)
    assert "sem medição de hosts" not in b.headline
    assert "0 hosts mapeados" in b.headline
    assert any("nenhum subdomínio mapeado ainda" in f for f in b.facts)


def test_bulk_path_distinguishes_unscanned_from_scanned_empty_via_real_scan_targets(tmp_path):
    """Findings 2/3: the PRIMARY Home-screen path is `build_brief` called
    directly per a real `picker.scan_targets` row (per this module's own
    docstring), not `brief_for_target`. Before the fix, `scan_targets`
    fabricated `subdomain_count=0` for a target with no `subdomains` key
    at all, so this bulk path rendered an unscanned target IDENTICALLY to
    one scanned and found empty -- both "... 0 hosts mapeados". This test
    goes through `picker.scan_targets` for real (not a hand-built row), so
    it would fail if that fabrication ever came back."""
    from amaterasu.agent.tui import picker

    (tmp_path / "unscanned.com").mkdir()
    (tmp_path / "unscanned.com" / "state.json").write_text(
        json.dumps({"phase": "recon"}), encoding="utf-8")
    (tmp_path / "scanned-empty.com").mkdir()
    (tmp_path / "scanned-empty.com" / "state.json").write_text(
        json.dumps({"phase": "recon", "subdomains": []}), encoding="utf-8")

    rows = {r["apex"]: r for r in picker.scan_targets(tmp_path)}

    unscanned = B.build_brief(
        rows["unscanned.com"], state={"phase": "recon"}, events=None,
        running=False, now=1_793_000_000.0, spawned_ts=None)
    scanned_empty = B.build_brief(
        rows["scanned-empty.com"], state={"phase": "recon"}, events=None,
        running=False, now=1_793_000_000.0, spawned_ts=None)

    assert "0 hosts mapeados" not in unscanned.headline
    assert "sem medição de hosts" in unscanned.headline
    assert "0 hosts mapeados" in scanned_empty.headline
    assert unscanned.headline != scanned_empty.headline


def test_spawn_anchor_derives_from_pidfile_mtime(tmp_path):
    """Finding 1/5: the bulk Home-screen path (`build_brief` called
    directly per `picker.scan_targets` row, with no I/O of its own) must
    be able to get a real anchor through the public `spawn_anchor` helper
    -- the same derivation `brief_for_target` used to do inline. Without
    this helper existing (or a caller that forgets to call it), a
    RUNNING, event-less row built straight from a scan reads `stalled`."""
    from amaterasu.agent import runlock

    apex_dir = tmp_path / "freshly-launched.com"
    apex_dir.mkdir()
    pid_path = runlock.path(apex_dir)
    pid_path.write_text("12345", encoding="utf-8")

    now = 1_793_000_000.0
    os.utime(pid_path, (now - 5.0, now - 5.0))

    anchor = B.spawn_anchor(apex_dir)
    assert anchor == pytest.approx(now - 5.0, abs=1.0)

    # The bulk path: a scan_targets-shaped row (no "spawn anchor" field at
    # all), running=True, zero events, anchor supplied via the helper --
    # must read `starting`, not the false `stalled` alarm.
    row = {"apex": "freshly-launched.com", "phase": "recon",
           "subdomain_count": 0, "live_count": 0}
    b = B.build_brief(row, state={"phase": "recon"}, events=None,
                       running=True, now=now, spawned_ts=anchor)
    assert b.status != "stalled"
    assert not any("travad" in blk for blk in b.blockers)


def test_omitting_spawned_ts_outright_is_a_typeerror_not_a_silent_default():
    """Finding 1 (round 2): the spawn-anchor obligation must be enforced
    structurally, not by prose. `spawned_ts` carries no default any more,
    so a T4-style caller that forgets it entirely (not even an explicit
    `None`) gets a `TypeError` at the call site instead of silently
    painting the loudest alarm on a run that may have started a second
    ago. Without the fix (a `=None` default restored), this call would
    succeed and return a `stalled` brief instead of raising."""
    row = {"apex": "just-launched.com", "phase": "recon",
           "subdomain_count": 0, "live_count": 0}
    with pytest.raises(TypeError):
        B.build_brief(row, state={"phase": "recon"}, events=None,
                       running=True, now=1_793_000_000.0)


def test_scan_targets_row_carries_a_real_spawn_anchor_for_the_bulk_path(tmp_path):
    """Finding 1 (round 2), the other half: a REAL `picker.scan_targets`
    row (the shape the eventual T4 bulk caller actually iterates) must
    carry a usable spawn anchor on `row["spawn_anchor"]`, so passing
    `spawned_ts=row.get("spawn_anchor")` -- the ordinary, nothing-special
    way to satisfy the now-required keyword -- reads a freshly launched,
    event-less RUNNING target as healthy, not `stalled`. Without
    `scan_targets` populating this field, this call would have to pass
    `spawned_ts=None` (since there is nothing else on the row to use) and
    regress to the false `stalled` alarm this finding is about."""
    from amaterasu.agent import runlock
    from amaterasu.agent.tui import picker

    apex_dir = tmp_path / "just-launched.com"
    apex_dir.mkdir()
    (apex_dir / "state.json").write_text(
        json.dumps({"phase": "recon"}), encoding="utf-8")
    pid_path = runlock.path(apex_dir)
    now = 1_793_000_000.0
    pid_path.write_text("12345", encoding="utf-8")
    os.utime(pid_path, (now - 5.0, now - 5.0))

    row = picker.scan_targets(tmp_path)[0]
    assert row["spawn_anchor"] == pytest.approx(now - 5.0, abs=5.0)

    b = B.build_brief(row, state={"phase": "recon"}, events=None,
                       running=True, now=now, spawned_ts=row.get("spawn_anchor"))
    assert b.status != "stalled"
    assert not any("travad" in blk for blk in b.blockers)


def test_blocker_with_non_str_reason_does_not_crash(tmp_path):
    """Finding 3: a `limit_hit`/`human_needed` event whose `detail.reason`
    is a dict (a hand-edited/torn events.jsonl line, or a future
    structured-reason emitter) must degrade, not raise `TypeError:
    unhashable type` out of the `if key in seen:` dedupe -- on the FIRST
    such event, not only on a duplicate."""
    events = [{"ts": "2026-10-24T09:00:00Z", "type": "limit_hit",
               "detail": {"reason": {"k": 1}}}]
    row = _row(phase="hunt")
    b = B.build_brief(row, state={"phase": "hunt"}, events=events,
                       running=True, now=1_793_000_000.0, spawned_ts=None)
    assert isinstance(b, B.Brief)
    assert any("limit_hit" in blk for blk in b.blockers)


def test_brief_for_target_survives_dict_reason_blocker_event(tmp_path):
    """Finding 3, at the real I/O entry point: the Home screen has no
    caller yet to contain a crash from `brief_for_target`, so this must
    not raise even when read through the full wrapper."""
    apex_dir = tmp_path / "a.com"
    apex_dir.mkdir()
    (apex_dir / "state.json").write_text(json.dumps({"phase": "hunt"}),
                                          encoding="utf-8")
    (apex_dir / "events.jsonl").write_text(
        json.dumps({"ts": "2026-10-24T09:00:00Z", "type": "limit_hit",
                    "detail": {"reason": {"k": 1}}}) + "\n",
        encoding="utf-8",
    )
    b = B.brief_for_target("a.com", targets_dir=tmp_path, now=1_793_000_000.0,
                            is_running_fn=lambda d: False)
    assert isinstance(b, B.Brief)


def test_event_line_missing_ts_key_degrades_instead_of_raising():
    """A well-formed dict event line that simply lacks a `ts` key (a
    legacy schema, a hand-edited line, a torn O_APPEND write) must degrade
    -- per `_parse_ts`'s own docstring contract ("never raises") -- not
    raise a `KeyError` out of `build_brief`. A `safe_events[-1]["ts"]`
    subscript would raise here; `.get("ts")` must not."""
    row = _row(phase="hunt")
    events = [{"type": "phase_start"}]  # no "ts" key
    b = B.build_brief(row, state={"phase": "hunt"}, events=events,
                       running=True, now=1_793_000_000.0, spawned_ts=None)
    assert b is not None


@pytest.mark.parametrize("bad_ts", [None, 1_793_000_000.0, 1_793_000_000, ["a"]])
def test_not_running_with_non_str_last_ts_degrades_instead_of_raising(bad_ts):
    """Finding 4 (round 2): a last event line whose `ts` is PRESENT but not
    a str (`None`, a float/int epoch, a list -- a hand-edited/torn
    events.jsonl line; this repo has a documented corruption incident, see
    `feedback_scrub_telemetry_corruption`) must degrade for a NOT-RUNNING
    target, not raise. `_parse_ts` here returns `None` fine, but
    `build_brief`'s not-running branch also calls
    `telemetry.compute_health_from(safe_events, ...)`, which used to let a
    bare `strptime()` `TypeError` escape its `except (KeyError, ValueError)`
    -- unlike `test_event_line_missing_ts_key_degrades_instead_of_raising`
    above (which passes `running=True` and so never reaches
    `compute_health_from` at all), this drives the NOT-RUNNING branch,
    which is the one that actually calls it."""
    row = _row(phase="hunt")
    events = [{"type": "phase_start", "ts": bad_ts}]
    b = B.build_brief(row, state={"phase": "hunt"}, events=events,
                       running=False, now=1_793_000_000.0, spawned_ts=None)
    assert b is not None


def test_brief_for_target_survives_bad_utf8_state_and_non_dict_event_line(tmp_path):
    """Finding 6: a non-UTF8 state.json and a valid-JSON-but-non-dict
    events.jsonl line must not crash the brief at the Home screen's entry
    point."""
    apex_dir = tmp_path / "badutf.com"
    apex_dir.mkdir()
    (apex_dir / "state.json").write_bytes(b"\xff\xfe{bad")
    (apex_dir / "events.jsonl").write_text(
        '{"ts": "2026-10-24T10:00:00Z", "type": "x"}\n"oops"\n[]\n',
        encoding="utf-8",
    )
    b = B.brief_for_target("badutf.com", targets_dir=tmp_path, now=1_793_000_000.0,
                            is_running_fn=lambda d: False)
    assert isinstance(b, B.Brief)
    assert b.apex == "badutf.com"


def test_brief_for_target_refuses_path_traversal_apex(tmp_path):
    """Finding 7: an apex that is not a single path component must be
    refused before any read, not joined onto `targets_dir` and read."""
    calls: list = []

    def rf(path):
        calls.append(path)
        return None

    b = B.brief_for_target("../secret", targets_dir=tmp_path / "targets",
                            now=1_793_000_000.0, read_fn=rf,
                            is_running_fn=lambda d: False)
    assert calls == []
    assert "inválido" in b.headline


def test_build_brief_survives_non_dict_items_in_events_list():
    """Finding 8: a non-dict element anywhere in `events` (a JSON scalar or
    array line that slipped through) must not crash the unguarded
    `safe_events[-1]`/`[0]` accesses."""
    row = _row(phase="hunt")
    events = [{"ts": "2026-10-24T10:00:00Z", "type": "a"}, [], "pwn"]
    b = B.build_brief(row, state={"phase": "hunt"}, events=events,
                       running=True, now=1_793_000_000.0, spawned_ts=None)
    assert isinstance(b, B.Brief)


def test_absent_state_vs_unreadable_state_have_distinct_wording():
    """Finding 10: "never ran" (no state.json) and "state.json exists but
    is corrupt" must not render the same claim -- neither is a measured
    zero host count."""
    never_run = B.build_brief({"apex": "n.com"}, state=None, events=None,
                               running=False, now=1_793_000_000.0, spawned_ts=None)
    assert "nunca executado" in never_run.headline
    assert "sem medição de hosts" in never_run.headline

    unreadable = B.build_brief({"apex": "n.com"}, state=None, events=None,
                                running=False, now=1_793_000_000.0,
                                state_unreadable=True, spawned_ts=None)
    assert "ilegível" in unreadable.headline
    assert "nunca executado" not in unreadable.headline


def test_unreadable_state_never_tells_the_operator_to_start_a_fresh_hunt():
    """F11: a target whose state.json is unreadable (EACCES from a
    root-owned arsenal artifact -- fs_safe.py's own docstring calls this
    routine) ran a FULL session already sitting on disk. Before this fix,
    `next_move` fell through the SAME `state is None` branch as a target
    that has literally never been launched ("iniciar uma hunt para
    começar a mapear este alvo") -- telling the operator to fire fresh
    attack traffic at a target that already has a full run on disk. A
    distinct, honest next_move is required for state_unreadable=True."""
    unreadable = B.build_brief({"apex": "n.com"}, state=None, events=None,
                                running=False, now=1_793_000_000.0,
                                state_unreadable=True, spawned_ts=None)
    assert unreadable.next_move != "iniciar uma hunt para começar a mapear este alvo"
    assert "ilegível" in unreadable.next_move or "ilegível" in " ".join(unreadable.blockers)

    never_run = B.build_brief({"apex": "n.com"}, state=None, events=None,
                               running=False, now=1_793_000_000.0, spawned_ts=None)
    assert never_run.next_move == "iniciar uma hunt para começar a mapear este alvo"


def test_brief_for_target_unreadable_state_json_distinct_from_never_ran(tmp_path):
    """F11, end to end through the real I/O wrapper: `state.json` exists on
    disk (the target DID run) but the injected `read_fn` returns `None` for
    it, the same collapse `_default_read` performs on a real `OSError`
    (EACCES). Before the fix this was indistinguishable from an apex
    nobody ever launched: `scan_all` already classifies this shape
    `not_readable` (`picker.py`) -- `brief_for_target` must agree, not
    silently re-derive 'absent' from the same None `read_fn` returns for a
    genuinely missing file."""
    apex_dir = tmp_path / "root-owned.com"
    apex_dir.mkdir()
    (apex_dir / "state.json").write_text('{"phase": "hunt"}', encoding="utf-8")
    (apex_dir / "events.jsonl").write_text(
        '{"ts": "2026-10-24T10:00:00Z", "type": "finding", "detail": {"confirmed": true}}\n',
        encoding="utf-8")

    def rf(path):
        if path.name == "state.json":
            return None  # simulates the real _default_read's EACCES swallow
        return path.read_text(encoding="utf-8")

    b = B.brief_for_target("root-owned.com", targets_dir=tmp_path,
                            now=1_793_000_000.0, read_fn=rf,
                            is_running_fn=lambda d: False)
    assert "ilegível" in b.headline
    assert "nunca executado" not in b.headline
    assert b.next_move != "iniciar uma hunt para começar a mapear este alvo"


def test_budget_exhausted_unhunted_count_surfaces_as_fact_and_blocker():
    """Finding 12: `session_end.detail.unhunted` is the single most
    hunt-relevant number on a budget-exhausted run and must not be
    silently dropped."""
    row = _row(phase="hunt")
    events = [
        _ev("2026-10-24T10:00:00Z", "hunt_start"),
        _ev("2026-10-24T10:30:00Z", "session_end", reason="budget_exhausted",
            unhunted=9),
    ]
    b = B.build_brief(row, state={"phase": "hunt"}, events=events,
                       running=False, now=B._parse_ts("2026-10-24T10:30:05Z"), spawned_ts=None)
    assert any("9" in f for f in b.facts)
    assert any("9" in blk for blk in b.blockers)


def test_blocker_buried_past_old_tail_window_still_surfaces():
    """Finding 13: a `human_needed` several events back (the whole
    post-login surface never hunted) must still surface as a blocker even
    after many later events -- it is a property of the run, not of its
    last few lines."""
    row = _row(phase="validate")
    events = [_ev("2026-10-24T10:00:00Z", "human_needed",
                   reason="no_auth_session_registered")]
    for i in range(6):
        events.append(_ev(f"2026-10-24T10:0{i+1}:00Z", "validate_dispatch"))
    b = B.build_brief(row, state={"phase": "validate"}, events=events,
                       running=True, now=B._parse_ts("2026-10-24T10:10:00Z"), spawned_ts=None)
    joined = " ".join(b.blockers)
    assert "human_needed" in joined
    assert "no_auth_session_registered" in joined


# -- Task 7: close the Task 6 adjudication ------------------------------------

@pytest.mark.parametrize("bad_detail", ["pwn", [1, 2], 7, None])
def test_brief_for_target_survives_non_dict_session_end_detail(tmp_path, bad_detail):
    """Ruling 1: a literal `events.jsonl` line with a non-dict `detail` on
    a `session_end` (a torn/hand-edited line -- `{"type":"session_end",
    "detail":"pwn"}` or `"detail":[1,2]`) must not propagate
    `AttributeError: '<type>' object has no attribute 'get'` out of
    `telemetry.compute_health_from`, which `build_brief` calls on the
    not-running branch (`brief.py`'s only live caller today). Driven
    THROUGH `brief_for_target` -- the path that actually crashes, per the
    plan's own repro -- not just `compute_health_from` directly (that is
    `test_telemetry.py`'s job)."""
    def fake_read(path):
        if path.name == "state.json":
            return json.dumps({"phase": "hunt"})
        if path.name == "events.jsonl":
            line = json.dumps({"ts": "2026-10-24T10:00:00Z",
                                "type": "session_end", "detail": bad_detail})
            return line + "\n"
        return None

    b = B.brief_for_target("crashy.com", targets_dir=tmp_path,
                            now=1_793_000_000.0, read_fn=fake_read,
                            is_running_fn=lambda d: False)
    assert isinstance(b, B.Brief)


def test_future_spawn_anchor_is_not_treated_as_evidence_of_life():
    """Ruling 2: an anchor in the FUTURE (NFS skew, a touched file, a VM
    clock jump) must not make `elapsed = now - spawned_ts` negative and
    hold `compute_status`'s `starting` branch open forever -- that is the
    exact failure (a wedged orchestrator rendering as a healthy young run)
    the Task 6 ruling banned, reached through the clock instead of through
    a fabricated anchor. A future anchor is treated as NO anchor (`None`),
    so the honest `stalled`/"sem sinal" reading applies -- not clamped
    silently to `now`, which would reintroduce the fabricated anchor by
    another name."""
    row = _row(phase="recon")
    now = 1_793_000_000.0
    future_anchor = now + 3600.0
    b = B.build_brief(row, state={"phase": "recon"}, events=None,
                       running=True, now=now, spawned_ts=future_anchor)
    assert b.status == "stalled"


def test_unreadable_events_file_is_not_reported_as_clean_finish(tmp_path):
    """Ruling 3: when `events.jsonl` cannot be read (missing or an OSError/
    UnicodeDecodeError on read), `brief_for_target` sets `events=None`;
    `build_brief` must NOT then treat that absence as `compute_health_from([])`
    == "idle" == a clean finish. A crashed run whose event stream
    cannot be read must not assert a clean end from an absence of
    evidence -- the absence is named in the headline, matching the
    Findings popup's "indisponível" convention, and `run_ended` stays
    False so the honest silence-based status still applies."""
    def fake_read(path):
        if path.name == "state.json":
            return json.dumps({"phase": "hunt"})
        return None  # events.jsonl "missing or unreadable"

    b = B.brief_for_target("unreadable-events.com", targets_dir=tmp_path,
                            now=1_793_000_000.0, read_fn=fake_read,
                            is_running_fn=lambda d: False)
    assert "execução encerrada" not in b.headline
    assert "indisponível" in b.headline


def test_blocker_reason_is_truncated_at_the_source():
    """Ruling 4 (part 1): a sourced `reason` is capped to 120 chars +
    ellipsis BEFORE it reaches the blocker string -- an event's
    `detail.reason` can quote target-derived text (a response excerpt, a
    header value), so an unbounded render pushes the Home layout apart."""
    row = _row(phase="hunt")
    long_reason = "RESP: [bold red]x[/]" + "A" * 500
    events = [_ev("2026-10-24T10:00:00Z", "limit_hit", reason=long_reason)]
    b = B.build_brief(row, state={"phase": "hunt"}, events=events,
                       running=True, now=B._parse_ts("2026-10-24T10:00:05Z"),
                       spawned_ts=None)
    joined = " ".join(b.blockers)
    # capped: ev_type + ": " + 120 chars + ellipsis, nowhere near 500+.
    assert len(joined) < 200


def test_blocker_reason_is_not_double_escaped_by_the_render_boundary():
    """Finding 3: `brief.py` must NOT escape Rich markup at the source --
    `screen.py::_rescan`/`_update_right_pane` already escapes the WHOLE
    rendered brief at its one render boundary
    (`_escape_markup(render_brief_text(brief))`). Escaping at the source
    too means the operator sees literal backslashes
    (`\\[bold red]pwn\\[/]`) instead of the recorded reason
    (`[bold red]pwn[/]`) rendered as plain text -- and every non-Rich
    consumer of `blockers` (a log line, a plain print, a future JSON
    export) would inherit backslashes that were never actually in the
    source event. Drives the REAL two-layer pipeline (`brief` then
    `screen`'s own `_escape_markup`/`render_brief_text`), not `brief.py`
    in isolation, so a regression that reintroduces source-level escaping
    is caught here even though `brief.py`'s own unit tests would still
    pass."""
    from rich.markup import escape as screen_escape

    from amaterasu.agent.tui.home import screen as home_screen

    row = _row(phase="hunt")
    raw_reason = "RESP: [bold red]pwn[/]"
    events = [_ev("2026-10-24T10:00:00Z", "limit_hit", reason=raw_reason)]
    b = B.build_brief(row, state={"phase": "hunt"}, events=events,
                       running=True, now=B._parse_ts("2026-10-24T10:00:05Z"),
                       spawned_ts=None)
    # One layer of escaping (the render boundary's), not two: Rich's own
    # `escape()` is idempotent-free -- escaping an already-escaped string
    # doubles its backslashes, so this pins the single-escape invariant
    # directly rather than just asserting "no backslash".
    rendered = screen_escape(home_screen.render_brief_text(b))
    # Exactly ONE backslash per literal "[" from the raw reason -- a
    # double-escape (the source escaping, then the render boundary
    # escaping that already-escaped text) would produce "\\\\[" instead.
    assert "\\\\[" not in rendered
    assert rendered.count("\\[") == raw_reason.count("[")


def test_blocker_present_but_empty_reason_does_not_fall_back_to_marker():
    """Ruling 4 (part 2): `detail.get("reason") or detail.get("marker")`
    is an `or`-default on an EVIDENCE field -- `{"reason": "", "marker":
    "quota"}` must not render as "limit_hit: quota", because the
    displayed text would then not be the `reason` that was actually
    recorded. Falling through to `marker` is correct only when the
    `reason` KEY is wholly absent, never when it is present-but-empty."""
    row = _row(phase="hunt")
    events = [_ev("2026-10-24T10:00:00Z", "limit_hit", reason="", marker="quota")]
    b = B.build_brief(row, state={"phase": "hunt"}, events=events,
                       running=True, now=B._parse_ts("2026-10-24T10:00:05Z"),
                       spawned_ts=None)
    joined = " ".join(b.blockers)
    assert "quota" not in joined


# -- Fix round 1 (review of Task 7) ------------------------------------------

def test_never_run_target_with_empty_apex_dir_is_inactive_not_stalled(tmp_path):
    """Finding 1: a target that has NEVER run (no `state.json`, no
    `events.jsonl` -- an apex dir that exists but is otherwise empty)
    must read `inactive`/`○` with NO blockers, same as before Task 7.
    Before Task 7's fix, `events_unreadable` was set from `events is
    None` alone, which is also true for a never-run target -- so a
    never-run target rendered the `stalled` alarm plus an
    "eventos indisponíveis" blocker about an execution that never
    happened."""
    apex_dir = tmp_path / "nevers.com"
    apex_dir.mkdir(parents=True)
    b = B.brief_for_target("nevers.com", targets_dir=tmp_path,
                            now=1_793_000_000.0,
                            is_running_fn=lambda d: False)
    assert b.status == "inactive"
    assert b.glyph == "○"
    assert b.blockers == ()


def test_future_last_event_timestamp_is_not_treated_as_evidence_of_life():
    """Findings 2/5: a FUTURE `last_ts` (NFS skew, a touched file, a VM
    clock jump -- the same clock-input class Ruling 2 names) must not
    make `elapsed = now - last_event_ts` negative and fall through every
    `elapsed > threshold` check into a permanent, false `active` reading
    -- worse than the `starting`-forever failure Task 6 banned, because
    `active` suppresses the stall blocker entirely."""
    row = _row(phase="hunt")
    now = 1_793_000_000.0
    future_ts = "2030-01-01T00:00:00Z"
    events = [_ev(future_ts, "phase_start")]
    b = B.build_brief(row, state={"phase": "hunt"}, events=events,
                       running=True, now=now, spawned_ts=now - 10_000)
    assert b.status != "active"


def test_future_last_event_timestamp_not_running_is_not_active():
    """Findings 2/5, not-running variant: the same future-timestamp bypass
    reached with no process attached must not render `active` either --
    there is no agent "actively working" with nothing attached."""
    row = _row(phase="hunt")
    now = 1_793_000_000.0
    future_ts = "2030-01-01T00:00:00Z"
    events = [_ev(future_ts, "phase_start")]
    b = B.build_brief(row, state={"phase": "hunt"}, events=events,
                       running=False, now=now, spawned_ts=None)
    assert b.status != "active"


def test_torn_events_file_with_zero_records_is_not_a_clean_finish(tmp_path):
    """Finding 4: `events.jsonl` that EXISTS but yields zero parseable
    records (a torn final write with no closing brace, or a genuinely
    empty file) must not assert a clean finish either -- `_parse_events`
    collapses both to `[]`, which is indistinguishable from "read and
    found truly empty", so `run_ended` must not be inferred `True` from
    it. Before this fix: `events_unreadable` stayed `False` for a
    present-but-empty-after-parse file, `compute_health_from([])`
    returned `"idle"`, and the brief read `execução encerrada` (a clean
    end) for a torn write."""
    def fake_read(path):
        if path.name == "state.json":
            return json.dumps({"phase": "hunt"})
        if path.name == "events.jsonl":
            # Torn mid-write: no closing brace, not valid JSON.
            return '{"ts":"2026-10-24T10:00:00Z","type":"ses'
        return None

    b = B.brief_for_target("torn.com", targets_dir=tmp_path,
                            now=1_793_000_000.0, read_fn=fake_read,
                            is_running_fn=lambda d: False)
    assert "execução encerrada" not in b.headline
    assert "indisponível" in b.headline


def test_empty_events_file_is_not_a_clean_finish(tmp_path):
    """Finding 4, empty-file variant: a zero-byte `events.jsonl` must read
    the same way as the torn-line case -- not a measured clean end."""
    def fake_read(path):
        if path.name == "state.json":
            return json.dumps({"phase": "hunt"})
        if path.name == "events.jsonl":
            return ""
        return None

    b = B.brief_for_target("empty-events.com", targets_dir=tmp_path,
                            now=1_793_000_000.0, read_fn=fake_read,
                            is_running_fn=lambda d: False)
    assert "execução encerrada" not in b.headline
    assert "indisponível" in b.headline


def test_not_running_never_reads_starting_status():
    """Finding 7: when `running` is False, a spawn-time anchor (a
    pidfile/`state.json` mtime) must not grant the `starting` grace --
    no process exists, so that mtime is not evidence of life, it is a
    stale fact about a dead run. Fuzzes a handful of fresh anchors to
    pin the invariant generally, not just at one offset."""
    for age in (0.0, 1.0, 30.0, 59.0):
        row = _row(phase="hunt")
        now = 1_793_000_000.0
        b = B.build_brief(row, state={"phase": "hunt"}, events=None,
                           running=False, now=now, spawned_ts=now - age)
        assert b.status != "starting", f"age={age}"


def test_not_running_events_unreadable_has_its_own_next_move(tmp_path):
    """Finding 7, next_move half: an unreadable event stream with no
    process attached must get a next_move that names the actual problem
    (investigate the unreadable stream), not the generic clean-finish
    sentence that used to fall through underneath it."""
    def fake_read(path):
        if path.name == "state.json":
            return json.dumps({"phase": "hunt"})
        return None  # events.jsonl missing/unreadable

    b = B.brief_for_target("crashy2.com", targets_dir=tmp_path,
                            now=1_793_000_000.0, read_fn=fake_read,
                            is_running_fn=lambda d: False)
    assert b.status != "starting"
    assert "ilegível" in b.next_move or "eventos" in b.next_move
    assert "iniciar uma nova hunt" not in b.next_move
