"""Task 8 (docs/superpowers/plans/2026-10-24-request-corpus-pipeline.md):
per-stage corpus telemetry. A reader of events.jsonl must be able to tell
what each stage of the harvest -> probe -> rank pipeline produced and
dropped, without parsing prose -- a stage that truncates silently is
indistinguishable from one that found nothing.

Drives the real `orchestrator._phase_battery(rs)` entry point (the same one
`test_battery_corpus_wiring.py` exercises) with a real `EventLog`, then reads
back the single "corpus" subsystem event's detail dict.
"""
import amaterasu.agent.config as config_mod
import amaterasu.agent.corpus_rank as corpus_rank_mod
from amaterasu.agent import orchestrator as orch
from amaterasu.agent.blackboard import Apex
from amaterasu.agent.telemetry import EventLog


def _apex(tmp_path, host="example.com"):
    apex = Apex(tmp_path / "apex")
    apex.add_subdomain(host, live=True, tech=[])
    sd = apex.subdomain(host)
    sd.state["fingerprint"] = {"server": "nginx"}
    sd.save()
    return apex, sd


class _AllowAllGate:
    def allows(self, url):
        return True


class _Res:
    def __init__(self, stdout=""):
        self.stdout = stdout


class _FakeRunState:
    """Minimal duck-typed stand-in for `orchestrator.RunState` -- same shape
    `test_battery_corpus_wiring.py` uses, plus a real `elog`."""

    def __init__(self, apex, *, runner_fn, send_fn, elog):
        self.apex = apex
        self.gate = _AllowAllGate()
        self.runner_fn = runner_fn
        self.in_scope = ["example.com"]
        self.elog = elog
        self.battery_send_fn = send_fn

    def set_phase(self, phase):
        pass


def _runner_fn(tool, target, **kwargs):
    # gau contributes three distinct endpoints, each with two query params
    # (six injection points total); katana and waybackurls run and find
    # nothing -- must still show up as 0, not be absent.
    if tool == "gau":
        return _Res(stdout=(
            "http://example.com/a?id=1&foo=2\n"
            "http://example.com/b?x=1&y=2\n"
            "http://example.com/c?p=1&q=2\n"
        ))
    return _Res(stdout="")


def _send_fn(method, url, headers, body):
    return {"status": 200, "headers": {}, "body": "ok"}


def _corpus_event_detail(tmp_path, *, monkeypatch, budget=None):
    # No real sleeping: a slow per-host/apex rate ceiling must never make
    # this test actually wait.
    monkeypatch.setattr(config_mod, "RATE_PER_HOST_RPS", 10_000.0)
    monkeypatch.setattr(config_mod, "RATE_PER_APEX_RPS", 10_000.0)
    if budget is not None:
        monkeypatch.setattr(corpus_rank_mod, "CORPUS_BUDGET_PER_HOST", budget)

    apex, _sd = _apex(tmp_path)
    elog = EventLog(tmp_path / "run")
    rs = _FakeRunState(apex, runner_fn=_runner_fn, send_fn=_send_fn, elog=elog)

    orch._phase_battery(rs)

    events = [__import__("json").loads(l) for l in
              (tmp_path / "run" / "events.jsonl").read_text().splitlines()]
    corpus_events = [e["detail"] for e in events
                      if e.get("type") == "subsystem" and e.get("detail", {}).get("name") == "corpus"]
    assert len(corpus_events) == 1, corpus_events
    return corpus_events[0]


def test_corpus_event_carries_every_stage_count(tmp_path, monkeypatch):
    ev = _corpus_event_detail(tmp_path, monkeypatch=monkeypatch)
    assert {"harvested", "by_source", "deduped", "probed", "live", "dead",
            "ranked", "by_bucket", "generic_tail", "dropped_over_budget"} <= set(ev)


def test_counts_are_nonzero_and_internally_consistent(tmp_path, monkeypatch):
    ev = _corpus_event_detail(tmp_path, monkeypatch=monkeypatch)
    assert ev["harvested"] >= ev["deduped"] >= ev["probed"] >= ev["live"] > 0
    assert ev["ranked"] > 0
    assert sum(ev["by_bucket"].values()) + ev["generic_tail"] >= ev["ranked"]


def test_a_tool_that_contributed_nothing_is_visible_as_zero_not_absent(tmp_path, monkeypatch):
    ev = _corpus_event_detail(tmp_path, monkeypatch=monkeypatch)
    assert ev["by_source"]["katana"] == 0


def test_dropped_over_budget_is_reported_when_the_corpus_exceeds_the_budget(tmp_path, monkeypatch):
    ev = _corpus_event_detail(tmp_path, monkeypatch=monkeypatch, budget=1)
    assert ev["dropped_over_budget"] > 0


def test_pacer_wait_time_is_reported(tmp_path, monkeypatch):
    ev = _corpus_event_detail(tmp_path, monkeypatch=monkeypatch)
    assert ev["paced_waits_s"] >= 0.0


# --- Fix round 1 (findings 1/2/3/4/5/6/7/8/9/10) ---------------------------
#
# The predecessor only emitted the "corpus" subsystem event on the
# all-succeeded happy path. Every test below drives the real
# `orch._phase_battery(rs)` entry point (or `orch._build_corpus_items_by_host`
# directly) through a non-happy exit and asserts the event still fires, with
# the right counters -- each one would FAIL against the pre-fix code, which
# returned `{}` before ever reaching the `elog.emit` call (or, for the
# telemetry-fault case, swallowed the already-computed corpus).

def _events(tmp_path, elog):
    import json
    return [json.loads(l) for l in
            (tmp_path / "run" / "events.jsonl").read_text().splitlines()]


def _corpus_events(tmp_path, elog):
    return [e["detail"] for e in _events(tmp_path, elog)
            if e.get("type") == "subsystem" and e.get("detail", {}).get("name") == "corpus"]


def test_empty_harvest_still_emits_a_corpus_event(tmp_path, monkeypatch):
    """Finding 1/4/6/9: every harvest tool returns empty stdout -- the
    pre-fix `if not records: return {}` at the empty-harvest branch skipped
    the emit entirely, so events.jsonl had zero corpus events. This must now
    emit one event with harvested=0 and reason='no_records', not silence."""
    monkeypatch.setattr(config_mod, "RATE_PER_HOST_RPS", 10_000.0)
    monkeypatch.setattr(config_mod, "RATE_PER_APEX_RPS", 10_000.0)
    apex, _sd = _apex(tmp_path)
    elog = EventLog(tmp_path / "run")
    rs = _FakeRunState(apex, runner_fn=lambda tool, target, **kw: _Res(stdout=""),
                        send_fn=_send_fn, elog=elog)
    orch._phase_battery(rs)
    events = _corpus_events(tmp_path, elog)
    assert len(events) == 1, events
    assert events[0]["harvested"] == 0
    assert events[0]["reason"] == "no_records"


def test_all_tools_failing_reports_dispatch_failed_not_absent(tmp_path, monkeypatch):
    """Finding 1/3/6/10: when every harvest tool raises (binary missing,
    timed out), the pre-fix code emitted nothing (no_records early-return)
    AND dropped `dispatch_failed` from the detail dict even on the happy
    path. This must emit with dispatch_failed > 0, distinguishing "every
    tool crashed" from "every tool ran clean and found nothing"."""
    monkeypatch.setattr(config_mod, "RATE_PER_HOST_RPS", 10_000.0)
    monkeypatch.setattr(config_mod, "RATE_PER_APEX_RPS", 10_000.0)

    def _raising_runner(tool, target, **kwargs):
        raise RuntimeError(f"{tool} binary missing / timed out")

    apex, _sd = _apex(tmp_path)
    elog = EventLog(tmp_path / "run")
    rs = _FakeRunState(apex, runner_fn=_raising_runner, send_fn=_send_fn, elog=elog)
    orch._phase_battery(rs)
    events = _corpus_events(tmp_path, elog)
    assert len(events) == 1, events
    assert events[0]["dispatch_failed"] > 0
    assert events[0]["reason"] == "no_records"


def test_no_subdomains_emits_corpus_event_with_no_hosts_reason(tmp_path, monkeypatch):
    """Finding 4: a run with zero enumerated subdomains hit the earliest
    `if not hosts: return {}` with no emit at all. Must now emit one event
    tagged reason='no_hosts' so it reads differently from a harvest that ran
    and found nothing."""
    from amaterasu.agent.blackboard import Apex
    monkeypatch.setattr(config_mod, "RATE_PER_HOST_RPS", 10_000.0)
    monkeypatch.setattr(config_mod, "RATE_PER_APEX_RPS", 10_000.0)
    apex = Apex(tmp_path / "apex")  # no add_subdomain call
    elog = EventLog(tmp_path / "run")
    rs = _FakeRunState(apex, runner_fn=_runner_fn, send_fn=_send_fn, elog=elog)
    orch._phase_battery(rs)
    events = _corpus_events(tmp_path, elog)
    assert len(events) == 1, events
    assert events[0]["reason"] == "no_hosts"
    assert events[0]["harvested"] == 0


def test_mid_pipeline_exception_emits_error_and_returns_empty(tmp_path, monkeypatch):
    """Finding 2/4/5/6/8: a raise anywhere after the harvest (here,
    `probe_corpus` itself) must still produce a corpus event -- carrying
    `error=repr(exc)` -- and `_build_corpus_items_by_host` must still return
    `{}` (fail-open for the battery), not propagate the exception."""
    import amaterasu.agent.corpus_probe as corpus_probe_mod
    monkeypatch.setattr(config_mod, "RATE_PER_HOST_RPS", 10_000.0)
    monkeypatch.setattr(config_mod, "RATE_PER_APEX_RPS", 10_000.0)

    def _boom(*a, **kw):
        raise RuntimeError("probe exploded")

    monkeypatch.setattr(corpus_probe_mod, "probe_corpus", _boom)
    apex, _sd = _apex(tmp_path)
    elog = EventLog(tmp_path / "run")
    rs = _FakeRunState(apex, runner_fn=_runner_fn, send_fn=_send_fn, elog=elog)
    from amaterasu.agent.pacer import Pacer
    pacer = Pacer(per_host_rps=10_000, per_apex_rps=10_000, sleep_fn=lambda s: None)
    out = orch._build_corpus_items_by_host(rs, pacer=pacer, send_fn=_send_fn)
    assert out == {}
    events = _corpus_events(tmp_path, elog)
    assert len(events) == 1, events
    assert "probe exploded" in events[0]["error"]


def test_telemetry_failure_never_discards_the_computed_corpus(tmp_path, monkeypatch):
    """Finding 2/5/8: the event emit used to sit INSIDE the same fail-open
    try/except that builds `out`, so a raising `elog.emit` discarded the
    whole ranked corpus. A raising emit must now only fail to log, never
    change what `_build_corpus_items_by_host` returns."""
    monkeypatch.setattr(config_mod, "RATE_PER_HOST_RPS", 10_000.0)
    monkeypatch.setattr(config_mod, "RATE_PER_APEX_RPS", 10_000.0)
    apex, _sd = _apex(tmp_path)

    class _BoomLog:
        def emit(self, *a, **kw):
            raise RuntimeError("elog exploded")

    rs = _FakeRunState(apex, runner_fn=_runner_fn, send_fn=_send_fn, elog=_BoomLog())
    from amaterasu.agent.pacer import Pacer
    pacer = Pacer(per_host_rps=10_000, per_apex_rps=10_000, sleep_fn=lambda s: None)
    out = orch._build_corpus_items_by_host(rs, pacer=pacer, send_fn=_send_fn)
    assert out, "a raising elog.emit must not discard the already-ranked corpus"


def test_merge_stats_are_surfaced_in_the_event(tmp_path, monkeypatch):
    """Finding 1/10: `harvest_requests`' own `stats['merge']` (skipped/merged
    from its internal `corpus.merge` call) and this function's cross-batch
    merge must both land in the emitted detail as merge_skipped/
    merge_collapsed, not be silently dropped."""
    ev = _corpus_event_detail(tmp_path, monkeypatch=monkeypatch)
    assert "merge_skipped" in ev and "merge_collapsed" in ev
    assert ev["merge_skipped"] >= 0 and ev["merge_collapsed"] >= 0


def test_dispatch_failed_and_ffuf_calls_in_event(tmp_path, monkeypatch):
    """Finding 3/10: both counters are accumulated in `harvest_stats` but the
    pre-fix emit dict omitted them entirely."""
    ev = _corpus_event_detail(tmp_path, monkeypatch=monkeypatch)
    assert "dispatch_failed" in ev
    assert "ffuf_calls" in ev


def test_pre_send_refusal_is_not_miscounted_as_dead_or_probed(tmp_path, monkeypatch):
    """Finding 7 (round 1) / finding 6 (round 2): a row refused BEFORE any
    send (out-of-scope/malformed-url) must not inflate `probed` (real
    request volume) nor collapse into `dead` (a row that WAS sent and came
    back neither live nor refused). It must land only in `not_sent`.

    Round-1 fix hand-built fake rows with the same `refused` string literals
    the orchestrator classified against, so the test passed even though the
    orchestrator and `corpus_probe._probe_one` held the refusal vocabulary
    independently -- a rename in either place would have silently drifted
    and nothing here would have gone red. This now drives the REAL
    `corpus_probe._probe_one` for the two pre-send cases, and the real
    `_build_corpus_items_by_host` reads `row["sent"]` (set by `_probe_one`
    itself, not re-derived from a `refused` string) rather than any
    orchestrator-side classification at all."""
    import amaterasu.agent.corpus_probe as corpus_probe_mod
    from amaterasu.agent.corpus import RequestRecord, from_url

    class _DenyGate:
        def allows(self, url):
            return False

    class _AllowGate:
        def allows(self, url):
            return True

    def _ok_send(method, url, headers, body):
        return {"status": 200, "headers": {}, "body": "ok"}

    malformed = RequestRecord(method="GET", url="not-a-url", query_params={"id": "1"})
    out_of_scope = from_url("http://out.example.com/a?id=1", source="gau")

    malformed_row = corpus_probe_mod._probe_one(
        malformed, send_fn=_ok_send, scope_gate=_AllowGate(), pacer=None)
    oos_row = corpus_probe_mod._probe_one(
        out_of_scope, send_fn=_ok_send, scope_gate=_DenyGate(), pacer=None)
    assert malformed_row["refused"] == "malformed-url"
    assert malformed_row["sent"] is False
    assert oos_row["refused"] == "out-of-scope"
    assert oos_row["sent"] is False

    def _rec():
        return from_url("http://example.com/a?id=1", source="gau")

    live_row = {"record": _rec(), "live": True, "refused": None, "param_echo": False,
                "sent": True, "baseline_sent": True}
    # A `probe-error:*` raised by a PRE-send seam (`probe_corpus`'s own
    # except around pacer.acquire/scope_gate.allows) -- fix-round finding 2:
    # this must land in `not_sent`, not `probed`+`probe_refused`, exactly
    # because `sent` is False, never because its `refused` string happens to
    # be absent from some hardcoded set.
    probe_error_row = {"record": _rec(), "live": False,
                        "refused": "probe-error:RuntimeError", "param_echo": False,
                        "sent": False, "baseline_sent": False}
    egress_dead_row = {"record": _rec(), "live": False, "refused": "egress-leak",
                        "param_echo": False, "sent": True, "baseline_sent": False}
    dead_row = {"record": _rec(), "live": False, "refused": None, "param_echo": False,
                "sent": True, "baseline_sent": False}

    def _fake_probe(records, *, send_fn, scope_gate, pacer=None, cap=None, stats=None):
        return [live_row, malformed_row, oos_row, probe_error_row, egress_dead_row, dead_row]

    monkeypatch.setattr(corpus_probe_mod, "probe_corpus", _fake_probe)
    monkeypatch.setattr(config_mod, "RATE_PER_HOST_RPS", 10_000.0)
    monkeypatch.setattr(config_mod, "RATE_PER_APEX_RPS", 10_000.0)
    apex, _sd = _apex(tmp_path)
    elog = EventLog(tmp_path / "run")
    rs = _FakeRunState(apex, runner_fn=_runner_fn, send_fn=_send_fn, elog=elog)
    from amaterasu.agent.pacer import Pacer
    pacer = Pacer(per_host_rps=10_000, per_apex_rps=10_000, sleep_fn=lambda s: None)
    orch._build_corpus_items_by_host(rs, pacer=pacer, send_fn=_send_fn)
    ev = _corpus_events(tmp_path, elog)[0]
    # 6 rows total; 3 never sent (malformed, out-of-scope, probe-error), so
    # only 3 were actually sent.
    assert ev["not_sent"] == 3
    assert ev["probed"] == 3
    # Of the 3 sent: 1 live (+1 baseline leg -> requests_sent counts both),
    # 1 post-send-refused (egress-leak, NOT dead), 1 truly dead (sent,
    # answered, not live, not refused).
    assert ev["live"] == 1
    assert ev["dead"] == 1
    assert ev["probe_refused"] == 1
    assert ev["requests_sent"] == 4


# --- Fix round 2 (findings 1/2/3/4/5/6/7/8/9) --------------------------------
#
# Round 1 fixed the easy half of each finding (move the emit outside the
# fail-open try, add the counters) but left the harder half unfixed. Every
# test below would FAIL against the round-1 code.

def test_injection_points_fault_does_not_discard_the_already_ranked_corpus(tmp_path, monkeypatch):
    """Finding 1 (round 2): the `dropped_over_budget` telemetry computation
    (`corpus.injection_points` over each live row) used to run INSIDE the
    same try/except that builds `out`, so a bug there raised past the
    per-host loop and the outer handler reset `out` -- discarding a corpus
    that had already been probed and ranked -- while `detail` was still `{}`,
    so the emitted event read harvested=1/probed=0/live=0/ranked=0 despite
    real probe traffic having been sent. The fault must now be isolated:
    `out` keeps its ranked hosts, `detail` carries the real stage counts, and
    only `dropped_over_budget` degrades (to the string "unknown")."""
    import amaterasu.agent.corpus as corpus_mod

    def _boom(rec):
        raise ValueError("injection_points exploded")

    monkeypatch.setattr(corpus_mod, "injection_points", _boom)
    monkeypatch.setattr(config_mod, "RATE_PER_HOST_RPS", 10_000.0)
    monkeypatch.setattr(config_mod, "RATE_PER_APEX_RPS", 10_000.0)
    apex, _sd = _apex(tmp_path)
    elog = EventLog(tmp_path / "run")
    rs = _FakeRunState(apex, runner_fn=_runner_fn, send_fn=_send_fn, elog=elog)
    from amaterasu.agent.pacer import Pacer
    pacer = Pacer(per_host_rps=10_000, per_apex_rps=10_000, sleep_fn=lambda s: None)
    out = orch._build_corpus_items_by_host(rs, pacer=pacer, send_fn=_send_fn)
    assert out, "a telemetry-only fault must not discard the already-ranked corpus"

    ev = _corpus_events(tmp_path, elog)[0]
    assert ev["harvested"] > 0
    assert ev["deduped"] > 0
    assert ev["probed"] > 0
    assert ev["live"] > 0
    assert ev["ranked"] > 0
    assert ev["dropped_over_budget"] == "unknown"
    assert "error" not in ev


def test_no_records_with_dispatch_failed_stamps_an_error_for_health_report(tmp_path, monkeypatch):
    """Finding 3/9 (round 2): eval/health_report.py's Spec("corpus") only
    escalates to ERROR when `detail.error` is set, and FIRED whenever any
    matching event exists -- so a harvest where every tool failed (binaries
    missing) graded FIRED/healthy identically to a corpus that shipped 1200
    ranked items. The orchestrator must stamp an `error` whenever hosts
    genuinely existed but ranked==0, so health_report's existing ERROR
    branch catches it without the grader having to special-case corpus."""
    monkeypatch.setattr(config_mod, "RATE_PER_HOST_RPS", 10_000.0)
    monkeypatch.setattr(config_mod, "RATE_PER_APEX_RPS", 10_000.0)

    def _raising_runner(tool, target, **kwargs):
        raise RuntimeError(f"{tool} binary missing")

    apex, _sd = _apex(tmp_path)
    elog = EventLog(tmp_path / "run")
    rs = _FakeRunState(apex, runner_fn=_raising_runner, send_fn=_send_fn, elog=elog)
    orch._phase_battery(rs)
    ev = _corpus_events(tmp_path, elog)[0]
    assert ev["reason"] == "no_records"
    assert ev["ranked"] == 0
    assert "error" in ev and "ranked" in ev["error"]


def test_no_hosts_does_not_stamp_an_error(tmp_path, monkeypatch):
    """Finding 3/9 (round 2), negative case: zero enumerated subdomains means
    corpus had no input of its own to act on -- that is not corpus's own
    defect (upstream recon/fingerprint already alarm on it), so this must
    stay FIRED, not ERROR."""
    monkeypatch.setattr(config_mod, "RATE_PER_HOST_RPS", 10_000.0)
    monkeypatch.setattr(config_mod, "RATE_PER_APEX_RPS", 10_000.0)
    apex = Apex(tmp_path / "apex")
    elog = EventLog(tmp_path / "run")
    rs = _FakeRunState(apex, runner_fn=_runner_fn, send_fn=_send_fn, elog=elog)
    orch._phase_battery(rs)
    ev = _corpus_events(tmp_path, elog)[0]
    assert ev["reason"] == "no_hosts"
    assert "error" not in ev


def test_per_host_probe_cap_truncation_is_counted_not_silent(tmp_path, monkeypatch):
    """Finding 4/8 (round 2): the per-host probe cap (`PROBE_CAP_PER_HOST`)
    used to truncate the corpus with no counter anywhere -- `deduped -
    probed - not_sent` was the only way to recover the drop, and that
    subtraction is not attributable against `probe_corpus`'s own internal
    merge. `probe_cap_dropped` must now report it directly, counted inside
    `probe_corpus` where the truncation happens."""
    import amaterasu.agent.corpus_probe as corpus_probe_mod
    monkeypatch.setattr(corpus_probe_mod, "PROBE_CAP_PER_HOST", 1)
    ev = _corpus_event_detail(tmp_path, monkeypatch=monkeypatch)
    assert ev["probe_cap_dropped"] > 0
