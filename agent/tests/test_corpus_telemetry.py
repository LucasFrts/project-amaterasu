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

    def __init__(self, apex, *, runner_fn, send_fn, elog, content_discovery_enabled=False):
        self.apex = apex
        self.gate = _AllowAllGate()
        self.runner_fn = runner_fn
        self.in_scope = ["example.com"]
        self.elog = elog
        self.battery_send_fn = send_fn
        self.content_discovery_enabled = content_discovery_enabled
        self.provider = None
        self.mock = True  # this fixture sends no real traffic; see _phase_battery's offline check
        # F4 (Stage-5 correction round, slice0): `_phase_battery` now reads
        # `rs.battery_refresh` to thread into `_battery_phase`'s `refresh=`.
        self.battery_refresh = False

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


def test_content_discovery_defaults_off_no_ffuf_dispatch_at_all(tmp_path, monkeypatch):
    """R1(i): fuzz_ok used to be hardcoded True for every core host, with no
    operator opt-in -- an autonomous run fired ffuf's active wordlist brute
    at a third-party target with no CLI flag able to stop it. The default
    (`content_discovery_enabled=False`, as `run()`'s own CLI default is
    `--content-discovery off`) must mean ffuf never dispatches, regardless
    of how many core-tier hosts exist."""
    ffuf_calls = []

    def runner_fn(tool, target, **kwargs):
        if tool == "ffuf":
            ffuf_calls.append(target)
        return _runner_fn(tool, target, **kwargs)

    apex, _sd = _apex(tmp_path)
    elog = EventLog(apex.dir)
    rs = _FakeRunState(apex, runner_fn=runner_fn, send_fn=_send_fn, elog=elog,
                       content_discovery_enabled=False)
    from amaterasu.agent.pacer import Pacer
    pacer = Pacer(per_host_rps=1000, per_apex_rps=1000, sleep_fn=lambda s: None)
    orch._build_corpus_items_by_host(rs, pacer=pacer, send_fn=_send_fn)
    assert ffuf_calls == []


def test_content_discovery_on_enables_ffuf_for_core_hosts(tmp_path, monkeypatch):
    """The flip side of the above -- with the flag explicitly on, the
    core-tier ffuf pass still fires (unchanged behavior once opted in)."""
    ffuf_calls = []

    def runner_fn(tool, target, **kwargs):
        if tool == "ffuf":
            ffuf_calls.append(target)
        return _runner_fn(tool, target, **kwargs)

    apex, _sd = _apex(tmp_path)
    elog = EventLog(apex.dir)
    rs = _FakeRunState(apex, runner_fn=runner_fn, send_fn=_send_fn, elog=elog,
                       content_discovery_enabled=True)
    from amaterasu.agent.pacer import Pacer
    pacer = Pacer(per_host_rps=1000, per_apex_rps=1000, sleep_fn=lambda s: None)
    orch._build_corpus_items_by_host(rs, pacer=pacer, send_fn=_send_fn)
    assert ffuf_calls != []


def test_resume_on_an_already_battered_apex_makes_zero_requests(tmp_path, monkeypatch):
    """R3: `_build_corpus_items_by_host` (called from `_phase_battery`)
    previously ran the WHOLE harvest -> probe -> rank pipeline for every
    subdomain BEFORE `_battery_phase`'s own already-battered skip
    (orchestrator.py:1555) ever got a chance to apply -- so an ordinary
    resume on an apex whose only host already has a battery brief spent a
    full archive harvest + (if content-discovery is on) ffuf pass + up to
    PROBE_CAP_PER_HOST live probes, then handed the result to a phase that
    discarded all of it. A resume must cost ZERO runner_fn/send_fn calls."""
    from amaterasu.agent import orchestrator as orch

    apex, sd = _apex(tmp_path)
    sd.set_battery({"confirmed_classes": [], "signals": [], "cleared_classes": [],
                   "staged_candidates": [], "results": []})

    runner_calls = []
    send_calls = []

    def runner_fn(tool, target, **kwargs):
        runner_calls.append(tool)
        return _runner_fn(tool, target, **kwargs)

    def send_fn(method, url, headers, body):
        send_calls.append(url)
        return {"status": 200, "headers": {}, "body": "ok"}

    elog = EventLog(apex.dir)
    rs = _FakeRunState(apex, runner_fn=runner_fn, send_fn=send_fn, elog=elog)
    orch._phase_battery(rs)
    assert runner_calls == [], f"resume dispatched tools: {runner_calls}"
    assert send_calls == [], f"resume sent requests: {send_calls}"


def test_resume_corpus_event_names_the_all_hosts_battered_reason(tmp_path, monkeypatch):
    """R3: the corpus event on a no-op resume must say WHY it did nothing
    (`reason="all_hosts_battered"`), distinct from `no_hosts` (no subdomains
    exist at all) -- the same honesty discipline the other early-exit
    reasons already have."""
    from amaterasu.agent import orchestrator as orch

    apex, sd = _apex(tmp_path)
    sd.set_battery({"confirmed_classes": [], "signals": [], "cleared_classes": [],
                   "staged_candidates": [], "results": []})

    elog = EventLog(tmp_path / "run")
    rs = _FakeRunState(apex, runner_fn=_runner_fn, send_fn=_send_fn, elog=elog)
    orch._phase_battery(rs)
    events = [__import__("json").loads(l) for l in
              (tmp_path / "run" / "events.jsonl").read_text().splitlines()]
    corpus_events = [e["detail"] for e in events
                      if e.get("type") == "subsystem" and e.get("detail", {}).get("name") == "corpus"]
    assert len(corpus_events) == 1, corpus_events
    assert corpus_events[0].get("reason") == "all_hosts_battered"


# --- R7: bound/sent, and the narrowed live>0-bound==0 error condition -----

def test_corpus_event_carries_bound_and_sent(tmp_path, monkeypatch):
    """R7: the event must carry bound/sent, computed from assemble()'s own
    corpus_bound/corpus_sent stats (read back from each battered host's
    scenario_stats) -- the one pair of numbers that would have surfaced
    R5/R6 being broken (bound>0, sent==0), instead of ranked=1200 alone
    reading as a triumph. _runner_fn's endpoints carry 'id'/'x'/'y'/etc,
    several of which match real seed templates -- both must be > 0."""
    ev = _corpus_event_detail(tmp_path, monkeypatch=monkeypatch)
    # "bound" counts DISTINCT corpus endpoints that matched >=1 template;
    # "sent" counts the resulting SCENARIOS (one endpoint can produce many,
    # across templates and payload/encoding variants), so sent can exceed
    # bound -- both just need to be genuinely non-zero here.
    assert ev["bound"] > 0
    assert ev["sent"] > 0


def test_live_surface_that_binds_nothing_stamps_an_error(tmp_path, monkeypatch):
    """R7's new, sharper defect signal: live>0 and bound==0 -- real,
    reachable surface existed and NOT ONE item bound a battery template.
    Unlike plain `ranked==0`/`harvested>0` (now degraded, not error), this
    is unambiguous evidence of a broken corpus->battery seam (R5/R6),
    independent of dispatch_failed/dispatch_refused/gate_denied."""
    monkeypatch.setattr(config_mod, "RATE_PER_HOST_RPS", 10_000.0)
    monkeypatch.setattr(config_mod, "RATE_PER_APEX_RPS", 10_000.0)

    def _unbindable_runner(tool, target, **kwargs):
        if tool == "gau":
            return _Res(stdout="http://example.com/a?zzzzz=1\n")
        return _Res(stdout="")

    apex, _sd = _apex(tmp_path)
    elog = EventLog(tmp_path / "run")
    rs = _FakeRunState(apex, runner_fn=_unbindable_runner, send_fn=_send_fn, elog=elog)
    orch._phase_battery(rs)
    ev = _corpus_events(tmp_path, elog)[0]
    assert ev["live"] > 0
    assert ev["bound"] == 0
    assert "error" in ev and "bound" in ev["error"]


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
    """Finding 1 (round 2), SUPERSEDED by Task 9's folded minor: the
    `dropped_over_budget` telemetry used to be the orchestrator re-running
    `corpus.injection_points` over each live row itself, isolated in its own
    try/except so a bug there couldn't discard the already-ranked `out`.
    Task 9 removed that re-derivation entirely -- `rank_corpus`'s own
    `stats=` out-param is now the one source of truth for this count (see
    `test_orchestrator_no_longer_calls_injection_points_for_dropped_over_budget`),
    so patching `corpus.injection_points` to explode no longer has any
    effect on this path at all: the corpus survives AND `dropped_over_budget`
    stays a real measured int, not "unknown"."""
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
    assert isinstance(ev["dropped_over_budget"], int)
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
    # R7: the message wording narrowed from "corpus produced zero ranked
    # items" to naming the actual stage-own defect (dispatch_failed) --
    # still an escalating `error`, just a more honest one.
    assert "error" in ev and "harvest call(s) failed" in ev["error"]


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


def test_one_dispatch_failure_with_healthy_ranked_corpus_does_not_stamp_error(tmp_path, monkeypatch):
    """Fix-round-2 findings 1/4/10: a single archive-tool dispatch failure
    (gau succeeds, waybackurls raises -- the common real-target case: a
    missing binary, a rate-limited or timed-out archive lookup) must NOT
    stamp `error` when the corpus still ranked fine. The round-1 condition
    (`dispatch_failed > 0` ORed in on its own) re-created ruling 1's exact
    false alarm, just restricted to the dispatch-failure path instead of
    the "no_records" path. Would fail against that condition: it stamps
    `error="corpus produced zero ranked items"` here even though `ranked`
    is 4, contradicting its own counter."""
    monkeypatch.setattr(config_mod, "RATE_PER_HOST_RPS", 10_000.0)
    monkeypatch.setattr(config_mod, "RATE_PER_APEX_RPS", 10_000.0)

    def _one_tool_raises(tool, target, **kwargs):
        if tool == "waybackurls":
            raise RuntimeError("waybackurls binary missing")
        return _runner_fn(tool, target, **kwargs)

    apex, _sd = _apex(tmp_path)
    elog = EventLog(tmp_path / "run")
    rs = _FakeRunState(apex, runner_fn=_one_tool_raises, send_fn=_send_fn, elog=elog)
    orch._phase_battery(rs)
    ev = _corpus_events(tmp_path, elog)[0]
    assert ev["ranked"] > 0
    assert ev["dispatch_failed"] > 0
    assert "error" not in ev
    assert "degraded" in ev


def test_one_dispatch_failure_with_healthy_ranked_corpus_grades_fired(tmp_path, monkeypatch):
    """Same scenario, asserted through the real consumer
    `eval/health_report.py`: must grade FIRED, never ERROR, or the one
    alarm meant to flag a genuinely dead corpus trains the operator to
    ignore it on every real engagement (dispatch_failed > 0 is the common
    state on a real target, not a corner case)."""
    import json
    from amaterasu.eval import health_report
    monkeypatch.setattr(config_mod, "RATE_PER_HOST_RPS", 10_000.0)
    monkeypatch.setattr(config_mod, "RATE_PER_APEX_RPS", 10_000.0)

    def _one_tool_raises(tool, target, **kwargs):
        if tool == "waybackurls":
            raise RuntimeError("waybackurls binary missing")
        return _runner_fn(tool, target, **kwargs)

    apex, _sd = _apex(tmp_path)
    elog = EventLog(tmp_path / "run")
    rs = _FakeRunState(apex, runner_fn=_one_tool_raises, send_fn=_send_fn, elog=elog)
    orch._phase_battery(rs)
    events = [json.loads(l) for l in
              (tmp_path / "run" / "events.jsonl").read_text().splitlines()]
    graded = health_report.grade(events)
    assert graded["corpus"]["status"] == health_report.FIRED


def test_mid_pipeline_exception_leaves_uncomputed_counters_absent_not_zero(tmp_path, monkeypatch):
    """Fix-round-2 finding 7: `full_detail` used to pre-seed every
    downstream counter (deduped/probed/requests_sent/live/dead/ranked/
    by_bucket/generic_tail/dropped_over_budget/...) to a literal 0, so no
    orchestrator-emitted event could ever omit one -- even for a stage that
    never ran, which would understate real wire traffic already generated
    against the target as a measured zero (e.g. `requests_sent: 0` after
    probes already hit it). `probe_corpus` runs to completion here (so
    `probed`/`requests_sent`/`live`/`dead` ARE computed and must survive),
    then `_host_of` (used only to bucket rows by host for the per-host rank
    loop) raises -- the rank loop never runs, so `ranked`/`by_bucket`/
    `generic_tail`/`dropped_over_budget` must be ABSENT, not 0."""
    import amaterasu.agent.corpus_probe as corpus_probe_mod
    monkeypatch.setattr(config_mod, "RATE_PER_HOST_RPS", 10_000.0)
    monkeypatch.setattr(config_mod, "RATE_PER_APEX_RPS", 10_000.0)

    # `orchestrator._build_corpus_items_by_host` binds its own
    # `_corpus_host_of` EARLY (`from corpus_probe import _host_of as
    # _corpus_host_of`, at the top of its try block, before `probe_corpus`
    # is ever called) while `probe_corpus`'s OWN internal `_host_of` usage
    # (cap bucketing, per-record pacer host) is a late, unqualified lookup
    # at call time. So: make `_host_of` raise now (the orchestrator's early
    # import captures the raising function); the `probe_corpus` wrapper
    # restores the real one right as it starts, so its own internal usage
    # -- and the real probed rows this test still needs -- is unaffected.
    # Only the orchestrator's own by_host-bucketing loop, which runs AFTER
    # `probe_corpus` returns, ends up calling the still-raising function it
    # bound early.
    real_host_of = corpus_probe_mod._host_of
    real_probe_corpus = corpus_probe_mod.probe_corpus

    def _host_of_raises(url):
        raise RuntimeError("_host_of exploded mid-pipeline")

    def _probe_corpus_wrapper(records, **kwargs):
        monkeypatch.setattr(corpus_probe_mod, "_host_of", real_host_of)
        return real_probe_corpus(records, **kwargs)

    monkeypatch.setattr(corpus_probe_mod, "_host_of", _host_of_raises)
    monkeypatch.setattr(corpus_probe_mod, "probe_corpus", _probe_corpus_wrapper)
    apex, _sd = _apex(tmp_path)
    elog = EventLog(tmp_path / "run")
    rs = _FakeRunState(apex, runner_fn=_runner_fn, send_fn=_send_fn, elog=elog)
    orch._phase_battery(rs)
    ev = _corpus_events(tmp_path, elog)[0]
    for key in ("probed", "requests_sent", "live", "dead", "not_sent",
                "probe_refused", "deduped"):
        assert key in ev, f"{key} ran before the raise and must survive"
    for key in ("ranked", "by_bucket", "generic_tail", "dropped_over_budget"):
        assert key not in ev, f"{key} never ran and must be absent, not a measured 0"
    assert "error" in ev


# --- Task 9 (controller ruling, 2026-10-24): close the two Task 8 survivors --
#
# Ruling 1: the dead-corpus alarm fired on the normal case (`reason ==
# "no_records"` with `dispatch_failed == 0` -- a clean-but-empty harvest,
# e.g. every `--mock` run) because the old condition excluded only
# `no_hosts`. Ruling 2: the ranking counters (`ranked`/`by_bucket`/
# `generic_tail`/`dropped_over_budget`) were assigned into `detail` only
# AFTER the `for host, host_rows in by_host.items()` loop closed, so a raise
# from `rank_corpus` on any host after the first left the emitted `ranked`
# at 0 even though `out` already held a real ranked corpus for host 1.
# Folded minors: `rank_corpus(stats=...)` must report its own expansion
# counts rather than the orchestrator re-deriving `dropped_over_budget` via
# a second `injection_points` expansion; a raising `elog.emit` must not sit
# inside the fail-open `try` around the harvest/probe/rank computation (it
# already doesn't -- the round-1/2 fix moved it out -- but a corpus bug must
# never discard a fully-built corpus via a `paced_waits_s` coercion crash
# either); `cost_report._format` must aggregate multiple `corpus` events
# instead of keeping only the last, and must render a missing counter as
# `?` rather than `0`.

def test_clean_empty_harvest_does_not_stamp_error(tmp_path, monkeypatch):
    """Ruling 1: a clean-but-empty harvest (every tool ran, found nothing --
    `reason == 'no_records'`, `dispatch_failed == 0`) is the NORMAL state for
    every `--mock` run (CLAUDE.md sanctions `--mock` as the pipeline-wiring
    gate) and for a real target with no gau/waybackurls archive history. If
    this branch still stamps `error` on it, the alarm fires on every such
    run and a genuine corpus break becomes indistinguishable from the
    expected offline outcome -- training the operator to ignore it."""
    monkeypatch.setattr(config_mod, "RATE_PER_HOST_RPS", 10_000.0)
    monkeypatch.setattr(config_mod, "RATE_PER_APEX_RPS", 10_000.0)
    apex, _sd = _apex(tmp_path)
    elog = EventLog(tmp_path / "run")
    rs = _FakeRunState(apex, runner_fn=lambda tool, target, **kw: _Res(stdout=""),
                        send_fn=_send_fn, elog=elog)
    orch._phase_battery(rs)
    ev = _corpus_events(tmp_path, elog)[0]
    assert ev["reason"] == "no_records"
    assert ev["dispatch_failed"] == 0
    assert "error" not in ev


def test_clean_empty_harvest_grades_fired_not_error(tmp_path, monkeypatch):
    """Ruling 1, asserted through the real consumer: eval/health_report.py's
    `grade()` must not read this as ERROR -- that escalation is what turned
    the normal offline outcome into a false alarm."""
    import json
    from amaterasu.eval import health_report
    monkeypatch.setattr(config_mod, "RATE_PER_HOST_RPS", 10_000.0)
    monkeypatch.setattr(config_mod, "RATE_PER_APEX_RPS", 10_000.0)
    apex, _sd = _apex(tmp_path)
    elog = EventLog(tmp_path / "run")
    rs = _FakeRunState(apex, runner_fn=lambda tool, target, **kw: _Res(stdout=""),
                        send_fn=_send_fn, elog=elog)
    orch._phase_battery(rs)
    events = [json.loads(l) for l in
              (tmp_path / "run" / "events.jsonl").read_text().splitlines()]
    graded = health_report.grade(events)
    assert graded["corpus"]["status"] != health_report.ERROR
    assert graded["corpus"]["status"] == health_report.FIRED


def test_harvested_but_zero_ranked_is_degraded_not_error(tmp_path, monkeypatch):
    """R7 supersedes Ruling 1's "positive case retained": hosts existed,
    harvest produced records, every probed record came back dead (the
    ordinary mostly-dead-archive-history outcome -- indistinguishable here
    from a genuine break without a sharper signal) -- `ranked == 0` alone,
    with no dispatch failure/refusal/gate-denial and no live surface that
    failed to bind, is no longer escalating on its own (that was Ruling 1's
    exact false-alarm shape, just narrowed to the harvested/ranked pair
    instead of harvested alone). It is now a non-escalating `degraded`
    note with the counters still visible."""
    import amaterasu.agent.corpus_probe as corpus_probe_mod
    monkeypatch.setattr(config_mod, "RATE_PER_HOST_RPS", 10_000.0)
    monkeypatch.setattr(config_mod, "RATE_PER_APEX_RPS", 10_000.0)

    def _all_dead(records, *, send_fn, scope_gate, pacer=None, cap=None, stats=None):
        return [{"record": r, "live": False, "refused": None, "param_echo": False,
                  "sent": True, "baseline_sent": False} for r in records]

    monkeypatch.setattr(corpus_probe_mod, "probe_corpus", _all_dead)
    apex, _sd = _apex(tmp_path)
    elog = EventLog(tmp_path / "run")
    rs = _FakeRunState(apex, runner_fn=_runner_fn, send_fn=_send_fn, elog=elog)
    orch._phase_battery(rs)
    ev = _corpus_events(tmp_path, elog)[0]
    assert ev["ranked"] == 0
    assert ev["harvested"] > 0
    assert "error" not in ev
    assert "degraded" in ev and "ranked" in ev["degraded"]


def test_rank_corpus_raising_on_second_host_leaves_ranked_matching_out(tmp_path, monkeypatch):
    """Ruling 2: `rank_corpus` raises on the SECOND host. The already-ranked
    first host must survive in `out` (round-2 fix), AND the emitted `ranked`
    count must equal the number of items actually present in `out` -- not
    0, which is what the pre-Task-9 code emitted because the counters were
    assigned only after the per-host loop closed. The faulted host's
    `dropped_over_budget` contribution must read 'unknown', never a hard 0
    that reads as a measured zero."""
    import amaterasu.agent.corpus_rank as corpus_rank_mod
    monkeypatch.setattr(config_mod, "RATE_PER_HOST_RPS", 10_000.0)
    monkeypatch.setattr(config_mod, "RATE_PER_APEX_RPS", 10_000.0)

    apex = Apex(tmp_path / "apex")
    for host in ("a.example.com", "b.example.com"):
        apex.add_subdomain(host, live=True, tech=[])
        sd = apex.subdomain(host)
        sd.state["fingerprint"] = {"server": "nginx"}
        sd.save()

    def _two_host_runner(tool, target, **kwargs):
        # `target` is already a full URL for gau (`target_url(h)`, e.g.
        # "https://a.example.com") or a bare host for waybackurls -- never
        # re-wrap it in another scheme.
        if tool == "gau":
            base = target if "://" in target else f"https://{target}"
            return _Res(stdout=f"{base}/a?id=1&foo=2\n{base}/b?x=1&y=2\n")
        return _Res(stdout="")

    real_rank_corpus = corpus_rank_mod.rank_corpus
    calls = {"n": 0}

    def _raise_on_second(rows, *, budget, **kwargs):
        calls["n"] += 1
        if calls["n"] == 2:
            raise ValueError("rank_corpus exploded on host 2")
        # Forward **kwargs (including `stats=`, what the orchestrator
        # actually passes) so host 1 gets REAL stats -- fix-round finding 3:
        # the old stub dropped `stats=` here, which left host 1's
        # `host_stats` empty and flipped `dropped_over_budget_unknown` via
        # the UNRELATED "host_stats missing dropped_over_budget" branch,
        # not via host 2's fault. That made the "unknown" assertion below
        # theatre -- it passed even with the orchestrator's except-branch
        # fix deleted. Forwarding `stats=` means the assertion is driven
        # only by the fault path.
        return real_rank_corpus(rows, budget=budget, **kwargs)

    monkeypatch.setattr(corpus_rank_mod, "rank_corpus", _raise_on_second)

    elog = EventLog(tmp_path / "run")
    rs = _FakeRunState(apex, runner_fn=_two_host_runner, send_fn=_send_fn, elog=elog)
    from amaterasu.agent.pacer import Pacer
    pacer = Pacer(per_host_rps=10_000, per_apex_rps=10_000, sleep_fn=lambda s: None)
    out = orch._build_corpus_items_by_host(rs, pacer=pacer, send_fn=_send_fn)

    # Exactly one host ranked (the other raised) -- the ranked-items count
    # actually present in `out` must match what the event reports.
    actual_ranked = sum(len(v) for v in out.values())
    assert actual_ranked > 0

    ev = _corpus_events(tmp_path, elog)[0]
    assert ev["ranked"] == actual_ranked
    assert ev["dropped_over_budget"] == "unknown"


def test_rank_corpus_raising_on_only_host_emits_unknown_not_hard_zero(tmp_path, monkeypatch):
    """Fix-round-2 findings 5/8/12, the harder case: `rank_corpus` raises
    on the ONLY host (or, equivalently, the LAST host with no successful
    host after it to re-publish the flag). Before this fix, the except
    branch set `dropped_over_budget_unknown = True` and then `continue`d
    straight past the `detail[...] =` assignments, so with no later
    successful host nothing ever translated that flag into the emitted
    event -- `full_detail`'s hard-coded 0 default won, and the event read
    `dropped_over_budget: 0` / `ranked: 0` / `by_bucket: {}` as measured
    zeros for a host whose ranking never ran at all. Would fail without the
    `_publish_rank_detail()` call in the except branch."""
    monkeypatch.setattr(config_mod, "RATE_PER_HOST_RPS", 10_000.0)
    monkeypatch.setattr(config_mod, "RATE_PER_APEX_RPS", 10_000.0)

    def _always_raise(rows, *, budget, **kwargs):
        raise ValueError("rank_corpus exploded on the only host")

    monkeypatch.setattr(corpus_rank_mod, "rank_corpus", _always_raise)
    apex, _sd = _apex(tmp_path)
    elog = EventLog(tmp_path / "run")
    rs = _FakeRunState(apex, runner_fn=_runner_fn, send_fn=_send_fn, elog=elog)
    orch._phase_battery(rs)
    ev = _corpus_events(tmp_path, elog)[0]
    assert ev["dropped_over_budget"] == "unknown"


def test_rank_corpus_stats_out_param_populates_five_counters():
    """Folded minor: `rank_corpus` must report its own expansion counts
    through a `stats: dict | None` out-parameter (the shape
    `recon_dispatch.harvest_requests(stats=...)`/`corpus.merge(stats=...)`
    already use) -- `candidates`, `selected`, `dropped_over_budget`,
    `by_bucket`, `generic_tail` -- so a caller never has to re-derive the
    drop count by re-running `corpus.injection_points` over the live rows."""
    from amaterasu.agent.corpus import from_url
    from amaterasu.agent.corpus_rank import rank_corpus

    rows = []
    for i in range(5):
        rec = from_url(f"http://example.com/p{i}?id={i}&foo=bar", source="gau")
        rows.append({"record": rec, "live": True, "param_echo": False})

    stats: dict = {}
    ranked = rank_corpus(rows, budget=1, stats=stats)
    assert ranked, "budget=1 must still select at least one item"
    assert {"candidates", "selected", "dropped_over_budget", "by_bucket",
            "generic_tail"} <= set(stats)
    assert stats["selected"] == len(ranked)
    assert stats["candidates"] > stats["selected"]
    assert stats["dropped_over_budget"] == stats["candidates"] - stats["selected"]


def test_orchestrator_no_longer_calls_injection_points_for_dropped_over_budget(tmp_path, monkeypatch):
    """Folded minor, asserted as a non-call: with `rank_corpus`'s own
    `stats=` now carrying `dropped_over_budget`, the orchestrator must stop
    re-expanding `corpus.injection_points` over the live rows to compute it.
    Monkeypatch `injection_points` to raise -- the drop count must still be
    correct, proving the orchestrator no longer calls it for this purpose."""
    import amaterasu.agent.corpus as corpus_mod
    monkeypatch.setattr(config_mod, "RATE_PER_HOST_RPS", 10_000.0)
    monkeypatch.setattr(config_mod, "RATE_PER_APEX_RPS", 10_000.0)
    monkeypatch.setattr(corpus_rank_mod, "CORPUS_BUDGET_PER_HOST", 1)

    def _boom(rec):
        raise ValueError("injection_points must not be called here anymore")

    monkeypatch.setattr(corpus_mod, "injection_points", _boom)
    apex, _sd = _apex(tmp_path)
    elog = EventLog(tmp_path / "run")
    rs = _FakeRunState(apex, runner_fn=_runner_fn, send_fn=_send_fn, elog=elog)
    orch._phase_battery(rs)
    ev = _corpus_events(tmp_path, elog)[0]
    assert ev["ranked"] > 0
    assert ev["dropped_over_budget"] != "unknown"
    assert ev["dropped_over_budget"] > 0


def test_raising_elog_emit_still_returns_the_ranked_corpus_via_phase_battery(tmp_path, monkeypatch):
    """Folded minor: a telemetry-emit fault must never degrade the battery
    phase -- re-asserted through the real `_phase_battery` entry point
    (the unit-level version already lives in
    `test_telemetry_failure_never_discards_the_computed_corpus` above)."""
    monkeypatch.setattr(config_mod, "RATE_PER_HOST_RPS", 10_000.0)
    monkeypatch.setattr(config_mod, "RATE_PER_APEX_RPS", 10_000.0)
    apex, _sd = _apex(tmp_path)

    class _BoomLog:
        def emit(self, *a, **kw):
            raise RuntimeError("elog exploded")

    rs = _FakeRunState(apex, runner_fn=_runner_fn, send_fn=_send_fn, elog=_BoomLog())
    out = orch._build_corpus_items_by_host(
        rs, pacer=__import__("amaterasu.agent.pacer", fromlist=["Pacer"]).Pacer(
            per_host_rps=10_000, per_apex_rps=10_000, sleep_fn=lambda s: None),
        send_fn=_send_fn)
    assert out, "a raising elog.emit must not discard the already-ranked corpus"


def test_cost_report_aggregates_two_corpus_events_instead_of_keeping_only_the_last():
    """Folded minor: `cost_report.analyze_run` overwrote `battery['corpus']`
    on every 'corpus' subsystem event, so a second battery pass's event hid
    the first's drops entirely (events with harvested 500 then 2 printed
    only the 2). Scalars must sum across events; per-source/per-bucket dicts
    must union (summing shared keys)."""
    from amaterasu.agent import cost_report

    events = [
        {"type": "subsystem", "detail": {
            "name": "corpus", "harvested": 500, "dispatch_failed": 3,
            "by_source": {"gau": 400, "katana": 100}, "deduped": 300,
            "probed": 300, "live": 50, "dead": 250, "ranked": 40,
            "by_bucket": {"idor": 20}, "generic_tail": 5,
            "dropped_over_budget": 10, "paced_waits_s": 1.5,
        }},
        {"type": "subsystem", "detail": {
            "name": "corpus", "harvested": 2, "dispatch_failed": 0,
            "by_source": {"gau": 2}, "deduped": 2, "probed": 2, "live": 2,
            "dead": 0, "ranked": 2, "by_bucket": {"idor": 1}, "generic_tail": 0,
            "dropped_over_budget": 0, "paced_waits_s": 0.1,
        }},
    ]
    report = cost_report.analyze_run(events)
    c = report["battery"]["corpus"]
    assert c["harvested"] == 502
    assert c["dispatch_failed"] == 3
    assert c["by_source"] == {"gau": 402, "katana": 100}
    assert c["ranked"] == 42
    assert c["by_bucket"] == {"idor": 21}
    assert c["paced_waits_s"] == 1.6


def test_cost_report_aggregates_unknown_dropped_over_budget_without_crashing():
    """Fix-round-2 findings 6/9/11: the old scalar merge was
    `(cur.get(key) or 0) + val`, which only guards a FALSY previous value.
    `orchestrator.py` emits the string "unknown" for `dropped_over_budget`
    when a host's `rank_corpus` call faults (exactly the two-corpus-events
    scenario `test_cost_report_aggregates_two_corpus_events...` above
    already treats as real), and "unknown" is truthy -- so a numeric event
    merged after it raised `TypeError: can only concatenate str (not "int")
    to str`, taking down `analyze_run` and, with it,
    `eval/scorecard.build_scorecard` (called with no try/except in
    `eval/run_eval.py`). Must not raise, and the merged value must stay the
    sticky sentinel "unknown" rather than silently becoming a number."""
    from amaterasu.agent import cost_report

    events = [
        {"type": "subsystem", "detail": {
            "name": "corpus", "harvested": 5, "dropped_over_budget": "unknown",
        }},
        {"type": "subsystem", "detail": {
            "name": "corpus", "harvested": 2, "dropped_over_budget": 10,
        }},
    ]
    report = cost_report.analyze_run(events)  # must not raise
    c = report["battery"]["corpus"]
    assert c["harvested"] == 7
    assert c["dropped_over_budget"] == "unknown"

    # Reverse order must land on the same sticky sentinel, not silently
    # overwrite the measured sum with the string (fix-round finding 11).
    report_rev = cost_report.analyze_run(list(reversed(events)))
    assert report_rev["battery"]["corpus"]["dropped_over_budget"] == "unknown"

    cost_report._format(report)  # must not raise either


def test_cost_report_format_renders_missing_counter_as_question_mark():
    """Folded minor: an absent counter must render as `?`, never `0` --
    `0` reads as a measured zero (the exact ambiguity this task removes)."""
    from amaterasu.agent import cost_report

    report = {
        "cost_by_phase": {}, "tool_frequency": {}, "loop_incidents": [],
        "phase_fanout": {}, "top_calls": [], "leads_without_verdict": 0,
        "capped_mid_investigation": [], "budget": {"alloc": {}, "reclaimed": 0,
                                                     "abandoned": []},
        "flows": {"recorded": 0, "cost_usd": 0.0, "stalled": 0},
        "battery": {"sent": 0, "strong": 0, "weak": 0, "confirmed_via_gate": 0,
                     "escalations": 0,
                     "corpus": {"harvested": 10}},
    }
    out = cost_report._format(report)
    assert "ranked ?" in out
    assert "live ?" in out


def test_paced_waits_s_non_numeric_does_not_crash_the_cost_report():
    """Folded minor: `paced_waits_s` is emitted with no numeric coercion
    while `cost_report._format` applies `:.2f` to it, so a non-numeric
    value from an injected pacer must not crash the whole run's cost
    report."""
    from amaterasu.agent import cost_report

    report = {
        "cost_by_phase": {}, "tool_frequency": {}, "loop_incidents": [],
        "phase_fanout": {}, "top_calls": [], "leads_without_verdict": 0,
        "capped_mid_investigation": [], "budget": {"alloc": {}, "reclaimed": 0,
                                                     "abandoned": []},
        "flows": {"recorded": 0, "cost_usd": 0.0, "stalled": 0},
        "battery": {"sent": 0, "strong": 0, "weak": 0, "confirmed_via_gate": 0,
                     "escalations": 0,
                     "corpus": {"harvested": 1, "paced_waits_s": "not-a-number"}},
    }
    cost_report._format(report)  # must not raise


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


# --- Task 9 fix-round-2 (controller-ruling fix round 2, 2026-10-24) ---------
#
# Four reviewers flagged that a per-host `rank_corpus` fault (findings 1/2/3)
# and a scope gate denying every harvested URL (finding 4) were both still
# silent: no `error`, no `degraded`, no counter, reading identically to a
# healthy corpus. These tests would FAIL against the code as it stood before
# `rank_failed_hosts`/`gate_denied` were folded into the emitted event and
# the `degraded`/`error` decisions below the per-host loop.

def test_rank_corpus_raising_on_one_of_two_hosts_sets_rank_failed_hosts_and_degraded(
        tmp_path, monkeypatch):
    """Findings 1/2/3: `rank_corpus` raises on host b of a 2-host run. Host
    a's ranked corpus must survive (already covered by
    `test_rank_corpus_raising_on_second_host_leaves_ranked_matching_out`),
    but the event itself must now also carry a non-zero `rank_failed_hosts`
    and fold it into `degraded` -- WITHOUT escalating to `error`, since the
    corpus still ranked something (host a). Before this fix, the only trace
    of host b's lost corpus was `dropped_over_budget: "unknown"`, which is
    emitted identically for the unrelated benign case of a `rank_corpus`
    whose stats dict simply omitted the counter -- this test fails against
    that code because `rank_failed_hosts` is absent and `degraded` never
    mentions a failed host."""
    import amaterasu.agent.corpus_rank as corpus_rank_mod
    monkeypatch.setattr(config_mod, "RATE_PER_HOST_RPS", 10_000.0)
    monkeypatch.setattr(config_mod, "RATE_PER_APEX_RPS", 10_000.0)

    apex = Apex(tmp_path / "apex")
    for host in ("a.example.com", "b.example.com"):
        apex.add_subdomain(host, live=True, tech=[])
        sd = apex.subdomain(host)
        sd.state["fingerprint"] = {"server": "nginx"}
        sd.save()

    def _two_host_runner(tool, target, **kwargs):
        if tool == "gau":
            base = target if "://" in target else f"https://{target}"
            return _Res(stdout=f"{base}/a?id=1&foo=2\n{base}/b?x=1&y=2\n")
        return _Res(stdout="")

    real_rank_corpus = corpus_rank_mod.rank_corpus
    calls = {"n": 0}

    def _raise_on_second(rows, *, budget, **kwargs):
        calls["n"] += 1
        if calls["n"] == 2:
            raise ValueError("rank_corpus exploded on host b")
        return real_rank_corpus(rows, budget=budget, **kwargs)

    monkeypatch.setattr(corpus_rank_mod, "rank_corpus", _raise_on_second)

    elog = EventLog(tmp_path / "run")
    rs = _FakeRunState(apex, runner_fn=_two_host_runner, send_fn=_send_fn, elog=elog)
    orch._phase_battery(rs)
    ev = _corpus_events(tmp_path, elog)[0]

    assert ev["ranked"] > 0
    assert ev.get("rank_failed_hosts") == 1
    assert "error" not in ev
    assert "degraded" in ev
    assert "1 host(s) failed to rank" in ev["degraded"]


def test_rank_corpus_raising_on_two_of_three_hosts_counts_both_failures(
        tmp_path, monkeypatch):
    """Finding 2's own repro: 3 hosts, `rank_corpus` raises on the 2nd AND
    3rd. Only host a ranks -- 2 of 3 hosts lose their entire ranked corpus
    with zero battery injection points, and the pre-fix event carried no
    counter for either loss. `rank_failed_hosts` must read 2, not 0 or 1,
    and `degraded` must mention it."""
    import amaterasu.agent.corpus_rank as corpus_rank_mod
    monkeypatch.setattr(config_mod, "RATE_PER_HOST_RPS", 10_000.0)
    monkeypatch.setattr(config_mod, "RATE_PER_APEX_RPS", 10_000.0)

    apex = Apex(tmp_path / "apex")
    for host in ("a.example.com", "b.example.com", "c.example.com"):
        apex.add_subdomain(host, live=True, tech=[])
        sd = apex.subdomain(host)
        sd.state["fingerprint"] = {"server": "nginx"}
        sd.save()

    def _three_host_runner(tool, target, **kwargs):
        if tool == "gau":
            base = target if "://" in target else f"https://{target}"
            return _Res(stdout=f"{base}/a?id=1&foo=2\n{base}/b?x=1&y=2\n")
        return _Res(stdout="")

    real_rank_corpus = corpus_rank_mod.rank_corpus
    calls = {"n": 0}

    def _raise_on_second_and_third(rows, *, budget, **kwargs):
        calls["n"] += 1
        if calls["n"] in (2, 3):
            raise ValueError(f"rank_corpus exploded on call {calls['n']}")
        return real_rank_corpus(rows, budget=budget, **kwargs)

    monkeypatch.setattr(corpus_rank_mod, "rank_corpus", _raise_on_second_and_third)

    elog = EventLog(tmp_path / "run")
    rs = _FakeRunState(apex, runner_fn=_three_host_runner, send_fn=_send_fn, elog=elog)
    orch._phase_battery(rs)
    ev = _corpus_events(tmp_path, elog)[0]

    assert ev["ranked"] > 0
    assert ev.get("rank_failed_hosts") == 2
    assert "error" not in ev
    assert "degraded" in ev
    assert "2 host(s) failed to rank" in ev["degraded"]


def test_gate_denying_nothing_does_not_stamp_the_gate_denied_error(tmp_path, monkeypatch):
    """Negative case for finding 4: the ordinary clean-empty-harvest path
    (every tool ran, found nothing, gate denied nothing) must keep reading
    as `reason == "no_records"` with no `error` -- `gate_denied == 0` must
    never itself satisfy the error condition."""
    monkeypatch.setattr(config_mod, "RATE_PER_HOST_RPS", 10_000.0)
    monkeypatch.setattr(config_mod, "RATE_PER_APEX_RPS", 10_000.0)
    apex, _sd = _apex(tmp_path)
    elog = EventLog(tmp_path / "run")
    rs = _FakeRunState(apex, runner_fn=lambda tool, target, **kw: _Res(stdout=""),
                        send_fn=_send_fn, elog=elog)
    orch._phase_battery(rs)
    ev = _corpus_events(tmp_path, elog)[0]
    assert ev.get("gate_denied", 0) == 0
    assert ev["reason"] == "no_records"
    assert "error" not in ev


# --- Task 10 (controller ruling, amends Ruling 1; 2026-10-24) --------------
#
# Ruling 1 (Task 9) replaced the over-broad "any empty harvest is an error"
# with `dispatch_failed > 0 or (harvested > 0 and ranked == 0)`. That missed
# the single most common real-world outage (a tool that RETURNS a
# `ToolResult` with `ran=False`/a non-zero `exit_code` -- a down container, a
# missing/PATH-shadowed binary, an egress refusal, a runner-side scope
# reject -- none of which raise, so `dispatch_failed` never counts them) and
# ALSO invented a false alarm of its own (the `gate_denied > 0` clause, which
# fires on the single most common katana/gau output shape: third-party CDN/
# analytics URLs mixed into otherwise-healthy stdout). Both are fixed here
# with a REAL `ScopeGate` and a REAL `ToolResult` shape -- the stub gate in
# the test this section replaces used a gate no real `ScopeGate` can produce
# (it denied the in-scope host's own `http://` form), which green-lit a
# branch whose only real-world trigger was the benign case.

def test_dispatch_refused_tool_result_stamps_an_error_for_health_report(tmp_path, monkeypatch):
    """Ruling 1 amendment: every archive-tool call returns (never raises) a
    real `ToolResult` with `ran=False`/`exit_code=126` -- the down-container/
    missing-binary/egress-refusal/scope-reject shape. `dispatch_failed` stays
    0 (nothing raised), so the pre-amendment condition read this as the
    sanctioned clean-empty case. This must now count `dispatch_refused > 0`
    and stamp `error`, and `eval.health_report.grade()` must read ERROR for
    it -- would fail against the pre-amendment code, which has no
    `dispatch_refused` key at all."""
    from amaterasu.arsenal.runner import ToolResult
    from amaterasu.eval.health_report import grade
    monkeypatch.setattr(config_mod, "RATE_PER_HOST_RPS", 10_000.0)
    monkeypatch.setattr(config_mod, "RATE_PER_APEX_RPS", 10_000.0)

    def _refused_runner(tool, target, **kwargs):
        return ToolResult(tool=tool, target=target, command=tool,
                           exit_code=126, ran=False, stdout="")

    apex, _sd = _apex(tmp_path)
    elog = EventLog(tmp_path / "run")
    rs = _FakeRunState(apex, runner_fn=_refused_runner, send_fn=_send_fn, elog=elog)
    orch._phase_battery(rs)
    events = _events(tmp_path, elog)
    ev = _corpus_events(tmp_path, elog)[0]

    assert ev.get("dispatch_refused", 0) > 0
    assert ev["harvested"] == 0
    assert "error" in ev
    g = grade(events + [{"type": "phase_change", "detail": {"new": "battery"}}])
    assert g["corpus"]["status"] == "ERROR"


def test_real_scope_gate_denying_only_third_party_urls_does_not_false_alarm(
        tmp_path, monkeypatch):
    """Ruling 6: a REAL `ScopeGate(["example.com", "*.example.com"])`, with
    every archive tool's stdout holding only third-party URLs (the single
    most common katana/gau output shape -- CDN/analytics beacons) and no
    in-scope URL at all. `harvested=0`/`reason=no_records` is the correct,
    honest account of this -- it must NOT stamp `error`, and `gate_denied`
    must count DISTINCT urls (3), not once per denied line across 3 tools
    (9). Would fail against the pre-amendment code's `gate_denied > 0`
    error clause, and against the pre-fix per-line counter."""
    from amaterasu.agent.scope_gate import ScopeGate
    monkeypatch.setattr(config_mod, "RATE_PER_HOST_RPS", 10_000.0)
    monkeypatch.setattr(config_mod, "RATE_PER_APEX_RPS", 10_000.0)

    third_party = ("https://cdn.jsdelivr.net/npm/pkg\n"
                   "https://www.google-analytics.com/collect\n"
                   "https://fonts.googleapis.com/css\n")

    def _third_party_runner(tool, target, **kwargs):
        return _Res(stdout=third_party)

    apex, _sd = _apex(tmp_path)
    elog = EventLog(tmp_path / "run")
    rs = _FakeRunState(apex, runner_fn=_third_party_runner, send_fn=_send_fn, elog=elog)
    rs.gate = ScopeGate(["example.com", "*.example.com"])
    orch._phase_battery(rs)
    ev = _corpus_events(tmp_path, elog)[0]

    assert ev["harvested"] == 0
    assert ev["reason"] == "no_records"
    assert ev.get("gate_denied", 0) == 3
    assert "error" not in ev


def test_real_deny_all_scope_gate_sets_hosts_gate_denied_and_stamps_error(
        tmp_path, monkeypatch):
    """Ruling 6: a REAL `ScopeGate` that denies the run's only host entirely
    (`ScopeGate(["other.example.com"])` against a run whose only subdomain is
    "example.com") -- the mis-anchored/carve-out-scope shape the removed
    `gate_denied` clause could never actually detect, because a host-level
    deny drops the host in `_harvest_archive_pairs` BEFORE a single URL is
    ever dispatched or parsed (`gate_denied` stays 0). `hosts_gate_denied`
    must equal the total host count and `error` must be stamped. Would fail
    against code with no `hosts_gate_denied` counter at all."""
    from amaterasu.agent.scope_gate import ScopeGate
    monkeypatch.setattr(config_mod, "RATE_PER_HOST_RPS", 10_000.0)
    monkeypatch.setattr(config_mod, "RATE_PER_APEX_RPS", 10_000.0)

    apex, _sd = _apex(tmp_path)  # only subdomain: "example.com"
    elog = EventLog(tmp_path / "run")
    rs = _FakeRunState(apex, runner_fn=_runner_fn, send_fn=_send_fn, elog=elog)
    rs.gate = ScopeGate(["other.example.com"])
    orch._phase_battery(rs)
    ev = _corpus_events(tmp_path, elog)[0]

    assert ev.get("hosts_gate_denied", 0) == 1
    assert ev.get("gate_denied", 0) == 0
    assert "error" in ev


def test_cost_report_clears_reason_and_error_when_a_later_event_omits_them():
    """Ruling 7: `cur[k] = val` only ran for a key the LATER event actually
    carried, so a clean second battery pass that genuinely omits `reason`/
    `error`/`degraded` left the FIRST pass's dead-corpus state sitting there
    forever -- the exact inline comment's own claim ("keep the LAST event's
    value") was false; it kept the last event that happened to carry the
    key. A second battery pass is the normal case this aggregation exists
    for. Would fail against the pre-fix loop, which only overwrites keys
    present in `detail_no_name`."""
    from amaterasu.agent import cost_report

    events = [
        {"type": "subsystem", "detail": {
            "name": "corpus", "harvested": 0, "ranked": 0, "reason": "no_records",
            "error": "corpus produced zero ranked items (reason=no_records)",
        }},
        {"type": "subsystem", "detail": {
            "name": "corpus", "harvested": 500, "ranked": 120, "live": 80,
        }},
    ]
    report = cost_report.analyze_run(events)
    c = report["battery"]["corpus"]
    assert "reason" not in c
    assert "error" not in c
    assert c["harvested"] == 500
    assert c["ranked"] == 120


def test_cost_report_by_source_type_drift_str_then_int_does_not_raise():
    """Ruling 8, crash path 1: `by_source={'gau': '<string>'}` stored by the
    FIRST event (no arithmetic needed yet), then a second event with
    `by_source={'gau': 2}` triggers the dict-merge arithmetic against that
    stored non-numeric member -- the unguarded `(merged.get(sub_k) or 0) +
    (sub_v or 0)` raised `TypeError: can only concatenate str (not "int")
    to str`. Must not raise; the malformed member is skipped, not coerced."""
    from amaterasu.agent import cost_report

    events = [
        {"type": "subsystem", "detail": {
            "name": "corpus", "by_source": {"gau": "<string>"},
        }},
        {"type": "subsystem", "detail": {
            "name": "corpus", "by_source": {"gau": 2},
        }},
    ]
    report = cost_report.analyze_run(events)  # must not raise
    cost_report._format(report)  # must not raise either


def test_cost_report_by_source_non_mapping_previous_value_does_not_raise():
    """Ruling 8, crash path 2: the PREVIOUS stored value for `by_source` is
    not itself a mapping at all (a corrupted earlier event). The unguarded
    `dict(cur.get(key) or {})` raised `ValueError` ("dictionary update
    sequence element #0 has length 1; 2 is required") on a bare string.
    `analyze_run` is called with no `try/except` by
    `eval/scorecard.build_scorecard` and `agent/tui/app.py` -- one malformed
    event must never take down either. Must not raise."""
    from amaterasu.agent import cost_report

    events = [
        {"type": "subsystem", "detail": {"name": "corpus", "by_source": "oops"}},
        {"type": "subsystem", "detail": {"name": "corpus", "by_source": {"gau": 2}}},
    ]
    report = cost_report.analyze_run(events)  # must not raise
    assert isinstance(report["battery"]["corpus"]["by_source"], dict)
