import json

import pytest

from amaterasu.agent.config import MODEL_CHEAP, MODEL_MID
from amaterasu.agent.orchestrator import run
from amaterasu.agent.provider import FakeProvider


class _Res:
    def __init__(self, out): self.stdout = out


@pytest.fixture(autouse=True)
def _reachable_by_default(monkeypatch):
    """S0 (Task 3): the hunt loop fires a real GET (host_budget.probe_reachable)
    before a host's first lead, via replay_mod.build_send_fn() unless the run()
    call injects reachability_send_fn itself. None of the fake hosts in this file
    exist on the real network, so default the probe to reachable everywhere;
    a test that wants to exercise unreachable behavior passes its own
    reachability_send_fn explicitly and this fixture no longer matters to it."""
    from amaterasu.agent import replay as replay_mod
    monkeypatch.setattr(
        replay_mod, "build_send_fn",
        lambda *a, **k: (lambda m, u, h, b: {"status": 200, "headers": {}, "body": ""}))


# ---------------------------------------------------------------------------
# Task 3: tool_run instrumentation
# ---------------------------------------------------------------------------

def test_run_rejects_unknown_phase_names(tmp_path):
    # A typo'd/invalid --phases value used to silently no-op that stage (e.g. a
    # missing "report" meant report.md was never written, with no error at all).
    provider = FakeProvider([])

    with pytest.raises(SystemExit, match="unknown phase name"):
        run("t.com", in_scope=["*.t.com"], base=tmp_path, provider=provider,
            runner_fn=lambda tool, target: _Res(""), query_fn=lambda text: [],
            phases=["recon", "rank", "analyst"])


def test_host_of_extracts_hostname():
    from amaterasu.agent.orchestrator import _host_of
    assert _host_of("https://api.x.com/login?a=1") == "api.x.com"
    assert _host_of("api.x.com") == "api.x.com"
    assert _host_of(None) is None


def test_instrument_runner_emits_tool_run_and_writes_evidence(tmp_path):
    from types import SimpleNamespace
    from amaterasu.agent.telemetry import EventLog
    from amaterasu.agent.orchestrator import _instrument_runner

    elog = EventLog(tmp_path)
    ev = tmp_path / "evidence"
    big = "HEAD " + ("x" * 400) + " UNIQUE_TAIL"     # > 200 chars so summary truncates

    def fake_runner(tool, target):
        return SimpleNamespace(tool=tool, target=target, command="httpx ...",
                               exit_code=0, stdout=big, stderr="",
                               duration_s=1.5, output_files=[], scope_ok=True, ran=True)

    runner = _instrument_runner(fake_runner, elog, ev)
    res = runner("httpx", "https://api.x.com")
    assert res.exit_code == 0                      # passthrough unchanged
    rec = [json.loads(l) for l in (tmp_path / "events.jsonl").read_text().splitlines()][-1]
    assert rec["type"] == "tool_run"
    assert rec["host"] == "api.x.com"
    assert rec["detail"]["tool"] == "httpx"
    assert rec["detail"]["exit"] == 0
    assert rec["detail"]["duration_ms"] == 1500
    ref = rec["detail"]["result_ref"]
    body = (tmp_path / ref).read_text()
    assert big in body                                        # full output on disk, not in the log
    assert "# command: httpx ..." in body                     # command recorded for debug
    assert "UNIQUE_TAIL" not in json.dumps(rec["detail"])     # only the 200-char summary inline


def test_instrument_runner_tolerates_bare_stdout_result(tmp_path):
    # recon/fingerprint fakes return objects with only .stdout — must not crash.
    from amaterasu.agent.telemetry import EventLog
    from amaterasu.agent.orchestrator import _instrument_runner
    elog = EventLog(tmp_path)
    runner = _instrument_runner(lambda t, x: _Res(""), elog, tmp_path / "evidence")
    res = runner("subfinder", "x.com")
    assert res.stdout == ""
    rec = [json.loads(l) for l in (tmp_path / "events.jsonl").read_text().splitlines()][-1]
    assert rec["type"] == "tool_run"
    # every run is traced now, even empty stdout -> evidence file always written
    ref = rec["detail"]["result_ref"]
    assert ref is not None
    assert "# tool: subfinder" in (tmp_path / ref).read_text()


class _Hit:
    def __init__(self, ref, source, tier, vc):
        self.ref, self.source, self.impact_tier, self.vuln_class = ref, source, tier, vc
        self.snippet, self.title = "note", ref


def test_run_mock_end_to_end(tmp_path, monkeypatch):
    # recon finds one in-scope subdomain with one surface item; hunt returns a
    # candidate; validate confirms it; report runs. All offline via fakes.

    # Spy on the live intel path (RunMemory), which replaced the deleted
    # write-only apex.state["intel"] blackboard copy.
    ingested = []

    class _SpyStore:
        def add(self, records):
            ingested.extend(records)

    class _SpyWriter:
        def __init__(self, store):
            self.store = store

    store = _SpyStore()
    monkeypatch.setattr(
        "amaterasu.agent.orchestrator.build_run_memory",
        lambda apex_dir, run_id: (store, _SpyWriter(store)))

    def runner_fn(tool, target):
        if tool == "subfinder":
            return _Res("api.t.com\nevil.com\n")          # evil.com filtered by scope
        return _Res("")

    def query_fn(text):
        return [_Hit("CVE-1", "watchstack", 0, ["lfi"])]

    provider = FakeProvider([
        # triage -> suspected classes (consumed once per host before hunt)
        '```json\n[{"vuln_class":"lfi","signal":"seeded","confidence":0.5,"evidence":""}]\n```',
        # hunt -> one candidate (with probe evidence so gate promotes it)
        '```json\n[{"vuln_class":"lfi","url":"https://api.t.com/x","poc":"curl https://api.t.com/x","request":"GET /x HTTP/1.1\\nHost: api.t.com\\n\\n","response":"HTTP/1.1 200 OK"}]\n```',
        # validate -> confirm
        '```json\n{"confirmed":true,"severity":"high","poc":"curl https://api.t.com/x"}\n```',
        # report
        '```json\n{"summary":"1 confirmed"}\n```',
    ])

    # one surface item is seeded so hunt has something to chew on
    seed_surface = [{"url": "https://api.t.com/x", "param": "f", "vuln_class": "lfi", "impact_tier": 0}]

    # Pinned to width=1: FakeProvider is a single shared response QUEUE scripted
    # for one hunt-per-lead lock-step (triage -> hunt -> validate -> report). At
    # width>1 the always-on baseline leads share this wave with the seeded lead
    # and both threads race the same queue non-deterministically — a test-fixture
    # artifact, not a real concurrency bug (real providers are independent calls).
    from amaterasu.agent import orchestrator as _orch
    monkeypatch.setattr(_orch, "HUNT_WAVE_WIDTH", 1)
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[],
               base=tmp_path, provider=provider, runner_fn=runner_fn,
               query_fn=query_fn, seed_surface=seed_surface, max_hunts=4)

    # blackboard evolved through to report
    assert apex.state["phase"] == "report"
    # evil.com was scope-filtered; api.t.com is a subdomain
    hosts = [s["host"] for s in apex.state["subdomains"]]
    assert "api.t.com" in hosts and "evil.com" not in hosts
    # intel was written by the deterministic analyst into RunMemory (the live
    # intel path) — not into the (now-deleted) blackboard apex.state["intel"]
    # write-only copy.
    assert any(rec.claim == "CVE-1" for rec in ingested)
    # the confirmed finding rolled up to the apex
    assert len(apex.state["confirmed"]) == 1
    assert apex.state["confirmed"][0]["host"] == "api.t.com"
    # report.md exists
    assert (tmp_path / "t.com" / "report.md").exists()


def test_pause_gate_wired_into_run(tmp_path, monkeypatch):
    # Reuses the test_run_mock_end_to_end harness setup (offline, fakes for
    # recon/provider/run_memory, reaches the hunt phase) but spies on
    # copilot_control.pause_wait instead of asserting the full pipeline
    # output -- this proves run() actually calls the hunt-boundary gate with
    # the expected kwargs, so a bad merge that drops or mis-wires the
    # orchestrator call would fail this test even though every other
    # pause_gate test (which only exercises copilot_control in isolation)
    # would still pass.
    spy = []
    monkeypatch.setattr(
        "amaterasu.agent.orchestrator.copilot_control.pause_wait",
        lambda apex_dir, **kw: spy.append((apex_dir, kw)))

    class _SpyStore:
        def add(self, records):
            pass

    class _SpyWriter:
        def __init__(self, store):
            self.store = store

    monkeypatch.setattr(
        "amaterasu.agent.orchestrator.build_run_memory",
        lambda apex_dir, run_id: (_SpyStore(), _SpyWriter(_SpyStore())))

    def runner_fn(tool, target):
        if tool == "subfinder":
            return _Res("api.t.com\n")
        return _Res("")

    def query_fn(text):
        return [_Hit("CVE-1", "watchstack", 0, ["lfi"])]

    provider = FakeProvider([
        '```json\n[{"vuln_class":"lfi","signal":"seeded","confidence":0.5,"evidence":""}]\n```',
        '```json\n[{"vuln_class":"lfi","url":"https://api.t.com/x","poc":"curl https://api.t.com/x","request":"GET /x HTTP/1.1\\nHost: api.t.com\\n\\n","response":"HTTP/1.1 200 OK"}]\n```',
        '```json\n{"confirmed":true,"severity":"high","poc":"curl https://api.t.com/x"}\n```',
        '```json\n{"summary":"1 confirmed"}\n```',
    ])

    seed_surface = [{"url": "https://api.t.com/x", "param": "f", "vuln_class": "lfi", "impact_tier": 0}]

    from amaterasu.agent import orchestrator as _orch
    monkeypatch.setattr(_orch, "HUNT_WAVE_WIDTH", 1)
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[],
               base=tmp_path, provider=provider, runner_fn=runner_fn,
               query_fn=query_fn, seed_surface=seed_surface, max_hunts=4)

    assert apex.state["phase"] == "report"
    assert spy, "pause_wait not called from run()"
    apex_dir, kw = spy[0]
    assert apex_dir == apex.dir
    assert "sleep_fn" in kw and callable(kw["sleep_fn"])
    assert "emit_fn" in kw and callable(kw["emit_fn"])


def test_stale_operator_pause_does_not_wedge_a_fresh_headless_run(tmp_path, monkeypatch):
    # Regression for the real hang: an operator pauses via the cockpit
    # (copilot_control.set_holder(apex_dir, "operator")) then kills the run
    # without resuming -- copilot-control.json is left holding "operator".
    # A LATER, fully headless run on the same apex must not wedge on that
    # leftover file. session_start is expected to reset a stale operator-hold
    # back to "agent" before the hunt-boundary pause_wait is ever reached.
    # Reuses the test_run_mock_end_to_end harness setup (offline fakes for
    # recon/provider/run_memory) and injects a sleep_fn (via orchestrator's
    # hardcoded time.sleep) that RAISES on first call -- if the pause gate
    # ever actually blocks, this test fails loudly instead of hanging.
    from amaterasu.agent import copilot_control

    apex_dir = tmp_path / "t.com"
    copilot_control.set_holder(apex_dir, "operator")
    assert copilot_control.operator_paused(apex_dir) is True

    def _raising_sleep(_seconds):
        raise AssertionError("pause_wait slept -- stale operator-hold was not cleared")

    monkeypatch.setattr("amaterasu.agent.orchestrator.time.sleep", _raising_sleep)

    class _SpyStore:
        def add(self, records):
            pass

    class _SpyWriter:
        def __init__(self, store):
            self.store = store

    monkeypatch.setattr(
        "amaterasu.agent.orchestrator.build_run_memory",
        lambda apex_dir, run_id: (_SpyStore(), _SpyWriter(_SpyStore())))

    def runner_fn(tool, target):
        if tool == "subfinder":
            return _Res("api.t.com\n")
        return _Res("")

    def query_fn(text):
        return [_Hit("CVE-1", "watchstack", 0, ["lfi"])]

    provider = FakeProvider([
        '```json\n[{"vuln_class":"lfi","signal":"seeded","confidence":0.5,"evidence":""}]\n```',
        '```json\n[{"vuln_class":"lfi","url":"https://api.t.com/x","poc":"curl https://api.t.com/x","request":"GET /x HTTP/1.1\\nHost: api.t.com\\n\\n","response":"HTTP/1.1 200 OK"}]\n```',
        '```json\n{"confirmed":true,"severity":"high","poc":"curl https://api.t.com/x"}\n```',
        '```json\n{"summary":"1 confirmed"}\n```',
    ])

    seed_surface = [{"url": "https://api.t.com/x", "param": "f", "vuln_class": "lfi", "impact_tier": 0}]

    from amaterasu.agent import orchestrator as _orch
    monkeypatch.setattr(_orch, "HUNT_WAVE_WIDTH", 1)
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[],
               base=tmp_path, provider=provider, runner_fn=runner_fn,
               query_fn=query_fn, seed_surface=seed_surface, max_hunts=4)

    # Run completed all the way to report without the raising sleep_fn ever
    # firing -- proving session_start cleared the stale operator-hold before
    # the hunt-boundary pause_wait saw it.
    assert apex.state["phase"] == "report"
    assert copilot_control.operator_paused(apex.dir) is False


def test_run_emits_session_and_phase_events(tmp_path):
    from amaterasu.agent.orchestrator import run
    from amaterasu.agent.provider import FakeProvider

    def runner_fn(tool, target):
        class _R:
            stdout = "api.t.com\n" if tool == "subfinder" else ""
        return _R()

    def query_fn(text):
        return []

    provider = FakeProvider([
        '```json\n[]\n```',  # triage -> no suspected classes
        '```json\n[]\n```',  # report
    ])

    apex = run("t.com", in_scope=["t.com", "*.t.com"], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=query_fn,
               phases=["recon", "fingerprint", "triage", "report"])

    events_path = apex.dir / "events.jsonl"
    assert events_path.exists()
    types = [json.loads(l)["type"] for l in events_path.read_text().splitlines()]
    assert types[0] == "session_start"
    assert "phase_change" in types
    assert types[-1] == "session_end"


def test_run_emits_finding_event_on_confirm(monkeypatch, tmp_path):
    from amaterasu.agent.orchestrator import run
    from amaterasu.agent.provider import FakeProvider

    def runner_fn(tool, target):
        class _R:
            stdout = "api.t.com\n" if tool == "subfinder" else ""
        return _R()

    def query_fn(text):
        return []

    provider = FakeProvider([
        '```json\n[{"vuln_class":"lfi","signal":"seeded","confidence":0.9,"evidence":""}]\n```',
        '```json\n[{"vuln_class":"lfi","url":"https://api.t.com/x","poc":"curl https://api.t.com/x","request":"GET /x HTTP/1.1\\nHost: api.t.com\\n\\n","response":"HTTP/1.1 200 OK"}]\n```',
        '```json\n{"confirmed":true,"severity":"high","poc":"curl https://api.t.com/x"}\n```',
        '```json\n{}\n```',
    ])

    # Pinned to width=1: see test_run_mock_end_to_end — a shared-queue FakeProvider
    # scripted lock-step races against always-on baseline leads sharing the wave.
    from amaterasu.agent import orchestrator as _orch
    monkeypatch.setattr(_orch, "HUNT_WAVE_WIDTH", 1)
    apex = run("t.com", in_scope=["*.t.com"], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=query_fn)

    events_path = apex.dir / "events.jsonl"
    records = [json.loads(l) for l in events_path.read_text().splitlines()]
    findings = [r for r in records if r["type"] == "finding"]
    assert any(f["detail"].get("confirmed") for f in findings)


def test_hunt_emits_reasoning_parenting_the_finding(monkeypatch, tmp_path):
    # hunt returns one candidate; a reasoning event must precede & parent the
    # hunt finding (causal chain host -> reasoning -> finding). validate's
    # decision then parents off that reasoning, and the confirmed finding off
    # the decision.
    from amaterasu.agent.telemetry import parse_events

    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")

    provider = FakeProvider([
        '```json\n[{"vuln_class":"lfi","signal":"seeded","confidence":0.9,"evidence":""}]\n```',
        # payload_smith (xss is a PAYLOAD_CLASSES member -> forge dispatches once
        # before the hunt call below; empty scenarios keeps this test's hunt-body
        # assertions untouched).
        '```json\n[]\n```',
        '```json\n[{"vuln_class":"xss","url":"https://api.t.com/x","poc":"curl x","proof_note":"reflected in q","request":"GET /x HTTP/1.1\\nHost: api.t.com\\n\\n","response":"HTTP/1.1 200 OK"}]\n```',
        '```json\n{"confirmed":true,"severity":"high","poc":"curl https://api.t.com/x"}\n```',
        '```json\n{}\n```',
    ])
    seed = [{"url": "https://api.t.com/x", "param": "q", "vuln_class": "xss", "impact_tier": 0}]
    # Pinned to width=1: see test_run_mock_end_to_end — a shared-queue FakeProvider
    # scripted lock-step races against always-on baseline leads sharing the wave.
    from amaterasu.agent import orchestrator as _orch
    monkeypatch.setattr(_orch, "HUNT_WAVE_WIDTH", 1)
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               seed_surface=seed, max_hunts=4)

    recs = parse_events(apex.dir / "events.jsonl")
    reasoning = [r for r in recs if r["type"] == "reasoning"]
    hunt_finding = [r for r in recs if r["type"] == "finding"
                    and r["phase"] == "hunt" and r["detail"].get("vuln_class") == "xss"][0]
    assert reasoning, "expected a reasoning event for the candidate"
    assert reasoning[0]["detail"]["summary"] == "reflected in q"    # falls back to proof_note
    assert reasoning[0]["detail"]["next_action"] == "xss"
    assert hunt_finding["parent"] == reasoning[0]["id"]             # causal link

    # validate decision parents off the reasoning; confirmed finding off the decision
    vdec = [r for r in recs if r["type"] == "decision" and r["phase"] == "validate"][0]
    assert vdec["parent"] == reasoning[0]["id"]
    conf = [r for r in recs if r["type"] == "finding" and r["phase"] == "validate"][0]
    assert conf["parent"] == vdec["id"]


def test_inscope_directive_is_consumed_and_logged(tmp_path):
    from amaterasu.agent import directives
    from amaterasu.agent.telemetry import parse_events
    apex_dir = tmp_path / "acme.com"
    directives.append_directive(apex_dir, {"seed_host": "api.acme.com", "vuln_class": "ssti"})

    def runner_fn(tool, target):
        return _Res("api.acme.com\n") if tool == "subfinder" else _Res("")

    apex = run("acme.com", in_scope=["acme.com", "*.acme.com"], out_scope=[], base=tmp_path,
               provider=FakeProvider([]), runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon", "hunt"])
    assert directives.pending(apex.dir) == []                      # drained
    recs = parse_events(apex.dir / "events.jsonl")
    consumed = [e for e in recs if e["type"] == "directive_consumed"]
    assert consumed and not consumed[0]["detail"].get("rejected")


def test_out_of_scope_directive_is_rejected(tmp_path):
    from amaterasu.agent import directives
    from amaterasu.agent.telemetry import parse_events
    apex_dir = tmp_path / "acme.com"
    directives.append_directive(apex_dir, {"seed_host": "evil.other.com", "vuln_class": "ssti"})

    def runner_fn(tool, target):
        return _Res("api.acme.com\n") if tool == "subfinder" else _Res("")

    apex = run("acme.com", in_scope=["acme.com", "*.acme.com"], out_scope=[], base=tmp_path,
               provider=FakeProvider([]), runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon", "hunt"])
    recs = parse_events(apex.dir / "events.jsonl")
    rejected = [e for e in recs if e["type"] == "directive_consumed" and e["detail"].get("rejected")]
    assert rejected, "out-of-scope directive must be logged as rejected"
    assert directives.pending(apex.dir) == []                      # consumed, not left pending


def test_is_first_run_true_when_nothing_fingerprinted(tmp_path):
    from amaterasu.agent.orchestrator import _is_first_run
    assert _is_first_run(tmp_path / "missing") is True
    apex = tmp_path / "acme.com"; (apex / "h.acme.com").mkdir(parents=True)
    (apex / "h.acme.com" / "state.json").write_text(json.dumps({"host": "h.acme.com", "fingerprint": {}}))
    assert _is_first_run(apex) is True                      # empty fingerprint = not mapped
    (apex / "h.acme.com" / "state.json").write_text(json.dumps({"host": "h.acme.com", "fingerprint": {"server": {}}}))
    assert _is_first_run(apex) is False                     # has a real fingerprint


def test_main_refuses_wide_tier_on_first_run(tmp_path):
    from amaterasu.agent.orchestrator import main
    scope = tmp_path / "scope.txt"; scope.write_text("acme.com\n")
    rc = main(["acme.com", "--scope", str(scope), "--tier", "all", "--mock",
               "--out-dir", str(tmp_path / "t")])
    assert rc == 2                                          # refused before running


def test_main_allows_wide_tier_with_override(tmp_path):
    from amaterasu.agent.orchestrator import main
    scope = tmp_path / "scope.txt"; scope.write_text("acme.com\n")
    rc = main(["acme.com", "--scope", str(scope), "--tier", "all", "--mock",
               "--allow-wide-first-run", "--out-dir", str(tmp_path / "t")])
    assert rc == 0                                          # override → proceeds (mock)


def test_main_real_path_wires_event_log_into_provider(tmp_path, monkeypatch):
    from amaterasu.agent import orchestrator

    captured = {}

    class _StubProvider:
        def __init__(self):
            self.event_log = None

        def complete(self, *a, **kw):
            return "```json\n[]\n```"

    def fake_make_provider(name, *, mcp_config, allowed_tools):
        p = _StubProvider()
        captured["provider"] = p
        return p

    monkeypatch.setattr(orchestrator, "_make_provider", fake_make_provider)
    monkeypatch.setattr(orchestrator, "ensure_container", lambda: True, raising=False)

    def runner_fn(tool, target):
        class _R:
            stdout = ""
        return _R()

    # battery=False: this test's own point is the event_log->provider wiring
    # (below), orthogonal to the battery phase. `rs.mock` is re-derived from
    # `isinstance(rs.provider, FakeProvider)` at triage (not from a `mock=`
    # kwarg), and this test's `_StubProvider` is deliberately NOT a
    # FakeProvider (it tests the "real" provider path) -- so leaving battery
    # on would correctly run R2's archive-crawl pacing with the real
    # clock/sleep for a "real" (non-mock) run, which is accurate production
    # behavior but burns real wall-clock time this test doesn't need to pay
    # for just to assert event_log wiring.
    # explore_bot is excluded for the same reason battery is: its mock seam keys
    # on isinstance(rs.provider, FakeProvider), and _StubProvider deliberately is
    # NOT one (this test exercises the "real" provider path) -- so the phase runs
    # for real and perceive_think_act._act sleeps on the REAL clock
    # (time.sleep(jitter_fn())). Measured 3.2s-52.6s wall for this one test
    # against pytest.ini's timeout=60, i.e. a flake that fires under suite load,
    # for a phase this test asserts nothing about.
    phases = [p for p in orchestrator.PHASES if p != "explore_bot"]
    apex = orchestrator.run("t.com", in_scope=["t.com"], base=tmp_path,
                            provider=captured.get("provider") or _StubProvider(),
                            runner_fn=runner_fn, query_fn=lambda t: [],
                            unattended=True, battery=False, phases=phases)
    assert apex.dir.exists()


def test_run_mock_blocks_out_of_scope_poc(tmp_path):
    # hunt returns a candidate whose PoC touches an out-of-scope host -> NOT confirmed
    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")
    provider = FakeProvider([
        '```json\n[{"vuln_class":"ssrf","url":"https://api.t.com/x","poc":"curl https://evil.com/x"}]\n```',
        '```json\n{"confirmed":true,"severity":"high","poc":"curl https://evil.com/x"}\n```',
        '```json\n{"summary":"x"}\n```',
    ])
    seed = [{"url": "https://api.t.com/x", "param": "u", "vuln_class": "ssrf", "impact_tier": 1}]
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               seed_surface=seed, max_hunts=4)
    # PoC touched evil.com -> scope audit blocks promotion to confirmed
    assert len(apex.state["confirmed"]) == 0


def test_pending_internal_notice_reports_unmapped_hosts(tmp_path):
    from amaterasu.agent.orchestrator import _pending_internal_notice
    from amaterasu.agent.blackboard import Apex
    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("api.t.com", live=True, tech=["nginx"], tier="core")
    apex.add_subdomain("box.zone.net", live=True, tech=[], tier="internal")
    # box.zone.net has no fingerprint set -> still pending
    msg = _pending_internal_notice(apex)
    assert "1 internal-tier host" in msg
    assert "--tier internal" in msg


def test_pending_internal_notice_empty_when_none_pending(tmp_path):
    from amaterasu.agent.orchestrator import _pending_internal_notice
    from amaterasu.agent.blackboard import Apex
    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("api.t.com", live=True, tech=["nginx"], tier="core")
    assert _pending_internal_notice(apex) == ""


def test_pending_internal_notice_pluralizes_correctly(tmp_path):
    from amaterasu.agent.orchestrator import _pending_internal_notice
    from amaterasu.agent.blackboard import Apex
    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("a.zone.net", live=True, tech=[], tier="internal")
    apex.add_subdomain("b.zone.net", live=True, tech=[], tier="internal")
    assert "2 internal-tier hosts" in _pending_internal_notice(apex)


def test_triage_caps_sonnet_to_top_n_by_deterministic_confidence(tmp_path):
    from amaterasu.agent.blackboard import Apex

    def _fp(tech=None, cve=None, client_tech=None):
        return {"server": {"tech": tech or ["none"], "cve": cve or []},
                "client": {"frameworks": [{"name": t} for t in (client_tech or [])]},
                "js": {}}

    # 12 hosts, interleaved so original list order != confidence order — this
    # proves the cap is confidence-ranked, not just "first 10 in the list".
    hosts_fp = [
        ("h0", _fp()),                            # confidence 0
        ("h1", _fp(cve=["CVE-2024-1"])),          # confidence 0.8
        ("h2", _fp()),                             # 0
        ("h3", _fp(tech=["graphql"])),             # 0.7
        ("h4", _fp()),                             # 0
        ("h5", _fp(tech=["oauth"])),               # 0.6
        ("h6", _fp()),                             # 0
        ("h7", _fp(tech=["wordpress"])),           # 0.5
        ("h8", _fp()),                             # 0
        ("h9", _fp(tech=["nginx"])),                # 0.4
        ("h10", _fp(client_tech=["react"])),        # 0.3
        ("h11", _fp()),                              # 0
    ]
    apex = Apex(tmp_path / "t.com")
    for host, fp in hosts_fp:
        apex.add_subdomain(host, live=True, tech=[], tier="core")
        apex.subdomain(host).set_fingerprint(fp)

    provider = FakeProvider([])
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=lambda *_: None, query_fn=lambda t: [],
        phases=["triage"], max_hunts=0)

    # Triage now dispatches one LLM call per TRIAGE_BATCH_SIZE-host chunk (of the
    # ranked-by-signal list), and the whole chunk shares one model tier (a single
    # call can only run at one model). Batch 1 = the top 10 by signal score,
    # which includes h1(0.8) clearing TRIAGE_PRO_SIGNAL_CUT=0.5 -> the whole
    # batch runs MID. Batch 2 = the two leftover zero-signal hosts -> cheap.
    # (Batch-level coarsening is the intended tradeoff of batching: a wide
    # program of bare hosts still can't all run on pro, but weak-signal hosts
    # riding alongside a strong one in the same batch inherit its tier.)
    assert provider.models == [MODEL_MID, MODEL_CHEAP]


def test_triage_no_signal_hosts_stay_cheap_even_under_cap(tmp_path):
    from amaterasu.agent.blackboard import Apex

    apex = Apex(tmp_path / "t.com")
    for i in range(10):
        host = f"h{i}"
        apex.add_subdomain(host, live=True, tech=[], tier="core")
        apex.subdomain(host).set_fingerprint(
            {"server": {"tech": ["none"], "cve": []}, "client": {}, "js": {}})

    provider = FakeProvider([])
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=lambda *_: None, query_fn=lambda t: [],
        phases=["triage"], max_hunts=0)

    # 10 hosts, all under the cap, batched into a single TRIAGE_BATCH_SIZE-host
    # triage call; none carry a real deterministic signal -> the one batch call
    # stays cheap. (Was the airbnb bug: 9 bare hosts all ran on pro.)
    assert provider.models == [MODEL_CHEAP]


def test_triage_global_model_override_skips_the_cap(tmp_path):
    from amaterasu.agent.blackboard import Apex

    apex = Apex(tmp_path / "t.com")
    for i in range(12):
        host = f"h{i}"
        apex.add_subdomain(host, live=True, tech=[], tier="core")
        apex.subdomain(host).set_fingerprint(
            {"server": {"tech": ["none"], "cve": []}, "client": {}, "js": {}})

    provider = FakeProvider([])
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=lambda *_: None, query_fn=lambda t: [],
        phases=["triage"], max_hunts=0, model="claude-opus-4-8")

    # 12 hosts / TRIAGE_BATCH_SIZE=10 -> 2 batch calls, both forced to the override.
    assert provider.models == ["claude-opus-4-8"] * 2


def test_triage_phase_stores_recon_theory_stages_on_subdomain(tmp_path):
    """After the triage phase runs, a subdomain that got a recon-theory reply
    has its suggested stages stored on its own state -- not lost, not merged
    into `suspected` (which is a distinct, vuln-class-shaped list)."""
    from amaterasu.agent.blackboard import Apex

    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("h0", live=True, tech=[], tier="core")
    apex.subdomain("h0").set_fingerprint(
        {"server": {"tech": ["none"], "cve": []}, "client": {}, "js": {}})

    triage_batch_reply = '```json\n[{"host": "h0", "suspected": []}]\n```'
    recon_theory_reply = ('```json\n{"stages": [{"tool": "amass", "host": "h0", '
                          '"reason": "wildcard zone, few passive hits"}]}\n```')
    provider = FakeProvider([triage_batch_reply, recon_theory_reply])

    # ReconStrategist only activates via the dedicated recon_strategist_enabled
    # flag -- off by default so the many pre-existing triage/hunt tests with a
    # tightly-sized FakeProvider queue are unaffected.
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=lambda *_: None, query_fn=lambda t: [],
        phases=["triage"], max_hunts=0, recon_strategist_enabled=True)

    stored = apex.subdomain("h0").state.get("recon_theory_stages")
    assert stored == [{"tool": "amass", "host": "h0",
                       "reason": "wildcard zone, few passive hits"}]


def test_triage_phase_dispatches_host_enum_stages_and_adds_new_subdomain(tmp_path):
    from amaterasu.agent.blackboard import Apex

    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("h0.t.com", live=True, tech=[], tier="core")
    apex.subdomain("h0.t.com").set_fingerprint(
        {"server": {"tech": ["none"], "cve": []}, "client": {}, "js": {}})

    triage_batch_reply = '```json\n[{"host": "h0.t.com", "suspected": []}]\n```'
    recon_theory_reply = ('```json\n{"stages": [{"tool": "amass", "host": "h0.t.com", '
                          '"reason": "r"}]}\n```')
    provider = FakeProvider([triage_batch_reply, recon_theory_reply])

    class _Res:
        def __init__(self, stdout):
            self.stdout = stdout

    def runner_fn(tool, target):
        if tool == "amass":
            return _Res("new.t.com\n")
        return _Res("")

    # ReconStrategist only activates via the dedicated recon_strategist_enabled
    # flag -- see Task 1 Step 3's correction. run() constructs its own Apex from
    # disk internally and returns it -- the pre-run `apex` object above is a
    # separate in-memory instance that never sees later writes, so the
    # assertion below must read the returned instance (established pattern
    # elsewhere in this file, e.g. `apex = run(...)` at line ~138).
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["triage"], max_hunts=0, recon_strategist_enabled=True)

    hosts = {s["host"] for s in apex.state["subdomains"]}
    assert "new.t.com" in hosts


def test_triage_phase_dispatches_content_discovery_stages_and_adds_surface(tmp_path):
    from amaterasu.agent.blackboard import Apex

    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("h0.t.com", live=True, tech=[], tier="core")
    apex.subdomain("h0.t.com").set_fingerprint(
        {"server": {"tech": ["none"], "cve": []}, "client": {}, "js": {}})

    triage_batch_reply = '```json\n[{"host": "h0.t.com", "suspected": []}]\n```'
    recon_theory_reply = ('```json\n{"stages": [{"tool": "waybackurls", '
                          '"host": "h0.t.com", "reason": "r"}]}\n```')
    provider = FakeProvider([triage_batch_reply, recon_theory_reply])

    class _Res:
        def __init__(self, stdout):
            self.stdout = stdout

    def runner_fn(tool, target):
        if tool == "waybackurls":
            return _Res("https://h0.t.com/api/users?id=1\n")
        return _Res("")

    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["triage"], max_hunts=0, recon_strategist_enabled=True)

    surface = apex.subdomain("h0.t.com").state.get("surface", [])
    assert any(s["url"] == "https://h0.t.com/api/users?id=1" for s in surface)


def test_triage_phase_dispatches_port_scan_stages_and_records_open_ports(tmp_path):
    from amaterasu.agent.blackboard import Apex
    from amaterasu.agent.provider import FakeProvider

    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("h0.t.com", live=True, tech=[], tier="core")
    apex.subdomain("h0.t.com").set_fingerprint(
        {"server": {"tech": ["none"], "cve": []}, "client": {}, "js": {}})

    triage_batch_reply = '```json\n[{"host": "h0.t.com", "suspected": []}]\n```'
    recon_theory_reply = ('```json\n{"stages": [{"tool": "naabu", '
                          '"host": "h0.t.com", "reason": "r"}]}\n```')
    provider = FakeProvider([triage_batch_reply, recon_theory_reply])

    class _Res:
        def __init__(self, stdout):
            self.stdout = stdout

    def runner_fn(tool, target):
        if tool == "naabu":
            return _Res("h0.t.com:8080\n")
        return _Res("")

    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["triage"], max_hunts=0, recon_strategist_enabled=True)

    open_ports = apex.subdomain("h0.t.com").state.get("open_ports", [])
    assert {"host": "h0.t.com", "port": 8080} in open_ports


def test_triage_phase_dispatches_screenshot_stages(tmp_path):
    from amaterasu.agent.blackboard import Apex
    from amaterasu.agent.provider import FakeProvider

    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("h0.t.com", live=True, tech=[], tier="core")
    apex.subdomain("h0.t.com").set_fingerprint(
        {"server": {"tech": ["none"], "cve": []}, "client": {}, "js": {}})

    triage_batch_reply = '```json\n[{"host": "h0.t.com", "suspected": []}]\n```'
    recon_theory_reply = ('```json\n{"stages": [{"tool": "gowitness", '
                          '"host": "h0.t.com", "reason": "r"}]}\n```')
    provider = FakeProvider([triage_batch_reply, recon_theory_reply])

    seen_targets = []

    class _Res:
        def __init__(self, stdout):
            self.stdout = stdout

    def runner_fn(tool, target, extra_args=()):
        if tool == "gowitness":
            seen_targets.append(target)
        return _Res("")

    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
        phases=["triage"], max_hunts=0, recon_strategist_enabled=True)

    assert "https://h0.t.com" in seen_targets


def test_triage_phase_dispatches_param_discovery_stages_and_adds_surface(tmp_path):
    from amaterasu.agent.blackboard import Apex
    from amaterasu.agent.provider import FakeProvider

    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("h0.t.com", live=True, tech=[], tier="core")
    apex.subdomain("h0.t.com").set_fingerprint(
        {"server": {"tech": ["none"], "cve": []}, "client": {}, "js": {}})

    triage_batch_reply = '```json\n[{"host": "h0.t.com", "suspected": []}]\n```'
    recon_theory_reply = ('```json\n{"stages": [{"tool": "arjun", '
                          '"host": "h0.t.com", "reason": "r"}]}\n```')
    provider = FakeProvider([triage_batch_reply, recon_theory_reply])

    class _Res:
        def __init__(self, stdout):
            self.stdout = stdout

    def runner_fn(tool, target):
        if tool == "arjun":
            return _Res('{"https://h0.t.com": ["debug"]}')
        return _Res("")

    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["triage"], max_hunts=0, recon_strategist_enabled=True)

    surface = apex.subdomain("h0.t.com").state.get("surface", [])
    assert any(s.get("param") == "debug" for s in surface)


def test_hunt_not_marked_tested_when_agent_raises(tmp_path):
    # run_agent raising mid-hunt must NOT leave the item in tested[] —
    # otherwise a crash/VPN-drop resume silently skips it forever.
    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")

    class _RaisingProvider:
        def complete(self, prompt, **kw):
            raise RuntimeError("simulated crash mid-hunt")

    seed = [{"url": "https://api.t.com/x", "param": "u", "vuln_class": "ssrf", "impact_tier": 1}]
    try:
        run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
            provider=_RaisingProvider(), runner_fn=runner_fn, query_fn=lambda t: [],
            seed_surface=seed, max_hunts=4, phases=["recon", "hunt"])
    except RuntimeError:
        pass

    from amaterasu.agent.blackboard import Apex
    apex = Apex(tmp_path / "t.com")
    sd = apex.subdomain("api.t.com")
    assert sd.state["tested"] == []


def test_hunt_prompt_carries_only_current_query_intel_not_full_run_history(tmp_path):
    # Two hosts, two hunts. The analyst returns one CVE hit per host (different
    # refs). The second hunt's prompt must contain only its own hit, not the
    # first host's accumulated intel — otherwise prompt size grows O(n) with
    # how many hosts have been hunted so far in the run.
    def runner_fn(tool, target):
        if tool == "subfinder":
            return _Res("a.t.com\nb.t.com\n")
        return _Res("")

    hits_by_call = [
        [_Hit("CVE-A", "watchstack", 0, ["lfi"])],
        [_Hit("CVE-B", "watchstack", 0, ["lfi"])],
    ]

    def query_fn(text):
        return hits_by_call.pop(0) if hits_by_call else []

    provider = FakeProvider([])  # default empty-JSON reply for every call

    seed_surface = [
        {"url": "https://a.t.com/x", "param": "f", "vuln_class": "lfi", "impact_tier": 0},
        {"url": "https://b.t.com/x", "param": "f", "vuln_class": "lfi", "impact_tier": 0},
    ]
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=runner_fn, query_fn=query_fn,
        seed_surface=seed_surface, max_hunts=4, phases=["recon", "hunt"],
        always_on=False)

    # The hunt body may carry a TOOL PLAYBOOKS / RECOMMENDED TOOL section ahead of
    # THIS LEAD (spec placement: after the Technique-KB block), so match both headers.
    hunt_prompts = [c for c in provider.calls
                    if "# ROLE: hunt\n" in c and "# THIS LEAD:" in c]
    assert len(hunt_prompts) == 2
    # Retrieval-first (slice-2 t4): the hunt prompt no longer dumps raw intel at
    # all — the hunter pulls it via mcp__rag__rag_search instead. So neither
    # prompt contains either host's CVE ref; there is no cross-host accumulation
    # to leak because nothing is dumped in the first place.
    assert "CVE-A" not in hunt_prompts[0] and "CVE-B" not in hunt_prompts[0]
    assert "CVE-A" not in hunt_prompts[1] and "CVE-B" not in hunt_prompts[1]
    assert "mcp__rag__rag_search" in hunt_prompts[0]
    assert "mcp__rag__rag_search" in hunt_prompts[1]


def test_compute_status_core_done_no_gaps(tmp_path):
    from amaterasu.agent.orchestrator import compute_status
    from amaterasu.agent.blackboard import Apex
    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("api.t.com", live=True, tech=["nginx"], tier="core")
    apex.subdomain("api.t.com").set_fingerprint({"server": {"tech": ["nginx"], "cve": []}})

    status = compute_status(apex)
    assert status["core_done"] is True
    assert status["core_hosts"] == 1
    assert status["cap_gaps"] == []
    assert status["internal_pending"] == 0
    assert status["unvalidated_candidates"] == 0


def test_compute_status_reports_cap_gap(tmp_path):
    from amaterasu.agent.orchestrator import compute_status
    from amaterasu.agent.blackboard import Apex
    from amaterasu.agent.config import SPECIALIZED_PER_HOST

    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("biz.t.com", live=True, tech=[], tier="core")
    sd = apex.subdomain("biz.t.com")
    sd.set_fingerprint({"server": {"tech": ["nginx"], "cve": []}})
    # SPECIALIZED_PER_HOST + 1 suspected classes, only the top N tested
    suspected = [{"vuln_class": f"class{i}", "confidence": 1.0 - i * 0.1, "signal": "", "evidence": ""}
                 for i in range(SPECIALIZED_PER_HOST + 1)]
    sd.set_suspected(suspected)
    for s in suspected[:SPECIALIZED_PER_HOST]:
        sd.mark_tested(f"https://biz.t.com/||{s['vuln_class']}")

    status = compute_status(apex)
    assert len(status["cap_gaps"]) == 1
    assert status["cap_gaps"][0]["host"] == "biz.t.com"
    missed_classes = [m["vuln_class"] for m in status["cap_gaps"][0]["missed"]]
    assert missed_classes == [f"class{SPECIALIZED_PER_HOST}"]


def test_compute_status_counts_internal_pending(tmp_path):
    from amaterasu.agent.orchestrator import compute_status
    from amaterasu.agent.blackboard import Apex
    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("api.t.com", live=True, tech=["nginx"], tier="core")
    apex.subdomain("api.t.com").set_fingerprint({"server": {"tech": ["nginx"], "cve": []}})
    apex.add_subdomain("box.zone.net", live=True, tech=[], tier="internal")
    apex.add_subdomain("box2.zone.net", live=True, tech=[], tier="internal")

    status = compute_status(apex)
    assert status["internal_pending"] == 2


def test_compute_status_counts_unvalidated_candidates(tmp_path):
    from amaterasu.agent.orchestrator import compute_status
    from amaterasu.agent.blackboard import Apex
    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("api.t.com", live=True, tech=["nginx"], tier="core")
    sd = apex.subdomain("api.t.com")
    sd.set_fingerprint({"server": {"tech": ["nginx"], "cve": []}})
    sd.add_candidate({"vuln_class": "ssrf", "poc": "curl https://api.t.com/x"})

    status = compute_status(apex)
    assert status["unvalidated_candidates"] == 1


def test_compute_status_excludes_validated_candidates(tmp_path):
    from amaterasu.agent.orchestrator import compute_status
    from amaterasu.agent.blackboard import Apex
    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("api.t.com", live=True, tech=["nginx"], tier="core")
    sd = apex.subdomain("api.t.com")
    sd.set_fingerprint({"server": {"tech": ["nginx"], "cve": []}})
    sd.add_candidate({"vuln_class": "ssrf", "poc": "x", "_validated": True})
    sd.add_candidate({"vuln_class": "idor", "poc": "y"})

    status = compute_status(apex)
    assert status["unvalidated_candidates"] == 1   # the _validated one is excluded


def _make_done_apex(base, name):
    from amaterasu.agent.blackboard import Apex
    apex = Apex(base / name)
    apex.add_subdomain("api." + name, live=True, tech=["nginx"], tier="core")
    apex.subdomain("api." + name).set_fingerprint({"server": {"tech": ["nginx"], "cve": []}})
    apex.save()
    return apex


def _make_pending_apex(base, name):
    from amaterasu.agent.blackboard import Apex
    apex = Apex(base / name)
    apex.add_subdomain("api." + name, live=True, tech=[], tier="internal")
    apex.save()
    # tier=internal, never fingerprinted -> internal_pending > 0 -> not done
    return apex


def test_find_last_active_apex_skips_done_picks_pending(tmp_path):
    from amaterasu.agent.orchestrator import find_last_active_apex
    _make_done_apex(tmp_path, "done.com")
    _make_pending_apex(tmp_path, "pending.com")
    # done.com's state.json was written most recently (created second in
    # _make_done_apex's two .save() calls), but it's done — must be skipped.
    assert find_last_active_apex(tmp_path) == "pending.com"


def test_find_last_active_apex_picks_newer_mtime_among_pending(tmp_path):
    import time
    from amaterasu.agent.orchestrator import find_last_active_apex
    _make_pending_apex(tmp_path, "older.com")
    time.sleep(0.01)
    _make_pending_apex(tmp_path, "newer.com")
    assert find_last_active_apex(tmp_path) == "newer.com"


def test_find_last_active_apex_none_when_no_apexes(tmp_path):
    from amaterasu.agent.orchestrator import find_last_active_apex
    assert find_last_active_apex(tmp_path) is None


def test_find_last_active_apex_none_when_all_done(tmp_path):
    from amaterasu.agent.orchestrator import find_last_active_apex
    _make_done_apex(tmp_path, "done1.com")
    _make_done_apex(tmp_path, "done2.com")
    assert find_last_active_apex(tmp_path) is None


def test_resolve_apex_dir_passthrough_when_no_match(tmp_path):
    from amaterasu.agent.orchestrator import resolve_apex_dir
    assert resolve_apex_dir("newapex.com", tmp_path) == "newapex.com"


def test_resolve_apex_dir_reuses_exact_case_insensitive_match(tmp_path):
    from amaterasu.agent.orchestrator import resolve_apex_dir
    (tmp_path / "Snapchat.com").mkdir()
    assert resolve_apex_dir("snapchat.com", tmp_path) == "Snapchat.com"


def test_resolve_apex_dir_raises_on_first_label_conflict(tmp_path):
    from amaterasu.agent.orchestrator import resolve_apex_dir
    (tmp_path / "snapchat.com").mkdir()
    with pytest.raises(SystemExit):
        resolve_apex_dir("snapchat", tmp_path)


def test_egress_down_marks_fingerprint_failed_no_dispatch(tmp_path):
    # Pre-seed a host so the fingerprint gate has something to mark. (Recon is
    # itself egress-gated now, so we run fingerprint alone with the host already
    # discovered — this isolates the fingerprint gate's mark-failed behavior.)
    from amaterasu.agent.blackboard import Apex
    seeded = Apex(tmp_path / "t.com")
    seeded.add_subdomain("api.t.com", True, [], "core")

    def runner_fn(tool, target):
        return _Res("")

    provider = FakeProvider([])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["fingerprint"], max_hunts=0,
               egress="proxy", vpn_check_fn=lambda: False)

    sub = next(s for s in apex.state["subdomains"] if s["host"] == "api.t.com")
    sd = apex.subdomain("api.t.com")
    assert sd.state.get("fingerprint_failed") is True
    assert sd.state.get("fingerprint") is None


def test_egress_up_runs_fingerprint_normally(tmp_path):
    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")

    provider = FakeProvider([])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon", "fingerprint"], max_hunts=0,
               egress="proxy", vpn_check_fn=lambda: True)

    sd = apex.subdomain("api.t.com")
    assert sd.state.get("fingerprint_failed") is not True


def test_fingerprint_phase_mines_js_libs_from_sourcemaps(tmp_path, monkeypatch):
    """Task 1.1 step 5: a host whose fingerprint surfaces a sourcemap containing
    a known library version-signature ends up with
    fp["server"]["versions"]["js_libs"] populated after the fingerprint phase."""
    from amaterasu.agent import js_api_miner as jm_mod
    from amaterasu.agent.blackboard import Apex

    monkeypatch.setattr(jm_mod, "_proxy_get", lambda u, timeout=30: "/*! jQuery v1.2.3 */")

    seeded = Apex(tmp_path / "t.com")
    seeded.add_subdomain("api.t.com", True, [], "core")

    def runner_fn(tool, target):
        if tool == "httpx-fp":
            return _Res(json.dumps({"status_code": 200, "tech": []}))
        if tool == "katana":
            return _Res("https://api.t.com/main.js.map\n")
        return _Res("")

    provider = FakeProvider([])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["fingerprint"], max_hunts=0, egress="proxy",
               vpn_check_fn=lambda: True)

    sd = apex.subdomain("api.t.com")
    assert sd.state["fingerprint"]["server"]["versions"]["js_libs"] == {"jquery": "1.2.3"}


# ---------------------------------------------------------------------------
# _read_context tests (Task 4)
# ---------------------------------------------------------------------------
from amaterasu.agent.orchestrator import _read_context


def test_read_context_concatenates_known_files(tmp_path):
    (tmp_path / "CONTEXT.md").write_text("fintech app")
    (tmp_path / "00-scope.md").write_text("*.bank.com")
    result = _read_context(tmp_path)
    assert "fintech app" in result
    assert "*.bank.com" in result


def test_read_context_non_dir_returns_empty(tmp_path):
    f = tmp_path / "program.txt"
    f.write_text("*.example.com")
    assert _read_context(f) == ""


def test_read_context_empty_program_dir_returns_empty(tmp_path):
    # no context files present
    assert _read_context(tmp_path) == ""


# ---------------------------------------------------------------------------
# sector-intel advisory filtering from hunt worklist (Finding 2)
# ---------------------------------------------------------------------------

def test_sector_intel_excluded_from_hunt_worklist():
    """sector-intel advisory must not appear in the worklist-slice passed to hunters."""
    from amaterasu.agent.config import SPECIALIZED_PER_HOST

    # Simulate a suspected list that contains ONLY a sector-intel advisory
    # (the pathological case: no real vuln classes, only the advisory)
    suspected_all = [
        {"vuln_class": "sector-intel", "signal": "finance", "confidence": 0.9, "evidence": ""},
    ]
    filtered = [s for s in suspected_all
                if s.get("vuln_class") != "sector-intel"][:SPECIALIZED_PER_HOST]
    assert filtered == [], "sector-intel must be filtered out before the slice"

    # With a real class alongside the advisory, the real class is kept
    suspected_mixed = [
        {"vuln_class": "sector-intel", "signal": "finance", "confidence": 0.9, "evidence": ""},
        {"vuln_class": "sqli", "signal": "param", "confidence": 0.7, "evidence": ""},
    ]
    filtered_mixed = [s for s in suspected_mixed
                      if s.get("vuln_class") != "sector-intel"][:SPECIALIZED_PER_HOST]
    assert len(filtered_mixed) == 1
    assert filtered_mixed[0]["vuln_class"] == "sqli"


# ---------------------------------------------------------------------------
# _format_cve_leads tests (Task 4)
# ---------------------------------------------------------------------------
from amaterasu.agent.orchestrator import _format_cve_leads


def test_format_cve_leads_one_line_per_cve_capped():
    cves = [
        {"cve_id": "CVE-1", "product": "DbGate", "fp_version": "7.1.8",
         "version_range": "<=7.1.8", "severity": "HIGH", "cvss": 8.8,
         "impact_vector": "RCE", "exploit_links": ["https://poc/1"],
         "tier": "confirmed-version", "confidence": 0.9},
        {"cve_id": "CVE-2", "product": "Zabbix", "fp_version": "",
         "version_range": "", "severity": "CRITICAL", "cvss": 9.9,
         "impact_vector": "SQLi", "exploit_links": [],
         "tier": "possible", "confidence": 0.4},
    ]
    block = _format_cve_leads(cves)
    lines = block.splitlines()
    assert len(lines) == 2
    assert "CVE-1" in lines[0] and "dbgate@7.1.8" in lines[0]
    assert "PoC: https://poc/1" in lines[0]
    assert "[confirmed-version]" in lines[0]
    assert "CVE-2" in lines[1] and "PoC:" in lines[1]  # empty links -> "PoC: "


def test_format_cve_leads_empty_is_empty_string():
    assert _format_cve_leads([]) == ""


def test_format_cve_leads_respects_cap():
    cves = [{"cve_id": f"CVE-{i}", "product": "X", "fp_version": "", "version_range": "",
             "severity": "HIGH", "cvss": 1.0, "impact_vector": "RCE",
             "exploit_links": [], "tier": "possible", "confidence": 0.4}
            for i in range(20)]
    assert len(_format_cve_leads(cves, cap=8).splitlines()) == 8


def test_format_cve_leads_appends_msf_note_when_present():
    cves = [
        {"cve_id": "CVE-1", "product": "DbGate", "fp_version": "7.1.8",
         "version_range": "<=7.1.8", "severity": "HIGH", "cvss": 8.8,
         "impact_vector": "RCE", "exploit_links": ["https://poc/1"],
         "tier": "confirmed-version", "confidence": 0.9,
         "msf_note": "msf: exploit/multi/http/foo_rce (rank excellent) — safe to verify (check-only)"},
    ]
    line = _format_cve_leads(cves).splitlines()[0]
    assert "CVE-1" in line
    assert "msf: exploit/multi/http/foo_rce" in line


def test_format_cve_leads_no_msf_note_key_still_works():
    # backward-compat: a cve dict without msf_note (e.g. from a test fixture
    # that predates this feature) must not raise
    cves = [{"cve_id": "CVE-1", "product": "X", "fp_version": "", "version_range": "",
            "severity": "HIGH", "cvss": 1.0, "impact_vector": "RCE",
            "exploit_links": [], "tier": "possible", "confidence": 0.4}]
    assert "CVE-1" in _format_cve_leads(cves)


def test_context_cves_carry_msf_note_after_triage_batch(tmp_path, monkeypatch):
    """match_cves() output must be annotate()-d with msf_note before it feeds
    the triage prompt's cve_leads text -- i.e. Task 3's orchestrator wiring
    actually ran, not just Task 2's standalone msf_match.annotate().

    NOTE: the plan brief for this task described this test living in
    agent/tests/test_group_a_wiring.py, reusing module-level fixtures
    (_run/_setup_apex/_StubProvider/_runner_fn/_stub_rag/_fake_match_cves)
    said to be defined there. That file does not exist anywhere in this
    repo's history (confirmed via `git log --all -- agent/tests/test_group_a_wiring.py`),
    so this test is written here instead, following this file's own
    triage-phase e2e pattern (see test_triage_caps_sonnet_to_top_n_by_deterministic_confidence
    above) with local monkeypatches standing in for the described fixtures.

    Also NOTE (pre-existing, unrelated to this task): the triage batch loop's
    `sd.state["context_cves"] = context_cves` assignment (agent/orchestrator.py,
    triage phase) is never followed by `sd.save()` before that `sd` object goes
    out of scope, so it never reaches state.json/cve_analyst in a real run --
    confirmed empirically, independent of this task's changes. The msf_note
    DOES correctly reach the triage LLM prompt (`cve_leads`, built in the same
    loop iteration from the same annotated list before persistence would
    matter), which is what this test asserts. Not fixed here -- out of this
    task's scope (agent/orchestrator.py wiring of msf_match.annotate() +
    _format_cve_leads only).
    """
    from amaterasu.agent.blackboard import Apex
    from amaterasu.agent import cve_match as cve_match_mod
    from amaterasu.agent import msf_match as msf_match_mod
    from amaterasu.agent import triage as triage_mod

    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("h0.t.com", live=True, tech=[], tier="core")
    apex.subdomain("h0.t.com").set_fingerprint(
        {"server": {"tech": ["jetty"], "cve": []}, "client": {}, "js": {}})

    fake_cves = [{"cve_id": "CVE-FAKE", "product": "jetty", "fp_version": "",
                  "version_range": "", "severity": "HIGH", "cvss": 7.0,
                  "impact_vector": "RCE", "exploit_links": [], "tier": "possible",
                  "confidence": 0.4}]
    monkeypatch.setattr(cve_match_mod, "match_cves", lambda fp: fake_cves)

    calls = []

    def fake_annotate(cves, runner_fn):
        calls.append(len(cves))
        return [{**c, "msf_note": "TEST-SENTINEL"} for c in cves]

    monkeypatch.setattr(msf_match_mod, "annotate", fake_annotate)

    captured_batches = []
    real_run_triage_batch = triage_mod.run_triage_batch

    def spy_run_triage_batch(hosts, **kw):
        captured_batches.append(hosts)
        return real_run_triage_batch(hosts, **kw)

    monkeypatch.setattr(triage_mod, "run_triage_batch", spy_run_triage_batch)

    provider = FakeProvider([])
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=lambda *_: None, query_fn=lambda t: [],
        phases=["triage"], max_hunts=0)

    assert calls, "msf_match.annotate() was never called from the orchestrator wiring"
    assert captured_batches, "triage batch never ran (fixture regression)"
    item = next(i for i in captured_batches[0] if i["host"] == "h0.t.com")
    assert "TEST-SENTINEL" in item["cve_leads"], (
        "annotated msf_note did not reach the triage prompt's cve_leads text")


def test_definitive_cves_carry_msf_note_from_context_cves(tmp_path, monkeypatch):
    """msf_note must also reach sd.state['definitive_cves'] -- _confirmed_cve_seeds
    (which seeds confirmed findings/the report) reads definitive_cves, NOT
    context_cves, so the evidence-flow claim in spec §4 requires the
    orchestrator to merge msf_note from the annotated context_cves candidates
    onto the matching definitive_cves entries after cve_analyst runs."""
    from amaterasu.agent.blackboard import Apex
    from amaterasu.agent import cve_analyst as cve_analyst_mod

    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("h0.t.com", live=True, tech=[], tier="core")
    sd = apex.subdomain("h0.t.com")
    sd.set_fingerprint({"server": {"tech": ["jetty"], "cve": []}, "client": {}, "js": {}})
    sd.state["context_cves"] = [
        {"cve_id": "CVE-2024-1111", "product": "jetty", "fp_version": "",
         "version_range": "", "severity": "HIGH", "cvss": 7.0,
         "impact_vector": "RCE", "exploit_links": [], "tier": "possible",
         "confidence": 0.4, "msf_note": "TEST-SENTINEL-MSF-NOTE"},
    ]
    sd.save()

    def fake_run_cve_analyst(host, candidates, playbook, **kw):
        # returns a definitive record for the same cve_id, WITHOUT an
        # msf_note -- exactly cve_analyst's real shape (it never sees
        # msf_note, only cve_candidates JSON built from `candidates`).
        return [{"cve_id": "CVE-2024-1111", "verdict": "confirmed",
                 "evidence": "manual PoC"}]

    monkeypatch.setattr(cve_analyst_mod, "run_cve_analyst", fake_run_cve_analyst)

    provider = FakeProvider([])
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=lambda *_: None, query_fn=lambda t: [],
        phases=["cve_analyst"], max_hunts=0)

    definitive = apex.subdomain("h0.t.com").state["definitive_cves"]
    assert len(definitive) == 1
    assert definitive[0]["cve_id"] == "CVE-2024-1111"
    assert definitive[0]["msf_note"] == "TEST-SENTINEL-MSF-NOTE", (
        "msf_note from the matching context_cves candidate did not reach "
        "definitive_cves")


# ---------------------------------------------------------------------------
# _confirmed_cve_seeds tests (Task 5)
# ---------------------------------------------------------------------------
from amaterasu.agent.orchestrator import _confirmed_cve_seeds


def test_confirmed_cve_seeds_only_confirmed():
    definitive = [
        {"cve_id": "CVE-A", "verdict": "confirmed", "severity": "HIGH", "cvss": 8.8,
         "exploitation_steps": "do x", "poc": {"source": "link", "content": "u"}},
        {"cve_id": "CVE-B", "verdict": "plausible", "severity": "HIGH", "cvss": 7.0,
         "exploitation_steps": "", "poc": {}},
        {"cve_id": "CVE-C", "verdict": "rejected", "severity": "LOW", "cvss": 1.0},
    ]
    seeds = _confirmed_cve_seeds(definitive, "h.t.com")
    assert [s["vuln_class"] for s in seeds] == ["known-cve"]
    s = seeds[0]
    assert s["host"] == "h.t.com" and s["case"] == "cve" and s["url"].startswith("https://h.t.com")
    assert s["seed"]["cve_id"] == "CVE-A"


def test_confirmed_cve_seeds_empty():
    assert _confirmed_cve_seeds([], "h.t.com") == []
    assert _confirmed_cve_seeds([{"cve_id": "X", "verdict": "rejected"}], "h.t.com") == []


# ---------------------------------------------------------------------------
# Task 18: No-progress loop guard
# ---------------------------------------------------------------------------

def test_worklist_breaks_after_consecutive_empty_hunts(monkeypatch, tmp_path):
    """Genuine provider spin — every hunt returns an EMPTY reply (no text at all,
    i.e. a rate-limited / dead LLM) — must break the worklist after NO_PROGRESS_CAP
    consecutive empty hunts, emit loop_detected, and stop well before exhausting the
    seeded surface. (A reply of `[]` is a CLEAN result, not spin — see the coverage
    test below.)"""
    from amaterasu.agent.telemetry import parse_events
    from amaterasu.agent.config import NO_PROGRESS_CAP
    from amaterasu.agent import orchestrator
    # Pinned to width=1: the no-progress cap is checked only after a whole WAVE's
    # worth of already-dispatched hunts is merged, so at width>1 the exact count is
    # allowed to overshoot the cap by up to (width-1) — a documented, deliberate
    # consequence of parallel dispatch (Spec 4), not something width=1's precise
    # per-lead cap-check can express. This test asserts the precise sequential count.
    monkeypatch.setattr(orchestrator, "HUNT_WAVE_WIDTH", 1)

    class _EmptyReplyProvider:
        """Simulates a rate-limited / dead LLM: every call returns an empty string
        so `hres['raw']` is falsy and the hunt produced no reply at all."""
        def __init__(self):
            self.calls: list[str] = []

        def complete(self, prompt, *, model="", max_turns=0, timeout=0,
                     tools_on=False, thinking=None) -> str:
            self.calls.append(prompt)
            return ""

    def runner_fn(tool, target):
        if tool == "subfinder":
            return _Res("api.t.com\n")
        return _Res("")

    seed_surface = [
        {"url": f"https://api.t.com/p{i}", "param": f"q{i}",
         "vuln_class": f"vuln{i}", "impact_tier": 0}
        for i in range(12)
    ]

    apex = run(
        "t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=_EmptyReplyProvider(), runner_fn=runner_fn, query_fn=lambda t: [],
        seed_surface=seed_surface,
        max_hunts=50,
        phases=["recon", "hunt"],
    )
    recs = parse_events(apex.dir / "events.jsonl")

    loops = [e for e in recs if e["type"] == "loop_detected"]
    assert loops, "expected loop_detected after repeated EMPTY hunts"
    assert loops[0]["detail"]["reason"] == "consecutive_no_progress"
    assert loops[0]["detail"]["consecutive"] == NO_PROGRESS_CAP

    # per-lead hunt starts: the real per-lead agent_dispatch (carries lead_key).
    # (Used to count the per-lead analyst->hunt phase_change flip, which no longer
    # fires: the top-level phase now stays "hunt" across the hunt loop.)
    hunt_starts = [e for e in recs
                   if e["type"] == "agent_dispatch" and e["detail"].get("lead_key")]
    assert len(hunt_starts) == NO_PROGRESS_CAP     # broke early on genuine spin


def test_clean_probes_do_not_abort_a_rich_worklist(tmp_path):
    """The breadth fix: a hunter that RUNS and clears each distinct endpoint clean
    (returns `[]`, a valid empty result) is doing coverage, NOT spinning. It must
    work through the whole ranked worklist (bounded by the budget) instead of
    aborting after NO_PROGRESS_CAP. Without the fix this aborted at 5/12."""
    from amaterasu.agent.telemetry import parse_events
    from amaterasu.agent.config import NO_PROGRESS_CAP

    class _CleanResultProvider:
        """A working LLM that finds nothing on every endpoint: returns a valid empty
        JSON array. Non-empty raw -> the hunt ran -> coverage, not spin."""
        def complete(self, prompt, *, model="", max_turns=0, timeout=0,
                     tools_on=False, thinking=None) -> str:
            return "```json\n[]\n```"

    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")

    seed_surface = [
        {"url": f"https://api.t.com/p{i}", "param": f"q{i}",
         "vuln_class": f"vuln{i}", "impact_tier": 0}
        for i in range(12)
    ]

    apex = run(
        "t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=_CleanResultProvider(), runner_fn=runner_fn, query_fn=lambda t: [],
        seed_surface=seed_surface, max_hunts=50, phases=["recon", "hunt"],
    )
    recs = parse_events(apex.dir / "events.jsonl")

    assert not [e for e in recs if e["type"] == "loop_detected"], \
        "clean coverage must NOT trip the spin-abort"
    # per-lead hunt starts: the real per-lead agent_dispatch (carries lead_key).
    # (Used to count the per-lead analyst->hunt phase_change flip, which no longer
    # fires: the top-level phase now stays "hunt" across the hunt loop.)
    hunt_starts = [e for e in recs
                   if e["type"] == "agent_dispatch" and e["detail"].get("lead_key")]
    assert len(hunt_starts) > NO_PROGRESS_CAP      # worked past the old cap
    assert len(hunt_starts) >= len(seed_surface)   # all real seeds covered (always-on adds baseline leads on top)


# ---------------------------------------------------------------------------
# Scope file: in-scope patterns + '!'-prefixed exclusions (deny) parsing
# ---------------------------------------------------------------------------

def test_read_scope_splits_allow_and_deny(tmp_path):
    from amaterasu.agent.orchestrator import _read_scope, _read_out_scope
    from amaterasu.agent.scope_gate import ScopeGate

    prog = tmp_path / "program.txt"
    prog.write_text(
        "# comment ignored\n"
        "*.tiktok.com\n"
        "www.pangleglobal.com\n"
        "!usds.tiktok.com\n"
        "!  usdsjv.tiktok.com  \n",  # whitespace around a deny is stripped
        encoding="utf-8",
    )

    in_scope = _read_scope(tmp_path)
    out_scope = _read_out_scope(tmp_path)

    assert in_scope == ["*.tiktok.com", "www.pangleglobal.com"]
    assert out_scope == ["usds.tiktok.com", "usdsjv.tiktok.com"]

    # And the gate built from them fails-closed on the carved-out hosts while
    # still allowing the rest of the wildcard zone.
    gate = ScopeGate(in_scope, out_scope)
    assert gate.allows("https://ads.tiktok.com/")
    assert not gate.allows("https://usds.tiktok.com/")
    assert not gate.allows("https://usdsjv.tiktok.com/")


def test_apex_state_has_no_intel_key(tmp_path):
    from amaterasu.agent.blackboard import Apex
    apex = Apex(tmp_path / "t")
    assert "intel" not in apex.state


def test_apex_has_no_add_intel():
    from amaterasu.agent.blackboard import Apex
    assert not hasattr(Apex, "add_intel")


def test_lead_outcome_hunted_empty_is_no_candidate_not_budget():
    # hunted, no candidate, not stalled, not killed -> the catch-all must NOT
    # claim "budget_exhausted" (that mislabel fooled the miss diagnosis).
    from amaterasu.agent.orchestrator import _lead_outcome

    outcome, cut = _lead_outcome({}, made_progress=False,
                                 cands_after=0, cands_before=0, no_progress=False)
    assert outcome == "capped"
    assert cut == "no_candidate"


def test_lead_outcome_no_progress_unchanged():
    from amaterasu.agent.orchestrator import _lead_outcome

    outcome, cut = _lead_outcome({}, made_progress=False,
                                 cands_after=0, cands_before=0, no_progress=True)
    assert (outcome, cut) == ("capped", "no_progress")


# ---------------------------------------------------------------------------
# Family 2 / Task 2.1 (SP-D): a candidate-count delta alone must NOT promote —
# the hunt never reached the surface, so this is a hollow promotion (SP-A §1:
# 85/130 leads surface_reached=False, 24 promoted anyway). Promotion requires
# BOTH the count delta AND surface_reached evidence.
# ---------------------------------------------------------------------------

def test_lead_outcome_does_not_promote_without_surface_reached():
    from amaterasu.agent.orchestrator import _lead_outcome

    outcome, cut = _lead_outcome({"surface_reached": False}, made_progress=True,
                                 cands_after=1, cands_before=0, no_progress=False)
    assert outcome != "confirmed"
    assert cut != "candidate_promoted"


def test_lead_outcome_promotes_when_surface_reached():
    from amaterasu.agent.orchestrator import _lead_outcome

    outcome, cut = _lead_outcome({"surface_reached": True}, made_progress=True,
                                 cands_after=1, cands_before=0, no_progress=False)
    assert (outcome, cut) == ("confirmed", "candidate_promoted")


# ---------------------------------------------------------------------------
# Task 9 (PB4c): characterize _next_no_progress's reset-on-cand_gain contract
# (fast-follow #2) before flipping HUNT_WAVE_WIDTH's default 1 -> 4. No impl
# change here — these lock existing behavior.
# ---------------------------------------------------------------------------

def test_next_no_progress_resets_on_cand_gain_alone():
    # a candidate promoted this lap resets the spin counter even with no raw/pivot/probe
    from amaterasu.agent.orchestrator import _next_no_progress

    assert _next_no_progress(3, raw=False, cand_gain=True, pivots=0, probed=False) == 0


def test_next_no_progress_increments_only_on_fully_empty_lap():
    from amaterasu.agent.orchestrator import _next_no_progress

    assert _next_no_progress(2, raw=False, cand_gain=False, pivots=0, probed=False) == 3
    assert _next_no_progress(2, raw=True, cand_gain=False, pivots=0, probed=False) == 0


# ---------------------------------------------------------------------------
# Task 7 (PB4a): the real per-wave outcome must reach the director, not "".
# ---------------------------------------------------------------------------

def test_wave_outcomes_carry_the_real_outcome_not_blank(monkeypatch, tmp_path):
    # _process_hunt_result is a closure nested inside run() (it needs sd/elog/
    # gate/etc from the per-host scope) so it cannot be imported and unit-tested
    # directly like _lead_outcome. Instead this drives it through run() with an
    # injected fake Strategist and asserts on what direct_wave actually received
    # — the real regression surface (director reprioritizing on outcome="" blind).
    from amaterasu.agent import orchestrator
    monkeypatch.setattr(orchestrator, "HUNT_WAVE_WIDTH", 2)   # force a real wave

    calls = []

    class _FakeStrategist:
        current_theory = None

        def current_briefing(self):
            return ""

        def direct_wave(self, host, sd_state, wave_outcomes, *, budget):
            calls.append(wave_outcomes)
            return None

        def reflect(self, *a, **kw):
            return None

        def consult(self, call_fn):
            return call_fn()

        def distill(self, *, confirmed_count, apex_host):
            return 0

    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")

    class _EmptyReplyProvider:
        """Every hunt call returns an empty-candidate reply -> both leads in the
        wave close as ("capped", "no_candidate") — deterministic regardless of
        which of the two parallel workers services which lead."""
        def __init__(self):
            self.calls: list[str] = []

        def complete(self, prompt, *, model="", max_turns=0, timeout=0,
                     tools_on=False, thinking=None) -> str:
            self.calls.append(prompt)
            return '```json\n[]\n```'

    seed_surface = [
        {"url": "https://api.t.com/a", "param": "a", "vuln_class": "lfi", "impact_tier": 0},
        {"url": "https://api.t.com/b", "param": "b", "vuln_class": "ssti", "impact_tier": 0},
    ]

    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=_EmptyReplyProvider(), runner_fn=runner_fn, query_fn=lambda t: [],
        seed_surface=seed_surface, max_hunts=2, phases=["recon", "hunt"],
        strategist=_FakeStrategist())

    assert calls, "director (direct_wave) was never invoked"
    wave_outcomes = calls[0]
    assert len(wave_outcomes) == 2
    for entry in wave_outcomes:
        assert entry["outcome"] != ""              # was hardcoded blank before the fix
        assert entry["outcome"] == "no_candidate"   # the real terminal cut, threaded through


# ---------------------------------------------------------------------------
# Task 8 (PB4b): loop_detected fires ONCE per wave, not once per capped result.
# ---------------------------------------------------------------------------

def test_loop_detected_single_emit_per_wave(monkeypatch, tmp_path):
    """A width>1 wave where BOTH results independently trip NO_PROGRESS_CAP must
    still emit loop_detected exactly once — the emit belongs to the wave, not to
    each capped result. Before the fix it fired once per capped result (2x here)."""
    from amaterasu.agent.telemetry import parse_events
    from amaterasu.agent import orchestrator

    monkeypatch.setattr(orchestrator, "HUNT_WAVE_WIDTH", 2)     # force a real wave
    monkeypatch.setattr(orchestrator, "NO_PROGRESS_CAP", 1)     # trip on the very first no-progress hunt

    class _EmptyReplyProvider:
        """Every hunt call returns an empty string (genuine spin) -> both leads in
        the wave count as no-progress and each independently satisfies the cap."""
        def complete(self, prompt, *, model="", max_turns=0, timeout=0,
                     tools_on=False, thinking=None) -> str:
            return ""

    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")

    seed_surface = [
        {"url": "https://api.t.com/a", "param": "a", "vuln_class": "lfi", "impact_tier": 0},
        {"url": "https://api.t.com/b", "param": "b", "vuln_class": "ssti", "impact_tier": 0},
    ]

    apex = run(
        "t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=_EmptyReplyProvider(), runner_fn=runner_fn, query_fn=lambda t: [],
        seed_surface=seed_surface, max_hunts=2, phases=["recon", "hunt"],
    )
    recs = parse_events(apex.dir / "events.jsonl")

    loops = [e for e in recs if e["type"] == "loop_detected"]
    assert len(loops) == 1, f"expected exactly one loop_detected per wave, got {len(loops)}"


def test_loop_detected_reports_tripping_consecutive(monkeypatch, tmp_path):
    """The FIRST-processed lead in the wave trips NO_PROGRESS_CAP (empty reply);
    a LATER lead in the same wave returns a real reply, which resets no_progress
    to 0. The single loop_detected emit for the wave must still report the value
    AT THE MOMENT the cap tripped (NO_PROGRESS_CAP), not the end-of-loop value (0)
    left behind by the later, progress-making lead."""
    from amaterasu.agent.telemetry import parse_events
    from amaterasu.agent import orchestrator

    monkeypatch.setattr(orchestrator, "HUNT_WAVE_WIDTH", 2)     # force a real wave
    monkeypatch.setattr(orchestrator, "NO_PROGRESS_CAP", 1)     # trip on the first no-progress hunt

    class _MixedReplyProvider:
        """Lead on /a gets an empty reply (genuine spin -> trips the cap). Lead on
        /b gets a real (non-empty) reply -> `raw` is truthy -> no_progress resets
        to 0 for that lead. Differentiated by URL in the prompt body, not by call
        order, since wave workers may service leads in either order."""
        def complete(self, prompt, *, model="", max_turns=0, timeout=0,
                     tools_on=False, thinking=None) -> str:
            if "/a" in prompt:
                return ""
            return "no findings on this lead, but a real reply was sent"

    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")

    seed_surface = [
        {"url": "https://api.t.com/a", "param": "a", "vuln_class": "lfi", "impact_tier": 0},
        {"url": "https://api.t.com/b", "param": "b", "vuln_class": "ssti", "impact_tier": 0},
    ]

    apex = run(
        "t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=_MixedReplyProvider(), runner_fn=runner_fn, query_fn=lambda t: [],
        seed_surface=seed_surface, max_hunts=2, phases=["recon", "hunt"],
    )
    recs = parse_events(apex.dir / "events.jsonl")

    loops = [e for e in recs if e["type"] == "loop_detected"]
    assert len(loops) == 1, f"expected exactly one loop_detected per wave, got {len(loops)}"
    assert loops[0]["detail"]["consecutive"] == 1, (
        "consecutive must be the value AT THE TRIP (NO_PROGRESS_CAP=1), not the "
        f"end-of-loop value left by the later, progress-making lead; got "
        f"{loops[0]['detail']['consecutive']!r}")


# ---------------------------------------------------------------------------
# Fix to Task 5 (8d9d804): lateral-discovery attempt cap must be keyed by
# SURFACE (host + vuln_class), not by the exact Worklist lead key — a lead key
# can only ever close through the merge loop once (Worklist's push() rejects
# any key already tested), so per-key counting could never reach
# LEAD_ATTEMPT_CAP. `_track_lateral_attempt` is the small pure helper the merge
# loop now delegates to; unit-test it directly (fires once at cap, never again
# for the same surface, independent per surface), then a focused
# orchestrator-level test drives the real merge loop end to end.
# ---------------------------------------------------------------------------

def test_track_lateral_attempt_fires_once_at_cap_then_guards():
    from amaterasu.agent.orchestrator import _track_lateral_attempt

    attempts: dict = {}
    lateraled: dict = {}
    cap = 3

    # sub-cap closes: never fires
    assert _track_lateral_attempt(attempts, lateraled, "h|lfi", cap) is False
    assert _track_lateral_attempt(attempts, lateraled, "h|lfi", cap) is False
    # 3rd close on this surface reaches the cap -> fires exactly this once
    assert _track_lateral_attempt(attempts, lateraled, "h|lfi", cap) is True
    # a 4th (and 5th) close on the SAME surface must never fire again
    assert _track_lateral_attempt(attempts, lateraled, "h|lfi", cap) is False
    assert _track_lateral_attempt(attempts, lateraled, "h|lfi", cap) is False


def test_track_lateral_attempt_counts_independently_per_surface():
    from amaterasu.agent.orchestrator import _track_lateral_attempt

    attempts: dict = {}
    lateraled: dict = {}
    cap = 3

    # 2 closes on lfi, 2 on xss — neither has reached cap yet
    assert _track_lateral_attempt(attempts, lateraled, "h|lfi", cap) is False
    assert _track_lateral_attempt(attempts, lateraled, "h|xss", cap) is False
    assert _track_lateral_attempt(attempts, lateraled, "h|lfi", cap) is False
    assert _track_lateral_attempt(attempts, lateraled, "h|xss", cap) is False
    # 3rd close on lfi fires; xss is untouched by lfi's trip
    assert _track_lateral_attempt(attempts, lateraled, "h|lfi", cap) is True
    assert lateraled.get("h|xss") is None
    # xss reaches its own cap independently and fires too
    assert _track_lateral_attempt(attempts, lateraled, "h|xss", cap) is True


def test_lateral_discovery_fires_once_per_surface_after_attempt_cap(monkeypatch, tmp_path):
    from amaterasu.agent import orchestrator
    from amaterasu.agent import pivots as pivots_mod

    monkeypatch.setattr(orchestrator, "HUNT_WAVE_WIDTH", 1)   # deterministic, one lead per wave

    calls = []
    _orig_lateral_discovery = pivots_mod.lateral_discovery

    def _tracking_lateral_discovery(parent):
        calls.append(parent)
        return _orig_lateral_discovery(parent)

    monkeypatch.setattr(orchestrator.pivots_mod, "lateral_discovery", _tracking_lateral_discovery)

    class _EmptyReplyProvider:
        """Every hunt call returns an empty-candidate reply -> every lead closes
        as ("capped", "no_candidate") — the exact outcome this fix must count."""
        def complete(self, prompt, *, model="", max_turns=0, timeout=0,
                     tools_on=False, thinking=None) -> str:
            return '```json\n[]\n```'

    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")

    # Four DISTINCT leads (unique url/param) sharing one (host, vuln_class)
    # surface — each gets its own Worklist key so all four are dispatchable,
    # but they all count toward the SAME surface bucket under the fix. The
    # host also seeds its always-on baseline leads (cors/security-misconfig/
    # host-header/info-disclosure), which interleave before the lfi leads;
    # max_hunts=5 is tuned to stop the run right at the 3rd lfi close (the
    # trip point) and before any lateral-pivot children get a chance to run
    # (those pivot leads carry vuln_class="" and would otherwise legitimately
    # trip their OWN surface's cap too, muddying this assertion).
    seed_surface = [
        {"url": f"https://api.t.com/p{i}", "param": f"p{i}", "vuln_class": "lfi",
         "impact_tier": 0}
        for i in range(4)
    ]

    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=_EmptyReplyProvider(), runner_fn=runner_fn, query_fn=lambda t: [],
        seed_surface=seed_surface, max_hunts=5, phases=["recon", "hunt"])

    assert len(calls) == 1, (
        f"expected lateral_discovery to fire exactly once (at LEAD_ATTEMPT_CAP "
        f"no-progress/no-candidate closes on the same surface) and never again "
        f"once _lateraled is set; fired {len(calls)} times")


def test_make_provider_hybrid_returns_hybrid_wrapping_deepseek():
    from amaterasu.agent import orchestrator
    from amaterasu.agent.ollama_provider import HybridProvider
    from amaterasu.agent.deepseek.provider import DeepSeekProvider

    provider = orchestrator._make_provider(
        "hybrid", in_scope=["api.t.com"], mcp_config=None, allowed_tools=None)
    assert isinstance(provider, HybridProvider)
    assert isinstance(provider._deepseek, DeepSeekProvider)


def test_make_provider_ollama_returns_ollamaprovider_wrapping_deepseek():
    from amaterasu.agent import orchestrator
    from amaterasu.agent.ollama_provider import OllamaProvider
    from amaterasu.agent.deepseek.provider import DeepSeekProvider

    provider = orchestrator._make_provider(
        "ollama", in_scope=["api.t.com"], mcp_config=None, allowed_tools=None)
    assert isinstance(provider, OllamaProvider)
    assert isinstance(provider._deepseek, DeepSeekProvider)


def test_strix_exploit_is_a_default_phase():
    from amaterasu.agent.config import PHASES
    assert "strix_exploit" in PHASES


def test_strix_exploit_skips_cleanly_with_no_triaged_candidate(tmp_path):
    from amaterasu.agent.orchestrator import run
    from amaterasu.agent.provider import FakeProvider

    provider = FakeProvider([])
    apex = run("t.com", in_scope=["*.t.com"], base=tmp_path,
               provider=provider, runner_fn=lambda tool, target: _Res(""),
               query_fn=lambda text: [], phases=["strix_exploit"])

    events_path = apex.dir / "events.jsonl"
    records = [json.loads(l) for l in events_path.read_text().splitlines()]
    types = [r["type"] for r in records]
    assert "strix_exploit_skipped" in types
    assert "strix_exploit_done" not in types  # never actually invoked strix


# ---------------------------------------------------------------------------
# Slice 2: race-burst evidence block in the 7-Q gate body
# ---------------------------------------------------------------------------
from amaterasu.agent.orchestrator import _validate_body


def test_validate_body_includes_race_block_on_signal():
    cand = {"vuln_class": "race", "url": "https://h/x"}
    race = {"ran": True, "verdict": {"confidence": "strong", "signal": True,
                                     "why": "5/20 concurrent burst requests succeeded"}}
    body = _validate_body(cand, race_evidence=race)
    assert "DETERMINISTIC RACE BURST" in body
    assert "5/20 concurrent burst requests succeeded" in body


def test_validate_body_omits_race_when_none():
    cand = {"vuln_class": "race", "url": "https://h/x"}
    assert "RACE BURST" not in _validate_body(cand, race_evidence=None)


# ---------------------------------------------------------------------------
# Slice 3: XSS evidence block — un-hedge on proven HTML reflection
# ---------------------------------------------------------------------------
def test_validate_body_xss_confirm_on_executable_html_reflection():
    body = _validate_body({"vuln_class": "xss", "url": "https://h/x"},
                          xss_evidence={"reflected": True, "html_context": True,
                                        "executable_context": True,
                                        "probe_url": "https://h/x?q=MARK"})
    assert "CONFIRM" in body
    assert "proof of actual script execution" not in body


def test_validate_body_xss_hedge_on_inert_html_container():
    # reflected unescaped in text/html but inside textarea/comment -> not executable
    body = _validate_body({"vuln_class": "xss", "url": "https://h/x"},
                          xss_evidence={"reflected": True, "html_context": True,
                                        "executable_context": False,
                                        "probe_url": "https://h/x?q=MARK"})
    assert "INERT" in body
    assert "CONFIRM." not in body


def test_validate_body_xss_hedge_on_non_html():
    body = _validate_body({"vuln_class": "xss", "url": "https://h/x"},
                          xss_evidence={"reflected": True, "html_context": False,
                                        "content_type": "application/json",
                                        "probe_url": "https://h/x?q=MARK"})
    assert "non-HTML" in body or "application/json" in body


def test_validate_body_xss_reject_on_escaped():
    body = _validate_body({"vuln_class": "xss", "url": "https://h/x"},
                          xss_evidence={"reflected": False, "escaped": True})
    assert "REJECT" in body


# ---------------------------------------------------------------------------
# Phase cohesion: per-lead analyst/senior sub-steps must not flip the pipeline phase
# ---------------------------------------------------------------------------

def test_hunt_loop_never_flips_phase_to_analyst_or_senior(tmp_path):
    """Breaks if the per-lead analyst-intel step or senior consult flips the
    top-level pipeline phase (phase_change -> 'analyst'/'senior'): that spams
    events.jsonl, flickers the TUI strip and lands a non-canonical token in
    state.json. The sub-steps stay observable via lead_analyst / consult events."""
    from amaterasu.agent.telemetry import parse_events
    from amaterasu.agent.config import PHASES

    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")

    provider = FakeProvider([
        '```json\n[]\n```',   # payload_smith
        '```json\n{"reason":"blocked","host":"api.t.com","vuln_class":"ssrf",'
        '"signal":"500 on payload","tried":["curl x"],"question":"how bypass?"}\n```',
        '```json\n{"assessment":"try a bypass"}\n```',   # senior
        '```json\n[]\n```',                              # continued hunt
    ])
    seed = [{"url": "https://api.t.com/x", "param": "u", "vuln_class": "ssrf",
             "impact_tier": 1}]
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               seed_surface=seed, max_hunts=4, phases=["recon", "hunt"])
    recs = parse_events(apex.dir / "events.jsonl")

    new_phases = [e["detail"].get("new") for e in recs if e["type"] == "phase_change"]
    assert "analyst" not in new_phases and "senior" not in new_phases
    assert all(p in PHASES for p in new_phases)
    assert apex.state["phase"] in PHASES or apex.state["phase"] == "init"
    # no event stamps a non-canonical phase either
    assert not [e for e in recs if e.get("phase") in ("analyst", "senior")]
    # the work is still observable via its sub-events
    la = [e for e in recs if e["type"] == "lead_analyst"]
    assert la and la[0]["phase"] == "hunt" and la[0]["host"] == "api.t.com"
    assert la[0]["detail"]["vuln_class"] == "ssrf"
    consult = [e for e in recs if e["type"] == "consult"]
    assert consult and consult[0]["phase"] == "hunt"
    assert consult[0]["detail"]["role"] == "senior"
