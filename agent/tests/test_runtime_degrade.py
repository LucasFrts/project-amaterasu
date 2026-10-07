"""A tool that violates its runtime contract is reported once and never run
again in that run. In trip-focus, four dead tools were retried 322 times."""
from dataclasses import dataclass, field

from amaterasu.agent.orchestrator import _instrument_runner


@dataclass
class FakeResult:
    tool: str
    exit_code: int
    stdout: str = ""
    stderr: str = ""
    duration_s: float = 0.0
    ran: bool = True
    scope_ok: bool = True
    target: str | None = "https://www.trip.com"
    command: str = "nuclei -u https://www.trip.com"
    output_files: list = field(default_factory=list)


class FakeElog:
    def __init__(self):
        self.events = []
        self._current_phase = "fingerprint"

    def emit(self, type, *, host=None, phase=None, detail=None, parent=None):
        self.events.append({"type": type, "detail": detail or {}})
        return f"e{len(self.events)}"

    def subsystem(self, name, *, host=None, phase=None, **counters):
        self.events.append({"type": "subsystem", "detail": {"name": name, **counters}})


NUCLEI = {"name": "nuclei", "invoke": "nuclei -u {target}",
          "health": {"net_class": "proxied", "degrade_policy": "block",
                     "required_for": ["fingerprint"],
                     "runtime": {"expect": {"min_duration_ms": 25000}}}}
HTTPX = {"name": "httpx-fp", "invoke": "httpx -u {target} -json",
         "health": {"net_class": "proxied", "degrade_policy": "block",
                    "required_for": ["recon"],
                    "runtime": {"expect": {"format": "json"}}}}


def test_a_contract_violation_emits_tool_degraded(tmp_path):
    elog = FakeElog()
    calls = []

    def runner(tool, target, extra_args=()):
        calls.append(tool)
        return FakeResult("nuclei", 0, stdout="", duration_s=10.393)

    wrapped = _instrument_runner(runner, elog, tmp_path, registry=[NUCLEI, HTTPX])
    wrapped("nuclei", "https://www.trip.com")

    degraded = [e for e in elog.events if e["type"] == "tool_degraded"]
    assert len(degraded) == 1
    assert degraded[0]["detail"]["tool"] == "nuclei"
    assert degraded[0]["detail"]["reason"] == "impossible_speed"


def test_a_degraded_tool_is_not_run_again(tmp_path):
    elog = FakeElog()
    calls = []

    def runner(tool, target, extra_args=()):
        calls.append(target)
        return FakeResult("nuclei", 0, stdout="", duration_s=10.393)

    wrapped = _instrument_runner(runner, elog, tmp_path, registry=[NUCLEI])
    wrapped("nuclei", "https://a.trip.com")
    wrapped("nuclei", "https://b.trip.com")
    wrapped("nuclei", "https://c.trip.com")

    assert calls == ["https://a.trip.com"]          # only the first actually ran
    # The skipped calls still return a ToolResult-shaped object, never None:
    res = wrapped("nuclei", "https://d.trip.com")
    assert res.ran is False and res.exit_code == 123
    # ...and the alarm is not re-emitted for every skip.
    assert len([e for e in elog.events if e["type"] == "tool_degraded"]) == 1
    # Each skip DOES emit a real tool_run event (exit=123, ran=False) — this is
    # what cost_report.health_section's "executions saved" count matches on;
    # without it, the real pipeline never produces the record the consumer
    # expects (see test_cost_report_health.test_counts_executions_saved_by_disabling,
    # which otherwise only proves the counting logic against a hand-built record).
    skip_runs = [e for e in elog.events
                 if e["type"] == "tool_run" and e["detail"].get("exit") == 123
                 and e["detail"].get("ran") is False]
    assert len(skip_runs) == 3          # the b/c/d.trip.com calls
    assert all(e["detail"]["tool"] == "nuclei" for e in skip_runs)


def test_a_preflight_disabled_tool_never_runs_at_all(tmp_path):
    elog = FakeElog()
    calls = []

    def runner(tool, target, extra_args=()):
        calls.append(tool)
        return FakeResult("gau", 0, stdout="x" * 100, duration_s=30.0)

    wrapped = _instrument_runner(runner, elog, tmp_path, registry=[],
                                 disabled={"gau"})
    res = wrapped("gau", "https://www.trip.com")
    assert calls == []
    assert res.ran is False


def test_a_healthy_tool_is_untouched(tmp_path):
    elog = FakeElog()

    def runner(tool, target, extra_args=()):
        return FakeResult("httpx-fp", 0, stdout='{"status_code":200}', duration_s=1.2)

    wrapped = _instrument_runner(runner, elog, tmp_path, registry=[HTTPX])
    for n in range(3):
        assert wrapped("httpx-fp", f"https://{n}.trip.com").ran is True
    assert [e for e in elog.events if e["type"] == "tool_degraded"] == []
    assert len([e for e in elog.events if e["type"] == "tool_run"]) == 3


def test_tool_run_events_are_still_emitted_exactly_as_before(tmp_path):
    elog = FakeElog()

    def runner(tool, target, extra_args=()):
        return FakeResult("httpx-fp", 0, stdout='{"status_code":200}', duration_s=1.2)

    wrapped = _instrument_runner(runner, elog, tmp_path)   # no registry: back-compat
    wrapped("httpx-fp", "https://www.trip.com")
    run_events = [e for e in elog.events if e["type"] == "tool_run"]
    assert len(run_events) == 1
    d = run_events[0]["detail"]
    assert d["tool"] == "httpx-fp" and d["exit"] == 0 and d["stdout_bytes"] == 19
    assert d["result_ref"].endswith("tool_0.txt")
