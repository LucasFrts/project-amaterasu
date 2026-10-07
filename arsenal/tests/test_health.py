"""check_output must name each of the five failure modes observed in the
DeepSeek-harness runs. The numbers in these fixtures are real: they come from
targets/trip-focus/src.trip.com/events.jsonl (nuclei 90x 0 bytes in ~10s,
gowitness 90x exit 127, gau 71x 0 bytes, leaklens 71x '[]', ffuf exit 124)."""
from dataclasses import dataclass, field

from amaterasu.arsenal.health import REASONS, Verdict, check_output, health_contract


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
    command: str = ""
    output_files: list = field(default_factory=list)


NUCLEI = {
    "name": "nuclei",
    "invoke": "nuclei -u {target} -severity critical,high,medium -silent",
    "health": {
        "net_class": "proxied",
        "degrade_policy": "block",
        "required_for": ["fingerprint", "triage"],
        "canary": {"net": "local",
                   "cmd": "nuclei -u http://127.0.0.1:9901 -silent -timeout 5",
                   "expect": {"min_bytes": 1, "must_match": "git|config",
                              "format": "lines"}},
        "runtime": {"expect": {"min_duration_ms": 25000, "format": "lines"}},
    },
}
GAU = {
    "name": "gau",
    "invoke": "gau {target} --providers wayback,commoncrawl,otx --threads 5",
    "health": {
        "net_class": "third-party-passive",
        "degrade_policy": "block",
        "required_for": ["recon"],
        "canary": {"net": "tier",
                   "cmd": "gau example.com --providers wayback --threads 2",
                   "expect": {"min_bytes": 50, "format": "lines"}},
        "runtime": {"expect": {"min_bytes": 1, "format": "lines"}},
    },
}
LEAKLENS = {
    "name": "leaklens",
    "invoke": "leaklens scan {target} --crawl --js-intel --format json",
    "health": {
        "net_class": "proxied",
        "degrade_policy": "block",
        "required_for": ["fingerprint"],
        "canary": {"net": "local",
                   "cmd": "leaklens scan http://127.0.0.1:9901 --crawl --js-intel "
                          "--format json --output :memory: --no-update-check",
                   "expect": {"format": "json", "must_match": "CANARY_SECRET"}},
        "runtime": {"expect": {"format": "json"}},
    },
}
NO_CONTRACT = {"name": "arjun", "invoke": "arjun -u {target}"}


def test_reasons_is_a_closed_set():
    assert REASONS == ("binary_missing", "timeout", "empty_output",
                       "bad_format", "impossible_speed", "probe_error")


def test_nuclei_zero_output_in_ten_seconds_is_impossible_speed():
    # exit 0, no stdout, 10.393s over critical+high => templates absent.
    res = FakeResult("nuclei", 0, stdout="", duration_s=10.393)
    v = check_output(NUCLEI, res, contract="runtime")
    assert v.degraded and v.reason == "impossible_speed"
    assert "10393" in v.detail


def test_gowitness_exit_127_is_binary_missing():
    res = FakeResult("gowitness", 127, stdout="", duration_s=0.058)
    v = check_output({"name": "gowitness", "invoke": "gowitness scan single"},
                     res, contract="runtime")
    assert v.degraded and v.reason == "binary_missing"


def test_ffuf_exit_124_is_timeout():
    res = FakeResult("ffuf", 124, stdout="", duration_s=180.102)
    v = check_output({"name": "ffuf", "invoke": "ffuf -u {target}/FUZZ"},
                     res, contract="runtime")
    assert v.degraded and v.reason == "timeout"


def test_gau_zero_bytes_is_empty_output():
    res = FakeResult("gau", 0, stdout="", duration_s=36.1)
    v = check_output(GAU, res, contract="runtime")
    assert v.degraded and v.reason == "empty_output"


def test_leaklens_empty_json_fails_the_canary_but_not_the_runtime_contract():
    # '[]' is valid JSON and a legitimate runtime answer (no secrets found);
    # only the canary, which runs against a fixture with a PLANTED secret,
    # may call it degraded. This split is why canary/runtime are separate.
    res = FakeResult("leaklens", 0, stdout="[]", duration_s=44.3)
    assert check_output(LEAKLENS, res, contract="runtime").ok
    v = check_output(LEAKLENS, res, contract="canary")
    assert v.degraded and v.reason == "bad_format"
    assert "CANARY_SECRET" in v.detail


def test_non_json_where_json_expected_is_bad_format():
    res = FakeResult("leaklens", 0, stdout="warning: no browser\n", duration_s=2.0)
    v = check_output(LEAKLENS, res, contract="runtime")
    assert v.degraded and v.reason == "bad_format"


def test_healthy_run_is_ok():
    res = FakeResult("nuclei", 0, stdout="[cve-2024-1234] http://x\n",
                     duration_s=48.0)
    assert check_output(NUCLEI, res, contract="runtime").ok


def test_tool_without_a_health_block_is_never_degraded():
    res = FakeResult("arjun", 0, stdout="", duration_s=0.1)
    assert check_output(NO_CONTRACT, res, contract="runtime").ok
    assert health_contract(NO_CONTRACT, "runtime") is None


def test_a_gated_out_result_is_not_a_health_signal():
    # scope/confirm/egress refusals set ran=False with exit 125/126. A tool that
    # never executed says nothing about its own health.
    res = FakeResult("gau", 126, stdout="", duration_s=0.0, ran=False)
    assert check_output(GAU, res, contract="runtime").ok


def test_unknown_contract_name_raises():
    import pytest
    with pytest.raises(ValueError):
        health_contract(NUCLEI, "nonsense")
