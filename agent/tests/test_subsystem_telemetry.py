"""Subsystems merged since the last eval emitted nothing, so a run could not tell
a working one from a silently dead one. These tests pin the emit sites."""
import json
import pathlib
import tempfile

from amaterasu.agent import orchestrator
from amaterasu.agent.memory.writer import NullMemoryWriter
from amaterasu.agent.provider import FakeProvider
from amaterasu.agent.telemetry import EventLog


class _Res:
    def __init__(self, out=""):
        self.stdout = out


def _runner_fn(tool, target):
    return _Res("api.acme.com\n") if tool == "subfinder" else _Res("")


def _events_of(apex_dir: pathlib.Path) -> list[dict]:
    p = apex_dir / "events.jsonl"
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()]


def _subsystems(events, name):
    return [e for e in events
            if e.get("type") == "subsystem" and (e["detail"] or {}).get("name") == name]


def _run(**kw):
    d = tempfile.mkdtemp()
    apex = orchestrator.run(
        "acme.com", in_scope=["*.acme.com"], base=pathlib.Path(d),
        provider=FakeProvider([]), runner_fn=_runner_fn, query_fn=lambda t: [],
        phases=["recon", "fingerprint"], egress="off",
        vpn_check_fn=lambda: True, memory_writer=NullMemoryWriter(), **kw)
    return apex, _events_of(apex.dir)


def test_event_log_subsystem_helper_writes_uniform_grammar():
    with tempfile.TemporaryDirectory() as d:
        el = EventLog(pathlib.Path(d))
        el.subsystem("msf_match", host="h", phase="triage", cves=4, annotated=2)
        ev = json.loads((pathlib.Path(d) / "events.jsonl").read_text().splitlines()[0])
    assert ev["type"] == "subsystem"
    assert ev["detail"] == {"name": "msf_match", "cves": 4, "annotated": 2}
    assert ev["host"] == "h" and ev["phase"] == "triage"


def test_subsystem_helper_never_raises_on_unserializable_counter():
    # Telemetry must never be able to abort a hunt. An odd counter value is
    # swallowed, not propagated.
    with tempfile.TemporaryDirectory() as d:
        el = EventLog(pathlib.Path(d))
        el.subsystem("x", weird=object())   # must not raise


def test_fingerprint_emits_a_subsystem_event_per_host():
    apex, events = _run()
    fps = _subsystems(events, "fingerprint")
    assert fps, "fingerprint produced no subsystem event — it would grade DEAD"
    d = fps[0]["detail"]
    for k in ("products", "endpoints", "secrets", "sourcemaps"):
        assert k in d, f"fingerprint telemetry missing counter {k}"


def test_cve_match_and_msf_match_emit_during_triage(tmp_path):
    # Both run inside triage over an already-fingerprinted host, so drive that
    # phase directly rather than inferring their health from the fingerprint pass.
    from amaterasu.agent.blackboard import Apex

    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("h0", live=True, tech=[], tier="core")
    apex.subdomain("h0").set_fingerprint(
        {"server": {"tech": ["nginx"], "cve": ["CVE-2024-1"]}, "client": {}, "js": {}})

    orchestrator.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
                     provider=FakeProvider([]), runner_fn=lambda *_: None,
                     query_fn=lambda t: [], phases=["triage"], max_hunts=0)

    events = _events_of(apex.dir)
    assert _subsystems(events, "cve_match"), "cve_match invisible in telemetry"
    msf = _subsystems(events, "msf_match")
    assert msf, "msf_match invisible in telemetry — Group C would grade DEAD"
    assert "annotated" in msf[0]["detail"]
    # The ROE policy gate is built inside triage; its allow-side must be visible
    # too, not only its denials.
    pg = _subsystems(events, "policy_gate")
    assert pg, "policy_gate only observable when it DENIES — a gate that stopped "\
               "being consulted would look identical to a permissive one"
    assert pg[0]["detail"]["source"] in ("roe", "default")


def test_session_start_records_the_run_configuration():
    # The health report distinguishes "disabled by the operator" from "broken"
    # using this record; without it every optional subsystem reads as broken.
    _, events = _run(payload_forge=False)
    start = next(e for e in events if e["type"] == "session_start")
    assert start["detail"]["payload_forge"] is False
    assert start["detail"]["recon_strategist"] is False
    assert start["detail"]["egress"] == "off"
