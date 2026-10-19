"""End-to-end wiring: the battery phase runs inside run() (deterministic, no LLM)
and writes its brief to per-host state before the hunt would read it."""

from amaterasu.agent.orchestrator import run
from amaterasu.agent.provider import FakeProvider


class _Res:
    def __init__(self, out):
        self.stdout = out


def _reflect(method, url, headers, body):
    return {"status": 200, "headers": {}, "body": ""}


def test_battery_phase_runs_and_writes_brief(tmp_path, monkeypatch):
    monkeypatch.setattr("amaterasu.agent.cve_match.match_cves", lambda *a, **k: [])
    monkeypatch.setattr("amaterasu.agent.cve_match.fp_products", lambda *a, **k: [])

    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")

    provider = FakeProvider([])  # no LLM calls expected (recon + battery only)
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon", "battery"], battery_send_fn=_reflect)

    assert provider.calls == []  # battery is deterministic — zero LLM
    sd = apex.subdomain("api.t.com")
    assert isinstance(sd.state.get("battery"), dict)
    # the brief shape the hunt bridge reads
    for k in ("confirmed_classes", "signals", "cleared_classes", "staged_candidates"):
        assert k in sd.state["battery"]


def test_battery_off_writes_no_brief(tmp_path, monkeypatch):
    monkeypatch.setattr("amaterasu.agent.cve_match.match_cves", lambda *a, **k: [])
    monkeypatch.setattr("amaterasu.agent.cve_match.fp_products", lambda *a, **k: [])

    def runner_fn(tool, target):
        return _Res("api.t.com\n") if tool == "subfinder" else _Res("")

    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=FakeProvider([]), runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon", "battery"], battery=False, battery_send_fn=_reflect)
    sd = apex.subdomain("api.t.com")
    assert sd.state.get("battery") == {}  # phase disabled -> default untouched
