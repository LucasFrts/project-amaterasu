"""Orchestrator wiring for the deterministic subdomain-takeover sweep.

`_phase_fingerprint` runs `_subdomain_takeover_scan` once at the end; a confirmed
2-fact dangling-CNAME detection is a complete detection-only finding, so it is
promoted directly (scope-audited) rather than re-judged by the LLM gate.
"""
from amaterasu.agent import orchestrator as orch
from amaterasu.agent import subdomain_takeover as sdt
from amaterasu.agent.blackboard import Apex


class _AllowAllGate:
    def allows(self, url):
        return True


class _DenyAllGate:
    def allows(self, url):
        return False


class _RecElog:
    def __init__(self):
        self.events = []

    def emit(self, etype, **kw):
        self.events.append((etype, kw))
        return f"e{len(self.events)}"

    def subsystem(self, name, **kw):
        self.events.append(("subsystem", {"name": name, **kw}))


class _FakeRunState:
    def __init__(self, apex, *, gate=None, egress="proxy", vpn_up=True,
                 apex_host="example.com"):
        self.apex = apex
        self.apex_host = apex_host
        self.gate = gate or _AllowAllGate()
        self.egress = egress
        self._vpn_up = vpn_up
        self.elog = _RecElog()

    def vpn_check_fn(self):
        return self._vpn_up


def _apex(tmp_path, hosts=("take.example.com",)):
    apex = Apex(tmp_path / "apex")
    for h in hosts:
        apex.add_subdomain(h, live=True, tech=[])
    return apex


def _finding(host="take.example.com"):
    return {"vuln_class": "subdomain-takeover", "severity": "high", "host": host,
            "url": f"https://{host}", "poc": "detection only, NOT claimed (ROE)",
            "evidence": f"CNAME {host} -> b.s3.amazonaws.com (aws-s3)",
            "provider": "aws-s3", "detection_path": "http-signature"}


def test_confirmed_takeover_promoted_directly(tmp_path, monkeypatch):
    apex = _apex(tmp_path)
    rs = _FakeRunState(apex)
    monkeypatch.setattr(orch.subdomain_takeover_mod, "run_scan",
                        lambda hosts, **k: [_finding()])
    orch._subdomain_takeover_scan(rs)
    confirmed = apex.subdomain("take.example.com").state.get("confirmed") or []
    assert any(c.get("vuln_class") == "subdomain-takeover" for c in confirmed)
    assert any(e[0] == "subdomain_takeover" and e[1]["detail"]["confirmed"]
               for e in rs.elog.events)


def test_variant_hosts_excluded_from_scan(tmp_path, monkeypatch):
    apex = _apex(tmp_path, hosts=("a.example.com", "pt.example.com"))
    apex.subdomain("pt.example.com").state["variant_of"] = "a.example.com"
    apex.subdomain("pt.example.com").save()
    # also tag it on the apex-level subdomain record (that is what the scan reads)
    for s in apex.state["subdomains"]:
        if s["host"] == "pt.example.com":
            s["variant_of"] = "a.example.com"
    apex.save()
    seen = {}

    def _cap(hosts, **k):
        seen["hosts"] = list(hosts)
        return []
    monkeypatch.setattr(orch.subdomain_takeover_mod, "run_scan", _cap)
    orch._subdomain_takeover_scan(rs := _FakeRunState(apex))
    assert "pt.example.com" not in seen["hosts"]
    assert "a.example.com" in seen["hosts"]


def test_out_of_scope_poc_not_promoted(tmp_path, monkeypatch):
    apex = _apex(tmp_path)
    rs = _FakeRunState(apex, gate=_DenyAllGate())
    # finding poc references a host; deny-all gate => scope_audit flags touched-out
    monkeypatch.setattr(orch.subdomain_takeover_mod, "run_scan",
                        lambda hosts, **k: [_finding()])
    orch._subdomain_takeover_scan(rs)
    confirmed = apex.subdomain("take.example.com").state.get("confirmed") or []
    assert not confirmed


def test_egress_down_passes_egress_ok_false(tmp_path, monkeypatch):
    apex = _apex(tmp_path)
    rs = _FakeRunState(apex, egress="proxy", vpn_up=False)  # egress pool down
    seen = {}

    def _cap(hosts, **k):
        seen["egress_ok"] = k.get("egress_ok")
        return []
    monkeypatch.setattr(orch.subdomain_takeover_mod, "run_scan", _cap)
    orch._subdomain_takeover_scan(rs)
    assert seen["egress_ok"] is False


def test_scan_exception_never_sinks_phase(tmp_path, monkeypatch):
    apex = _apex(tmp_path)
    rs = _FakeRunState(apex)
    monkeypatch.setattr(orch.subdomain_takeover_mod, "run_scan",
                        lambda hosts, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    orch._subdomain_takeover_scan(rs)  # must not raise


def test_always_emits_subsystem_event_even_with_zero_findings(tmp_path, monkeypatch):
    # wiring doctrine: 0 findings must still emit a `ran` subsystem event, so a
    # silent clean scan is distinguishable from one that never ran / errored.
    apex = _apex(tmp_path)
    rs = _FakeRunState(apex)
    monkeypatch.setattr(orch.subdomain_takeover_mod, "run_scan", lambda hosts, **k: [])
    orch._subdomain_takeover_scan(rs)
    subs = [e for e in rs.elog.events
            if e[0] == "subsystem" and e[1].get("name") == "subdomain_takeover"]
    assert subs and subs[-1][1]["ran"] is True
    assert subs[-1][1]["findings"] == 0 and subs[-1][1]["hosts_scanned"] == 1


def test_scan_exception_emits_error_subsystem(tmp_path, monkeypatch):
    apex = _apex(tmp_path)
    rs = _FakeRunState(apex)
    monkeypatch.setattr(orch.subdomain_takeover_mod, "run_scan",
                        lambda hosts, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    orch._subdomain_takeover_scan(rs)
    subs = [e for e in rs.elog.events
            if e[0] == "subsystem" and e[1].get("name") == "subdomain_takeover"]
    assert subs and subs[-1][1]["ran"] is False and subs[-1][1]["error"]
