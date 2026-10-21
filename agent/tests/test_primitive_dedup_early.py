"""Pre-validate primitive-level dedup. One poison-null-byte `/ftp` read was confirmed
ten times as separate findings, each paying a full validate LLM call. The exact-endpoint
gate (test_confirmed_dedup_early.py) cannot see that: every filename is a different
endpoint. This layer recognizes the same technique (family + bypass signature + parent
path) on a sibling resource and fans the already-confirmed verdict out, with no validate
call, only after a scope audit and a read-only reachability probe of the candidate's own
PoC. Same harness style as test_confirmed_dedup_early.py.
"""
from __future__ import annotations

from amaterasu.agent import orchestrator


class _Gate:
    def allows(self, url):
        return True


class _SD:
    def __init__(self, confirmed=None):
        self.state = {"confirmed": list(confirmed or [])}

    def confirm(self, f):
        self.state["confirmed"].append(f)
        return True

    def save(self):
        pass


class _Elog:
    def __init__(self):
        self.events = []

    def emit(self, kind, **kw):
        self.events.append((kind, kw))
        return f"id-{len(self.events)}"

    def subsystem(self, name, **counters):
        self.emit("subsystem", detail={"name": name, **counters})

    def kinds(self):
        return [k for k, _ in self.events]


_CANON = {"vuln_class": "info-disclosure", "severity": "medium",
          "poc": "GET http://localhost:3000/ftp/package.json.bak%2500.md HTTP/1.1"}

_FILES = ["coupons_2013.md.bak", "incident-support.kdbx", "encrypt.pyc",
          "suspicious_errors.yml", "eastere.gg", "eastere.gg.2", "path_traversal",
          ".env", "legal.md"]


def _cand(name, cls="info-disclosure"):
    url = f"http://localhost:3000/ftp/{name}%2500.md"
    return {"vuln_class": cls, "url": url, "method": "GET",
            "poc": f"GET {url} HTTP/1.1"}


def _ok_send(method, url, headers, body):
    return {"status": 200, "headers": {}, "body": "x" * 500}


def _dead_send(method, url, headers, body):
    return {"status": 404, "headers": {}, "body": ""}


def _setup(monkeypatch, calls, *, scope_hits=None):
    def run_agent(role, body, in_scope, *, provider, model, thinking, max_turns=None):
        calls.append(role)
        return {"data": {"confirmed": True, "severity": "medium",
                         "poc": body if isinstance(body, str) else ""}}
    monkeypatch.setattr(orchestrator, "run_agent", run_agent)
    monkeypatch.setattr(orchestrator, "scope_audit",
                        lambda text, gate: list(scope_hits or []))
    monkeypatch.setattr(orchestrator.impact_validation, "skip_reason",
                        lambda *a, **k: "test")
    monkeypatch.setattr(orchestrator.xss_probe, "skip_reason", lambda *a, **k: "test")
    monkeypatch.setattr(orchestrator.race_validation, "skip_reason",
                        lambda *a, **k: "test")


def _validate(cand, sd, elog, *, send_fn):
    return orchestrator._validate_candidate(
        cand, sub={"host": "h.t"}, parent="rid", in_scope=lambda u: True,
        gate=_Gate(), provider=object(), pick=lambda p: "m",
        think=lambda p: False, elog=elog, sd=sd, strategist=None,
        identities=[], replay_send_fn=send_fn)


def test_ten_ftp_instances_pay_one_validate_call(monkeypatch):
    calls = []
    _setup(monkeypatch, calls)
    # Cap raised past the 9 siblings so every instance fans out as its own echo.
    monkeypatch.setattr(orchestrator, "PRIMITIVE_FANOUT_CAP", len(_FILES))
    sd, elog = _SD([dict(_CANON)]), _Elog()
    for name in _FILES:
        _validate(_cand(name), sd, elog, send_fn=_ok_send)
    assert calls == []                               # zero validate calls
    assert len(sd.state["confirmed"]) == 1 + len(_FILES)
    echoes = [f for f in sd.state["confirmed"] if f.get("_primitive_fanout")]
    assert len(echoes) == len(_FILES)
    assert all(f["_primitive_of"] == _CANON["poc"] for f in echoes)
    assert elog.kinds().count("primitive_fanout") == len(_FILES)
    assert "finding_deduped" not in elog.kinds()


def test_default_cap_bounds_echoes_and_counts_the_rest(monkeypatch):
    calls = []
    _setup(monkeypatch, calls)
    sd, elog = _SD([dict(_CANON)]), _Elog()
    for name in _FILES:
        _validate(_cand(name), sd, elog, send_fn=_ok_send)
    assert calls == []
    echoes = [f for f in sd.state["confirmed"] if f.get("_primitive_fanout")]
    assert len(echoes) == orchestrator.PRIMITIVE_FANOUT_CAP
    assert sd.state["confirmed"][0]["_primitive_fanout_overflow"] == (
        len(_FILES) - orchestrator.PRIMITIVE_FANOUT_CAP)


def test_cap_stops_fanout_and_counts_overflow_on_canonical(monkeypatch):
    calls = []
    _setup(monkeypatch, calls)
    monkeypatch.setattr(orchestrator, "PRIMITIVE_FANOUT_CAP", 2)
    sd, elog = _SD([dict(_CANON)]), _Elog()
    for name in _FILES[:5]:
        _validate(_cand(name), sd, elog, send_fn=_ok_send)
    assert calls == []
    echoes = [f for f in sd.state["confirmed"] if f.get("_primitive_fanout")]
    assert len(echoes) == 2
    reasons = [kw["detail"].get("reason") for k, kw in elog.events
               if k == "finding_deduped"]
    assert reasons == ["primitive_fanout_capped"] * 3
    assert sd.state["confirmed"][0]["_primitive_fanout_overflow"] == 3


def test_dead_instance_falls_through_to_real_validate(monkeypatch):
    calls = []
    _setup(monkeypatch, calls)
    sd, elog = _SD([dict(_CANON)]), _Elog()
    _validate(_cand(".env"), sd, elog, send_fn=_dead_send)
    assert calls == ["validate"]
    assert "primitive_fanout" not in elog.kinds()


def test_probe_exception_falls_through_to_real_validate(monkeypatch):
    calls = []
    _setup(monkeypatch, calls)

    def boom(method, url, headers, body):
        raise TimeoutError("probe timed out")
    sd, elog = _SD([dict(_CANON)]), _Elog()
    _validate(_cand(".env"), sd, elog, send_fn=boom)
    assert calls == ["validate"]
    assert "primitive_fanout" not in elog.kinds()


def test_out_of_scope_poc_never_takes_the_fanout_branch(monkeypatch):
    calls = []
    _setup(monkeypatch, calls, scope_hits=["evil.example"])
    sd, elog = _SD([dict(_CANON)]), _Elog()
    promoted = _validate(_cand(".env"), sd, elog, send_fn=_ok_send)
    assert calls == ["validate"]                      # real path, not free fan-out
    assert "primitive_fanout" not in elog.kinds()
    assert promoted is False                          # touched_out refuses it there too
    assert len(sd.state["confirmed"]) == 1


def test_no_false_merge_when_one_side_has_no_bypass_marker(monkeypatch):
    calls = []
    _setup(monkeypatch, calls)
    canon = {"vuln_class": "info-disclosure", "severity": "medium",
             "poc": "GET /rest/admin/a%2500.md HTTP/1.1"}
    plain = {"vuln_class": "info-disclosure", "poc": "GET /rest/admin/b HTTP/1.1"}
    sd, elog = _SD([canon]), _Elog()
    _validate(plain, sd, elog, send_fn=_ok_send)
    assert calls == ["validate"]
    assert "primitive_fanout" not in elog.kinds()


def test_kill_switch_restores_pre_fix_behavior(monkeypatch):
    calls = []
    _setup(monkeypatch, calls)
    monkeypatch.setattr(orchestrator, "PRIMITIVE_DEDUP_ENABLED", False)
    sd, elog = _SD([dict(_CANON)]), _Elog()
    for name in _FILES:
        _validate(_cand(name), sd, elog, send_fn=_ok_send)
    assert calls == ["validate"] * len(_FILES)
    assert "primitive_fanout" not in elog.kinds()
