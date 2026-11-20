"""DOM-render XSS oracle WIRING — the live confirmation path for client-side/SPA
XSS the server-body probe (`xss_probe`) is blind to.

Covers three layers:
  * `xss_dom_oracle.xss_dom_check` — the orchestration seam (benign marker,
    fail-closed scope gate, injectable `dom_oracle_fn`);
  * `orchestrator._validate_body` — the new DOM-render evidence block into the 7-Q gate;
  * `orchestrator._validate_candidate` — the wiring that fires the oracle during
    validate and injects its verdict as gate EVIDENCE (never auto-confirm).
"""
from amaterasu.agent import orchestrator
from amaterasu.agent import xss_dom_oracle


class _AllowGate:
    def allows(self, url):
        return True


class _DenyGate:
    def allows(self, url):
        return False


# --- the orchestration seam ------------------------------------------------
def test_xss_dom_check_confirms_when_marker_executes():
    # Fake backend reports a real execution side-effect (the injected handler set
    # the window global, read back via the JS context) -> executed.
    fn = lambda url, probe: {"global_set": True}
    out = xss_dom_oracle.xss_dom_check(
        {"vuln_class": "dom-xss", "url": "https://h.t/app?q=v", "param": "q"},
        scope_gate=_AllowGate(), dom_oracle_fn=fn)
    assert out is not None and out["ran"] is True and out["executed"] is True
    assert out["probe_url"].startswith("https://h.t/app?q=")


def test_xss_dom_check_dialog_fired_is_executed():
    fn = lambda url, probe: {"dialog_fired": True}
    out = xss_dom_oracle.xss_dom_check(
        {"vuln_class": "xss", "url": "https://h.t/app?q=v", "param": "q"},
        scope_gate=_AllowGate(), dom_oracle_fn=fn)
    assert out["executed"] is True


def test_xss_dom_check_reflected_but_not_executed_is_not_confirmed():
    # THE FP GUARD: the backend reports the marker present in the DOM text but NO
    # execution side-effect (global never set) -> ran, but NOT executed. Reflection
    # alone must never confirm.
    fn = lambda url, probe: {"global_set": False, "dom_present": True,
                             "dom_html": "<img src=x onerror=alert(1)> reflected"}
    out = xss_dom_oracle.xss_dom_check(
        {"vuln_class": "xss", "url": "https://h.t/app?q=v", "param": "q"},
        scope_gate=_AllowGate(), dom_oracle_fn=fn)
    assert out is not None and out["ran"] is True and out["executed"] is False


def test_xss_dom_check_out_of_scope_refused_never_navigates():
    navigated = []
    fn = lambda url, probe: navigated.append(url) or {"global_set": True}
    out = xss_dom_oracle.xss_dom_check(
        {"vuln_class": "xss", "url": "https://evil.test/app?q=v", "param": "q"},
        scope_gate=_DenyGate(), dom_oracle_fn=fn)
    assert out is None            # refused
    assert navigated == []        # fail-closed: the browser was never driven


def test_xss_dom_check_none_backend_is_none():
    out = xss_dom_oracle.xss_dom_check(
        {"vuln_class": "xss", "url": "https://h.t/app?q=v", "param": "q"},
        scope_gate=_AllowGate(), dom_oracle_fn=None)
    assert out is None


def test_xss_dom_check_backend_unknown_is_none():
    # oracle backend returned None (no browser) -> UNKNOWN, never a confirmation.
    out = xss_dom_oracle.xss_dom_check(
        {"vuln_class": "xss", "url": "https://h.t/app?q=v", "param": "q"},
        scope_gate=_AllowGate(), dom_oracle_fn=lambda u, m: None)
    assert out is None


def test_xss_dom_check_non_xss_is_none():
    fn = lambda url, probe: {"global_set": True}
    out = xss_dom_oracle.xss_dom_check(
        {"vuln_class": "idor", "url": "https://h.t/app?q=v", "param": "q"},
        scope_gate=_AllowGate(), dom_oracle_fn=fn)
    assert out is None


def test_skip_reason_attribution():
    fn = lambda url, marker: None
    assert xss_dom_oracle.skip_reason({"vuln_class": "xss", "url": "https://h/x?q=1"},
                                      dom_oracle_fn=None) == "no_backend"
    assert xss_dom_oracle.skip_reason({"vuln_class": "idor", "url": "https://h/x?q=1"},
                                      dom_oracle_fn=fn) == "not_xss"
    assert xss_dom_oracle.skip_reason({"vuln_class": "xss", "url": ""},
                                      dom_oracle_fn=fn) == "no_url"
    assert xss_dom_oracle.skip_reason({"vuln_class": "xss", "url": "https://h/bare"},
                                      dom_oracle_fn=fn) == "no_injection_point"
    assert xss_dom_oracle.skip_reason({"vuln_class": "xss", "url": "https://h/x?q=1"},
                                      dom_oracle_fn=fn) is None


# --- the validate-body evidence block --------------------------------------
def test_validate_body_dom_xss_confirm_on_execution():
    body = orchestrator._validate_body(
        {"vuln_class": "dom-xss", "url": "https://h/x"},
        dom_evidence={"ran": True, "executed": True, "marker": "amaXX",
                      "probe_url": "https://h/x?q=MARK"})
    assert "DOM-RENDER" in body
    assert "CONFIRM" in body


def test_validate_body_dom_xss_reject_on_no_execution():
    body = orchestrator._validate_body(
        {"vuln_class": "dom-xss", "url": "https://h/x"},
        dom_evidence={"ran": True, "executed": False, "marker": "amaXX",
                      "probe_url": "https://h/x?q=MARK"})
    assert "DOM-RENDER" in body
    assert "REJECT" in body


def test_validate_body_omits_dom_block_when_none():
    body = orchestrator._validate_body({"vuln_class": "xss", "url": "https://h/x"},
                                       dom_evidence=None)
    assert "DOM-RENDER" not in body


# --- the _validate_candidate wiring ----------------------------------------
class _SD:
    def __init__(self):
        self.confirmed = []

    def confirm(self, f):
        self.confirmed.append(f)


class _Elog:
    def __init__(self):
        self.events = []

    def emit(self, kind, **kw):
        self.events.append((kind, kw))
        return f"id-{len(self.events)}"

    def subsystem(self, name, **counters):
        self.emit("subsystem", detail={"name": name, **counters})


def _run_agent_stub(captured):
    def run_agent(role, body, in_scope, *, provider, model, thinking, max_turns=None):
        captured["body"] = body
        return {"data": {"confirmed": True, "severity": "high", "poc": "p"}}
    return run_agent


def test_validate_candidate_injects_dom_xss_evidence_into_gate(monkeypatch):
    captured = {}
    monkeypatch.setattr(orchestrator, "run_agent", _run_agent_stub(captured))
    monkeypatch.setattr(orchestrator, "scope_audit", lambda *a, **k: False)
    monkeypatch.setattr(orchestrator.impact_validation, "impact_check", lambda cand, **kw: None)
    sd, elog = _SD(), _Elog()
    fn = lambda url, probe: {"global_set": True}
    promoted = orchestrator._validate_candidate(
        {"vuln_class": "dom-xss", "url": "https://h.t/app?q=v", "param": "q", "poc": "p"},
        sub={"host": "h.t"}, parent="rid", in_scope=lambda u: True, gate=_AllowGate(),
        provider=object(), pick=lambda p: "m", think=lambda p: False,
        elog=elog, sd=sd, strategist=None, identities=[], replay_send_fn=None,
        dom_oracle_fn=fn)
    assert promoted is True
    assert "DOM-RENDER" in captured["body"]                       # DOM evidence reached the gate
    assert any(k == "xss_dom_check" for k, _ in elog.events)      # telemetry emitted


def test_validate_candidate_no_dom_evidence_when_out_of_scope(monkeypatch):
    captured = {}
    monkeypatch.setattr(orchestrator, "run_agent", _run_agent_stub(captured))
    monkeypatch.setattr(orchestrator, "scope_audit", lambda *a, **k: False)
    monkeypatch.setattr(orchestrator.impact_validation, "impact_check", lambda cand, **kw: None)
    sd, elog = _SD(), _Elog()
    navigated = []
    fn = lambda url, probe: navigated.append(url) or {"global_set": True}
    orchestrator._validate_candidate(
        {"vuln_class": "dom-xss", "url": "https://evil.test/app?q=v", "param": "q", "poc": "p"},
        sub={"host": "evil.test"}, parent="rid", in_scope=lambda u: True, gate=_DenyGate(),
        provider=object(), pick=lambda p: "m", think=lambda p: False,
        elog=elog, sd=sd, strategist=None, identities=[], replay_send_fn=None,
        dom_oracle_fn=fn)
    assert "DOM-RENDER" not in captured["body"]    # no misleading evidence
    assert navigated == []                         # fail-closed, never navigated


def test_validate_candidate_dom_oracle_none_byte_unchanged_prompt(monkeypatch):
    # Default (no dom_oracle_fn / --mock): the DOM path is inert, prompt unchanged.
    captured = {}
    monkeypatch.setattr(orchestrator, "run_agent", _run_agent_stub(captured))
    monkeypatch.setattr(orchestrator, "scope_audit", lambda *a, **k: False)
    monkeypatch.setattr(orchestrator.impact_validation, "impact_check", lambda cand, **kw: None)
    sd, elog = _SD(), _Elog()
    orchestrator._validate_candidate(
        {"vuln_class": "dom-xss", "url": "https://h.t/app?q=v", "param": "q", "poc": "p"},
        sub={"host": "h.t"}, parent="rid", in_scope=lambda u: True, gate=_AllowGate(),
        provider=object(), pick=lambda p: "m", think=lambda p: False,
        elog=elog, sd=sd, strategist=None, identities=[], replay_send_fn=None)
    assert "DOM-RENDER" not in captured["body"]
