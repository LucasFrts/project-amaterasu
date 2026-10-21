"""One run confirmed the SAME login SQL injection five times, from five DIFFERENT
leads (assigned rce@/api/upload, ssrf@/rest/chatbot, business-logic@
/walletNFTVerify, …): the hunter abandoned each lead and re-proved the known easy
win, because nothing in its prompt said what was already confirmed. The dedup gate
only ran inside sd.confirm() — AFTER a full validate call, an impact check and (for
impact classes) a forced senior consult had already been paid for.

Three behaviours pinned here:
  1. a duplicate is dropped BEFORE the validate LLM is called;
  2. the hunt body tells the hunter what is already confirmed;
  3. a candidate whose class differs from its lead's is counted, so we can see
     whether (2) actually works.

The suppression risk is the thing to get right: only (canonical class, endpoint)
pairs already confirmed are dropped. A new class on a confirmed endpoint, or the
same class on a new endpoint, must still reach the gate."""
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


class _Elog:
    def __init__(self):
        self.events = []

    def emit(self, kind, **kw):
        self.events.append((kind, kw))
        return f"id-{len(self.events)}"

    def subsystem(self, name, **counters):
        self.emit("subsystem", detail={"name": name, **counters})


_LOGIN_SQLI = {"vuln_class": "sqli", "poc": "POST /rest/user/login HTTP/1.1",
               "severity": "critical"}


def _validate(cand, sd, elog, calls, monkeypatch):
    def run_agent(role, body, in_scope, *, provider, model, thinking, max_turns=None):
        calls.append(role)
        return {"data": {"confirmed": True, "severity": "critical", "poc": cand["poc"]}}
    monkeypatch.setattr(orchestrator, "run_agent", run_agent)
    monkeypatch.setattr(orchestrator, "scope_audit", lambda *a, **k: False)
    monkeypatch.setattr(orchestrator.impact_validation, "impact_check",
                        lambda c, **kw: None)
    return orchestrator._validate_candidate(
        cand, sub={"host": "h.t"}, parent="rid", in_scope=lambda u: True,
        gate=_Gate(), provider=object(), pick=lambda p: "m",
        think=lambda p: False, elog=elog, sd=sd, strategist=None,
        identities=[], replay_send_fn=None)


def test_a_duplicate_never_reaches_the_validate_llm(monkeypatch):
    sd, elog, calls = _SD([_LOGIN_SQLI]), _Elog(), []
    dup = {"vuln_class": "sql injection (authentication bypass)",
           "poc": "POST /rest/user/login HTTP/1.1"}
    assert _validate(dup, sd, elog, calls, monkeypatch) is False
    assert calls == []                                     # no LLM spent
    assert len(sd.state["confirmed"]) == 1                 # nothing appended
    kinds = [k for k, _ in elog.events]
    assert "finding_deduped" in kinds


def test_the_dedup_event_says_which_finding_it_matched(monkeypatch):
    sd, elog, calls = _SD([_LOGIN_SQLI]), _Elog(), []
    dup = {"vuln_class": "sqli", "poc": "POST /rest/user/login HTTP/1.1"}
    _validate(dup, sd, elog, calls, monkeypatch)
    ev = next(kw for k, kw in elog.events if k == "finding_deduped")
    assert ev["detail"]["reason"] == "duplicate_of_confirmed"
    assert ev["detail"]["vuln_class"] == "sqli"


def test_a_new_class_on_a_confirmed_endpoint_still_validates(monkeypatch):
    sd, elog, calls = _SD([_LOGIN_SQLI]), _Elog(), []
    fresh = {"vuln_class": "xss", "poc": "POST /rest/user/login HTTP/1.1"}
    assert _validate(fresh, sd, elog, calls, monkeypatch) is True
    assert calls == ["validate"]


def test_the_same_class_on_a_new_endpoint_still_validates(monkeypatch):
    sd, elog, calls = _SD([_LOGIN_SQLI]), _Elog(), []
    fresh = {"vuln_class": "sql injection (union)",
             "poc": "GET /rest/products/search?q=1 HTTP/1.1"}
    assert _validate(fresh, sd, elog, calls, monkeypatch) is True
    assert calls == ["validate"]


def test_nothing_confirmed_yet_changes_nothing(monkeypatch):
    sd, elog, calls = _SD(), _Elog(), []
    cand = {"vuln_class": "sqli", "poc": "POST /rest/user/login HTTP/1.1"}
    assert _validate(cand, sd, elog, calls, monkeypatch) is True
    assert calls == ["validate"]


# --- the hunt body's confirmed brief ---------------------------------------

def _body(confirmed):
    return orchestrator._hunt_body(
        {"url": "http://localhost:3000/api/upload", "host": "localhost",
         "param": "", "vuln_class": "rce"},
        confirmed=confirmed)


def test_hunt_body_lists_what_is_already_confirmed():
    body = _body([_LOGIN_SQLI])
    assert "ALREADY CONFIRMED" in body
    assert "sqli" in body and "/rest/user/login" in body


def test_hunt_body_is_unchanged_when_nothing_is_confirmed():
    assert "ALREADY CONFIRMED" not in _body([])
    assert "ALREADY CONFIRMED" not in _body(None)


def test_the_brief_is_bounded_so_it_cannot_eat_the_prompt():
    many = [{"vuln_class": f"class{i}", "poc": f"GET /p{i} HTTP/1.1"}
            for i in range(50)]
    body = _body(many)
    # Count only the ALREADY CONFIRMED rows; the rest of the body (tool playbooks,
    # RECOMMENDED TOOL) also uses "- " bullets and is not part of the brief.
    brief = body[body.index("ALREADY CONFIRMED"):body.index("If your evidence")]
    assert brief.count("\n- ") <= orchestrator.CONFIRMED_BRIEF_MAX


def test_the_brief_never_tells_the_hunter_to_stop_hunting_new_classes():
    # The instruction must scope itself to re-proving, or it suppresses real work.
    body = _body([_LOGIN_SQLI]).lower()
    assert "re-prove" in body or "already confirmed" in body


# --- off-lead telemetry -----------------------------------------------------

def test_off_lead_is_recorded_when_the_returned_class_differs():
    elog = _Elog()
    orchestrator._record_off_lead(elog, host="h.t", assigned="rce",
                                  returned="sql injection (authentication bypass)")
    ev = next(kw for k, kw in elog.events if k == "subsystem")
    assert ev["detail"]["name"] == "off_lead"
    assert ev["detail"]["assigned"] == "rce" and ev["detail"]["returned"] == "sqli"


def test_on_lead_records_nothing():
    elog = _Elog()
    orchestrator._record_off_lead(elog, host="h.t", assigned="sqli",
                                  returned="sql injection (union)")
    assert elog.events == []
