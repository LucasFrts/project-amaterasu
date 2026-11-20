"""XXE explore-battery route: feed XML/SOAP content-type POST endpoints from
the explore_bot capture rows into `assemble()` so the already-merged `xxe`
battery class (templates `agent/battery/templates/xxe/*.yaml`, gated
`content_type_profile: [xml, soap]`) fires on a LIVE XML/SOAP endpoint.

The XXE templates bind SOLELY on an endpoint's observed content-type (xml/soap)
-- `loader.match_templates`' content-type gate -- so nothing upstream routed an
XML-body endpoint into the battery: `_corpus_safe_endpoints` drops every
non-idempotent (POST) corpus endpoint, and `_explore_iiv_records` skips every
non-JSON observed body. This pass mirrors `_phase_iiv_explore_battery` exactly
(reads the SAME explore capture rows, builds endpoints DIRECTLY, bypasses
`_corpus_safe_endpoints`, runs the SAME `assemble()`/`executor.run()` machinery,
shares the run-wide WriteLedger) but keeps ONLY the XML/SOAP records and filters
the assembled scenarios to `vuln_class == "xxe"`.

Safety: the XXE POST is declared `safety: minimal-write`; the executor's
fail-closed `_write_gate` permits exactly a minimal-write POST (never a
destructive verb). No gate is loosened here -- the write-safety decision stays
in `executor.run`, keyed on the template's own `safety`.
"""
from __future__ import annotations

import json

from amaterasu.agent import orchestrator as orch
from amaterasu.agent.blackboard import Apex


def _apex(tmp_path, host="h"):
    apex = Apex(tmp_path / "apex")
    apex.add_subdomain(host, live=True, tech=[])
    sd = apex.subdomain(host)
    sd.state["fingerprint"] = {"server": "nginx"}
    sd.save()
    return apex


def _write_explore_row(apex, host, *, url, body_shape, method="POST",
                        content_type="application/xml"):
    d = apex.dir / "replay" / "explore"
    d.mkdir(parents=True, exist_ok=True)
    row = {"method": method, "url": url, "headers": {"Content-Type": content_type},
           "body_shape": body_shape}
    path = d / f"{host}.jsonl"
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(row) + "\n")


def _benign_200(method, url, headers, body):
    """A 2xx with no file signature + no collaborator callback -- the XXE
    scenarios still RUN (rows exist) but never confirm, so a test can assert
    the route fires without needing a live vulnerable target."""
    return {"status": 200, "headers": {}, "body": "ok"}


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

    def note_position(self, **kw):
        pass


class _FakeRunState:
    def __init__(self, apex, *, send_fn, elog=None):
        self.apex = apex
        self.gate = _AllowAllGate()
        self.in_scope = [s["host"] for s in apex.state.get("subdomains", [])]
        self.elog = elog if elog is not None else _RecElog()
        self.battery_send_fn = send_fn
        self.mock = True

    def set_phase(self, phase):
        pass


def _bodies_event(elog):
    found = None
    for etype, detail in elog.events:
        if etype == "subsystem" and detail.get("name") == "battery_xxe":
            found = detail
    return found


# --- pure helpers -----------------------------------------------------------


def test_content_type_is_xml_soap_matches_xml_and_soap_only():
    assert orch._content_type_is_xml_soap("application/xml")
    assert orch._content_type_is_xml_soap("text/xml; charset=utf-8")
    assert orch._content_type_is_xml_soap("application/soap+xml")
    assert not orch._content_type_is_xml_soap("application/json")
    assert not orch._content_type_is_xml_soap("application/x-www-form-urlencoded")
    assert not orch._content_type_is_xml_soap(None)
    assert not orch._content_type_is_xml_soap("")


def test_xxe_endpoint_from_record_carries_content_type_and_body_inject():
    from amaterasu.agent import corpus as corpus_mod
    rec = corpus_mod.from_capture(
        {"method": "POST", "url": "https://t.example/svc",
         "headers": {"Content-Type": "application/xml"},
         "body_shape": {"a": "str"}}, source="explore")
    ep = orch._xxe_endpoint_from_record(rec, 0)
    assert ep["inject_at"] == "body"
    assert "xml" in (ep["content_type"] or "").lower()
    assert ep["url"] == "https://t.example/svc"
    assert ep["path"] == "/svc"


# --- record selection: ONLY xml/soap bodies --------------------------------


def test_explore_xxe_records_keeps_xml_drops_json():
    from amaterasu.agent import corpus as corpus_mod  # noqa: F401
    rows = [
        {"method": "POST", "url": "http://h/xmlsvc",
         "headers": {"Content-Type": "application/xml"},
         "body_shape": {"root": "str"}},
        {"method": "POST", "url": "http://h/jsonsvc",
         "headers": {"Content-Type": "application/json"},
         "body_shape": {"rating": "int"}},
    ]
    recs, skipped = orch._explore_xxe_records("h", rows, gate=_AllowAllGate())
    assert len(recs) == 1
    assert "xmlsvc" in recs[0].url
    assert skipped == 1


def test_explore_xxe_records_denying_gate_drops_record():
    rows = [{"method": "POST", "url": "http://h/xmlsvc",
             "headers": {"Content-Type": "application/xml"},
             "body_shape": {"root": "str"}}]
    recs, _skipped = orch._explore_xxe_records("h", rows, gate=_DenyAllGate())
    assert recs == []


# --- phase-level: _phase_xxe_explore_battery --------------------------------


def test_phase_runs_xxe_scenarios_when_xml_body_captured(tmp_path):
    apex = _apex(tmp_path, host="h")
    _write_explore_row(apex, "h", url="http://h/soap/endpoint",
                        body_shape={"Envelope": "str"})
    rs = _FakeRunState(apex, send_fn=_benign_200)
    orch._phase_xxe_explore_battery(rs)

    brief = apex.subdomain("h").state.get("battery") or {}
    assert brief.get("xxe_results"), "the XXE pass produced no results at all"
    assert all(r.get("vuln_class") == "xxe" for r in brief["xxe_results"]), brief["xxe_results"]

    detail = _bodies_event(rs.elog)
    assert detail is not None
    assert detail["battery_xxe_bodies"] == 1


def test_phase_actually_posts_an_external_entity_xml_body(tmp_path):
    """The whole point: the route makes the classic-file-read XXE probe fire
    LIVE -- a POST with an XML body carrying the external-entity file read."""
    apex = _apex(tmp_path, host="h")
    _write_explore_row(apex, "h", url="http://h/xmlsvc",
                        body_shape={"root": "str"})
    sent = []

    def send_fn(method, url, headers, body):
        sent.append((method, url, body))
        return _benign_200(method, url, headers, body)

    rs = _FakeRunState(apex, send_fn=send_fn)
    orch._phase_xxe_explore_battery(rs)

    # minimal-write POST was ALLOWED through the write gate (not refused)
    assert any(m == "POST" for (m, _u, _b) in sent), sent
    # and it carried a real external-entity file read (proves the XXE class fired)
    assert any(b and "file:///etc/passwd" in b for (_m, _u, b) in sent), sent


def test_phase_skips_non_xml_capture_sends_nothing(tmp_path):
    apex = _apex(tmp_path, host="h")
    _write_explore_row(apex, "h", url="http://h/jsonsvc",
                        body_shape={"rating": "int"},
                        content_type="application/json")
    rs = _FakeRunState(apex, send_fn=lambda *a, **k: (_ for _ in ()).throw(
        AssertionError("a non-XML capture must never be sent by the XXE route")))
    orch._phase_xxe_explore_battery(rs)

    assert apex.subdomain("h").state.get("battery") in (None, {})
    detail = _bodies_event(rs.elog)
    assert detail is not None
    assert detail["battery_xxe_bodies"] == 0
    assert detail["bodies_skipped_non_xml"] == 1


def test_phase_zero_capture_is_a_clean_noop(tmp_path):
    apex = _apex(tmp_path, host="h")
    rs = _FakeRunState(apex, send_fn=_benign_200)
    orch._phase_xxe_explore_battery(rs)  # no replay/explore dir at all

    assert apex.subdomain("h").state.get("battery") in (None, {})
    detail = _bodies_event(rs.elog)
    assert detail is not None
    assert detail["battery_xxe_bodies"] == 0


def test_phase_never_raises_with_no_rows(tmp_path):
    apex = _apex(tmp_path, host="h")
    rs = _FakeRunState(apex, send_fn=lambda *a, **k: (_ for _ in ()).throw(
        AssertionError("no send should happen with zero captured bodies")))
    orch._phase_xxe_explore_battery(rs)  # must not raise


def test_phase_merges_additively_never_clobbers_iiv_or_phase4(tmp_path):
    apex = _apex(tmp_path, host="h")
    sd = apex.subdomain("h")
    sd.state["battery"] = {
        "confirmed_classes": ["ssrf"],
        "signals": [{"url": "http://h/warm", "param": "u", "vuln_class": "ssrf"}],
        "staged_candidates": [],
        "cleared_classes": ["xss"],
        "refused_classes": [],
        "results": [{"scenario_id": "phase4-ssrf"}],
        "iiv_results": [{"scenario_id": "iiv-y"}],
    }
    sd.save()
    _write_explore_row(apex, "h", url="http://h/xmlsvc", body_shape={"root": "str"})
    rs = _FakeRunState(apex, send_fn=_benign_200)
    orch._phase_xxe_explore_battery(rs)

    brief = apex.subdomain("h").state["battery"]
    # phase-4 + IIV evidence both survive untouched
    assert brief["results"] == [{"scenario_id": "phase4-ssrf"}]
    assert brief["iiv_results"] == [{"scenario_id": "iiv-y"}]
    assert "ssrf" in brief["confirmed_classes"]
    # and the XXE pass's own rows were added under their own key
    assert brief.get("xxe_results")


def test_phase_shares_the_write_ledger(tmp_path):
    from amaterasu.agent.battery.executor import WriteLedger

    apex = _apex(tmp_path, host="h")
    _write_explore_row(apex, "h", url="http://h/xmlsvc", body_shape={"root": "str"})
    rs = _FakeRunState(apex, send_fn=_benign_200)
    shared = WriteLedger()
    rs.battery_write_ledger = shared
    orch._phase_xxe_explore_battery(rs)
    assert rs.battery_write_ledger is shared
    assert shared.used > 0


def test_phase_idempotent_second_run_fires_no_new_writes(tmp_path):
    apex = _apex(tmp_path, host="h")
    _write_explore_row(apex, "h", url="http://h/xmlsvc", body_shape={"root": "str"})
    sent = []

    def send_fn(method, url, headers, body):
        sent.append((method, url))
        return _benign_200(method, url, headers, body)

    rs = _FakeRunState(apex, send_fn=send_fn)
    orch._phase_xxe_explore_battery(rs)
    assert apex.subdomain("h").state.get("battery", {}).get("xxe_results")
    writes_after_first = len(sent)
    assert writes_after_first > 0

    orch._phase_xxe_explore_battery(rs)   # same rs -- a "resume"
    assert len(sent) == writes_after_first              # no new traffic sent

    detail = _bodies_event(rs.elog)
    assert detail["hosts_ran"] == 0


def test_phase_battery_refresh_reruns(tmp_path):
    apex = _apex(tmp_path, host="h")
    _write_explore_row(apex, "h", url="http://h/xmlsvc", body_shape={"root": "str"})
    rs = _FakeRunState(apex, send_fn=_benign_200)
    orch._phase_xxe_explore_battery(rs)
    rs.battery_refresh = True
    orch._phase_xxe_explore_battery(rs)
    detail = _bodies_event(rs.elog)
    assert detail["hosts_ran"] == 1
