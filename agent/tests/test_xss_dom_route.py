"""The detect->confirm chain for client-rendered (SPA / DOM) XSS.

The server-body reflection oracle is blind to a SPA that writes the marker into
the DOM after render, so before this wiring NO xss-class candidate ever reached
`_validate_candidate` on a SPA and every SPA XSS died at `detect`. These tests
pin the deterministic path that drives the already-wired DOM oracle on the
detected injection point and routes a real in-DOM execution to the 7-Q gate —
and the guards that keep it false-positive-free and scope-gated.
"""
from types import SimpleNamespace

from amaterasu.agent import orchestrator as orch
from amaterasu.agent.blackboard import Apex


class _Gate:
    def __init__(self, allow=True):
        self._allow = allow

    def allows(self, url):
        return self._allow


def _oracle(otype, evidence):
    return SimpleNamespace(otype=otype, evidence=evidence)


def _row(*, vuln_class="xss", otype="reflection", tier="none", why="marker not reflected",
         endpoint_url="http://h/s", param="q", refused=False):
    return {"vuln_class": vuln_class, "tier": tier, "refused": refused,
            "oracle": _oracle(otype, {"why": why} if why else {}),
            "request": {"url": "http://h/s?q=%22%3E%3Cxss%3E"},
            "endpoint_url": endpoint_url, "param": param}


# --- _battery_brief: emit a DOM candidate for a server-body-blind xss row ------

def test_brief_emits_dom_candidate_for_spa_blind_reflection():
    brief = orch._battery_brief([_row(tier="none", why="marker not reflected")])
    dom = brief["dom_candidates"]
    assert len(dom) == 1
    assert dom[0]["vuln_class"] == "xss"
    assert dom[0]["url"] == "http://h/s" and dom[0]["param"] == "q"
    # a `none` server-body row is NOT a staged (strong) candidate
    assert brief["staged_candidates"] == []


def test_brief_weak_reflection_also_yields_dom_candidate():
    # server-side inert/escaped (weak) can still render live client-side.
    brief = orch._battery_brief([_row(tier="weak", why="")])
    assert len(brief["dom_candidates"]) == 1


def test_brief_strong_reflection_not_duplicated_as_dom_candidate():
    # a strong server-body reflection already reaches validate as a staged
    # candidate; it must not also be re-routed through the DOM oracle.
    brief = orch._battery_brief([_row(tier="strong", why="")])
    assert brief["dom_candidates"] == []
    assert len(brief["staged_candidates"]) == 1


def test_brief_non_xss_reflection_not_a_dom_candidate():
    brief = orch._battery_brief([_row(vuln_class="open-redirect", tier="weak", why="")])
    assert brief["dom_candidates"] == []


def test_brief_unjudgeable_row_not_a_dom_candidate():
    # refused / not-judgeable rows were never scored — never a DOM lead.
    brief = orch._battery_brief([_row(tier="none", why="not-judgeable:soft-404")])
    assert brief["dom_candidates"] == []


def test_brief_row_without_param_not_a_dom_candidate():
    brief = orch._battery_brief([_row(tier="none", param="", why="marker not reflected")])
    assert brief["dom_candidates"] == []


# --- _route_dom_xss_leads: oracle-gated staging, no FP, scope fail-closed ------

def _executing_oracle(url, probe):
    # the injected handler ran in the live page and set the window global -> executed.
    return {"global_set": True, "console_seen": False, "dialog_fired": False}


def _inert_oracle(url, probe):
    # marker landed escaped / as reflected text -> NO execution side-effect.
    return {"global_set": False, "console_seen": False, "dialog_fired": False,
            "dom_present": True, "dom_html": "&lt;img&gt; plain reflected text"}


def test_route_executed_marker_stages_candidate():
    out = orch._route_dom_xss_leads(
        [{"vuln_class": "xss", "url": "http://h/s", "param": "q"}],
        scope_gate=_Gate(allow=True), dom_oracle_fn=_executing_oracle)
    assert len(out) == 1
    assert out[0]["vuln_class"] == "xss"
    assert out[0]["battery_evidence"]["otype"] == "dom-xss"
    assert out[0]["battery_evidence"]["evidence"]["executed"] is True


def test_route_non_executing_marker_does_not_stage():
    # GUARD: a marker that did not execute must NEVER confirm (FP=0 invariant).
    out = orch._route_dom_xss_leads(
        [{"vuln_class": "xss", "url": "http://h/s", "param": "q"}],
        scope_gate=_Gate(allow=True), dom_oracle_fn=_inert_oracle)
    assert out == []


def test_route_out_of_scope_url_refused():
    # GUARD: scope gate fail-closed -> nothing navigated, nothing staged.
    calls = []

    def _oracle_fn(url, marker):
        calls.append(url)
        return _executing_oracle(url, marker)

    out = orch._route_dom_xss_leads(
        [{"vuln_class": "xss", "url": "http://evil/s", "param": "q"}],
        scope_gate=_Gate(allow=False), dom_oracle_fn=_oracle_fn)
    assert out == [] and calls == []  # oracle never driven off an in-scope host


def test_route_no_backend_stages_nothing():
    out = orch._route_dom_xss_leads(
        [{"vuln_class": "xss", "url": "http://h/s", "param": "q"}],
        scope_gate=_Gate(allow=True), dom_oracle_fn=None)
    assert out == []


# --- _battery_bridge: a DOM candidate reaches the gate as an xss candidate -----

def _apex_with_dom(tmp_path):
    apex = Apex(tmp_path / "apex")
    apex.add_subdomain("h", live=True, tech=[])
    sd = apex.subdomain("h")
    sd.state["battery"] = {
        "staged_candidates": [], "signals": [], "confirmed_classes": [],
        "cleared_classes": [], "results": [],
        "dom_candidates": [{"vuln_class": "xss", "url": "http://h/s", "param": "q"}]}
    sd.save()
    return apex


def test_bridge_routes_executed_dom_candidate_to_validate(tmp_path):
    apex = _apex_with_dom(tmp_path)
    sd = apex.subdomain("h")
    seen = []

    def fake_validate(cand, *, sd, identities, battery_evidence, **kw):
        seen.append((cand["vuln_class"], battery_evidence["otype"]))
        return True

    summary = orch._battery_bridge(
        sd, validate_fn=fake_validate, identities=None,
        gate=_Gate(allow=True), dom_oracle_fn=_executing_oracle)

    assert ("xss", "dom-xss") in seen
    assert summary["validated"] == 1 and summary["confirmed"] == 1
    assert "xss" in summary["depth_capped_classes"]


def test_bridge_dom_candidate_not_executed_never_validated(tmp_path):
    apex = _apex_with_dom(tmp_path)
    sd = apex.subdomain("h")
    calls = []

    def fake_validate(cand, *, sd, identities, battery_evidence, **kw):
        calls.append(cand)
        return True

    summary = orch._battery_bridge(
        sd, validate_fn=fake_validate, identities=None,
        gate=_Gate(allow=True), dom_oracle_fn=_inert_oracle)

    assert calls == []  # inert marker never reaches the gate
    assert summary["confirmed"] == 0


def test_bridge_without_dom_backend_skips_dom_candidates(tmp_path):
    apex = _apex_with_dom(tmp_path)
    sd = apex.subdomain("h")
    summary = orch._battery_bridge(
        sd, validate_fn=lambda *a, **k: True, identities=None, gate=_Gate(allow=True))
    assert summary["validated"] == 0 and summary["confirmed"] == 0
