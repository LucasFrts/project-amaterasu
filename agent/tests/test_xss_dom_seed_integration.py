"""Item-2 end-to-end: a SPA/client-rendered XSS (server body NEVER contains the
marker) must still produce an xss `dom_candidate` and drive the live DOM oracle.

The existing `test_xss_dom_route.py` pins the brief/route/bridge seam with
hand-built result rows. This file closes the one untested link in that chain:
the REAL battery executor (`agent/battery/executor.run`) driving the REAL
server-body reflection oracle (`agent/battery/oracle._reflection`) against a
fake SPA that renders the marker client-side only. It proves the real
`tier: none` / "marker not reflected" row carries the (otype=reflection,
endpoint_url, param) shape `_battery_brief` needs to seed a `dom_candidate`, and
that the full bridge then drives the DOM oracle and promotes ONLY on real in-DOM
execution (FP guard) under a fail-closed scope gate.
"""
from __future__ import annotations

from amaterasu.agent import orchestrator as orch
from amaterasu.agent.battery import executor as bex
from amaterasu.agent.battery.executor import Scenario
from amaterasu.agent.battery.schema import OracleSpec
from amaterasu.agent.blackboard import Apex


# A realistic single-page-app shell: a live 200 with real HTML content (so the
# oracle's judgeability gate accepts it), but the marker is NEVER in the body —
# Angular/React writes it into the DOM after the bundle runs, client-side only.
_SPA_SHELL = (
    "<!doctype html><html><head><title>Shop</title></head>"
    "<body><app-root></app-root>"
    "<script src=/main.js></script>"
    "<div>Welcome to the store. Browse our catalog of products today.</div>"
    "</body></html>"
)


def _spa_send(method, url, headers, body):
    # Server never reflects anything — pure client-rendered app.
    return {"status": 200, "headers": {"content-type": "text/html"}, "body": _SPA_SHELL}


def _reflection_scenario(marker="ama9f3c1b2"):
    """A real reflected-XSS battery Scenario at a query param (forge-sourced so it
    skips the library payload/scope gates), judged by the real reflection oracle."""
    return Scenario(
        template_id="refl-xss-1", vuln_class="xss", tier="weak",
        method="GET", url="http://h/search", inject_at="param", param="q",
        oracle=OracleSpec(type="reflection", marker=marker),
        payload=f'"><xss-{marker}>', marker=marker, source="forge",
        safety="read-only")


def test_real_executor_spa_reflection_is_tier_none_marker_not_reflected():
    """GROUND TRUTH: the real oracle returns a judged `none` reflection row (not a
    refused/not-judgeable one) carrying endpoint_url + param."""
    results = bex.run([_reflection_scenario()], send_fn=_spa_send,
                      in_scope=["http://h"])
    assert len(results) == 1
    row = results[0]
    assert row["refused"] is None
    assert row["tier"] == "none"
    assert row["oracle"].otype == "reflection"
    assert row["oracle"].evidence.get("why") == "marker not reflected"
    assert row["endpoint_url"] == "http://h/search" and row["param"] == "q"


def test_real_executor_spa_reflection_seeds_a_dom_candidate():
    """THE SEAM: the real tier-none reflection row flows through the real
    `_battery_brief` and becomes exactly one xss dom_candidate with the clean
    (endpoint_url, param) injection point — and NOT a staged strong candidate."""
    results = bex.run([_reflection_scenario()], send_fn=_spa_send,
                      in_scope=["http://h"])
    brief = orch._battery_brief(results)
    dom = brief["dom_candidates"]
    assert len(dom) == 1
    assert dom[0] == {"vuln_class": "xss", "url": "http://h/search",
                      "param": "q", "source": "battery-dom-xss"}
    assert brief["staged_candidates"] == []     # a `none` row is never staged


# --- full bridge: dom_candidate -> live DOM oracle -> gate (FP-safe) -----------

class _Gate:
    def __init__(self, allow=True):
        self._allow = allow

    def allows(self, url):
        return self._allow


def _executing_oracle(url, probe):
    # the injected benign handler ran in the live page and set the window global.
    return {"global_set": True, "console_seen": False, "dialog_fired": False}


def _inert_oracle(url, probe):
    # marker landed escaped / as plain reflected text -> NO execution side-effect.
    return {"global_set": False, "console_seen": False, "dialog_fired": False,
            "dom_present": True, "dom_html": "&lt;img&gt; harmless reflected text"}


def _apex_from_real_brief(tmp_path, send_fn=_spa_send):
    apex = Apex(tmp_path / "apex")
    apex.add_subdomain("h", live=True, tech=[])
    sd = apex.subdomain("h")
    results = bex.run([_reflection_scenario()], send_fn=send_fn, in_scope=["http://h"])
    sd.state["battery"] = orch._battery_brief(results)
    sd.save()
    return apex


def test_bridge_promotes_only_on_real_in_dom_execution(tmp_path):
    apex = _apex_from_real_brief(tmp_path)
    sd = apex.subdomain("h")
    seen = []

    def fake_validate(cand, *, sd, identities, battery_evidence, **kw):
        seen.append((cand["vuln_class"], battery_evidence["otype"]))
        return True

    summary = orch._battery_bridge(
        sd, validate_fn=fake_validate, identities=None,
        gate=_Gate(allow=True), dom_oracle_fn=_executing_oracle)

    assert ("xss", "dom-xss") in seen          # xss candidate reached the gate
    assert summary["confirmed"] == 1


def test_bridge_fp_guard_inert_marker_never_promotes(tmp_path):
    apex = _apex_from_real_brief(tmp_path)
    sd = apex.subdomain("h")
    calls = []

    def fake_validate(cand, *, sd, identities, battery_evidence, **kw):
        calls.append(cand)
        return True

    summary = orch._battery_bridge(
        sd, validate_fn=fake_validate, identities=None,
        gate=_Gate(allow=True), dom_oracle_fn=_inert_oracle)

    assert calls == []                          # inert marker never reaches gate
    assert summary["confirmed"] == 0


def test_bridge_scope_fail_closed_never_navigates(tmp_path):
    apex = _apex_from_real_brief(tmp_path)
    sd = apex.subdomain("h")
    navigated = []

    def _tracking_oracle(url, marker):
        navigated.append(url)
        return _executing_oracle(url, marker)

    summary = orch._battery_bridge(
        sd, validate_fn=lambda *a, **k: True, identities=None,
        gate=_Gate(allow=False), dom_oracle_fn=_tracking_oracle)

    assert navigated == []                       # scope gate fail-closed
    assert summary["confirmed"] == 0
