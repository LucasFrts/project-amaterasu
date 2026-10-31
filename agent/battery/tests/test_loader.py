"""Tests for agent/battery/loader.py's match_templates -- R6
(docs/superpowers/plans/2026-10-24-request-corpus-pipeline.md): bind on the
param_patterns BUCKET a corpus item carries, not on an exact param-NAME hit
against a 56-entry param_profile list across the shipped templates.
"""
from __future__ import annotations

from amaterasu.agent.battery.loader import load_template_file, match_templates
from amaterasu.agent.battery.schema import Match, OracleSpec, Send, Template


def _tpl(*, tid="t", vuln_class="idor", class_profile=None, param_profile=None,
        tier="weak"):
    return Template(
        id=tid, vuln_class=vuln_class,
        match=Match(tech_sig=["*"],
                   param_profile=list(param_profile or []),
                   class_profile=list(class_profile if class_profile is not None else [])),
        send=Send(method="GET", inject_at="param"),
        oracle=OracleSpec(type="diff"),
        tier=tier,
    )


def _ep(*, url, param, vuln_class, params=None):
    return {"method": "GET", "path": "/", "url": url,
           "params": params if params is not None else [param],
           "param": param, "vuln_class": vuln_class}


def test_non_canonical_orderid_param_binds_via_the_idor_bucket():
    """A template that declares class_profile=['idor'] must bind to an
    endpoint whose vuln_class is 'idor', regardless of the param's own
    name -- 'orderId' is not in any hardcoded param_profile list, but
    param_patterns.classify() already bucketed it as idor upstream."""
    t = _tpl(vuln_class="idor", class_profile=["idor"])
    ep = _ep(url="https://h/orders?orderId=1", param="orderId", vuln_class="idor")
    out = match_templates([t], host_tech={}, endpoints=[ep])
    assert len(out) == 1
    assert out[0][0] is t
    assert out[0][1]["bound_param"] == "orderId"


def test_non_canonical_redirect_url_param_binds_via_open_redirect_bucket():
    t = _tpl(vuln_class="open-redirect", class_profile=["open-redirect"])
    ep = _ep(url="https://h/go?redirect_url=1", param="redirect_url",
            vuln_class="open-redirect")
    out = match_templates([t], host_tech={}, endpoints=[ep])
    assert len(out) == 1
    assert out[0][1]["bound_param"] == "redirect_url"


def test_generic_bucket_param_binds_nothing_but_is_not_dropped_by_match_templates():
    """A param_patterns-unbucketed ('generic') endpoint must bind to NO
    class template (no template claims the generic bucket) -- but
    match_templates itself never drops the endpoint; it is simply absent
    from this template's own output. Reported upstream (assemble()'s own
    deduped/dropped counters), never silently vanished here."""
    t = _tpl(vuln_class="idor", class_profile=["idor"])
    ep = _ep(url="https://h/x?zzz=1", param="zzz", vuln_class="generic")
    out = match_templates([t], host_tech={}, endpoints=[ep])
    assert out == []


def test_class_profile_never_double_binds_an_endpoint_already_param_profile_bound():
    """An endpoint that matches BOTH param_profile (exact name) and
    class_profile (bucket) for the same template must be bound exactly
    once, never twice (which would double-send the same template)."""
    t = _tpl(vuln_class="idor", class_profile=["idor"], param_profile=["id"])
    ep = _ep(url="https://h/x?id=1", param="id", vuln_class="idor")
    out = match_templates([t], host_tech={}, endpoints=[ep])
    assert len(out) == 1


def test_param_profile_still_binds_independent_of_class_profile():
    """param_profile keeps working standalone (ranking-boost signal, R6) --
    an endpoint whose vuln_class does NOT match class_profile but whose
    param NAME is in param_profile still binds."""
    t = _tpl(vuln_class="idor", class_profile=["idor"], param_profile=["id"])
    ep = _ep(url="https://h/x?id=1", param="id", vuln_class="generic")
    out = match_templates([t], host_tech={}, endpoints=[ep])
    assert len(out) == 1
    assert out[0][1]["bound_param"] == "id"


def test_a_real_shipped_template_gets_its_class_profile_default_from_vuln_class():
    """No YAML edits required: an existing seed template's class_profile
    defaults to its own vuln_class, when that normalizes into a
    param_patterns bucket -- verified via the real loader, not a
    hand-built Template."""
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "t.yaml"
        p.write_text(
            "id: t-ssrf\n"
            "vuln_class: ssrf\n"
            "match:\n"
            "  param_profile: [url]\n"
            "send:\n"
            "  method: GET\n"
            "  inject_at: param\n"
            "oracle:\n"
            "  type: diff\n"
        )
        t = load_template_file(p)
    assert t.match.class_profile == ["ssrf"]


def test_explicit_class_profile_in_yaml_overrides_the_vuln_class_default():
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "t.yaml"
        p.write_text(
            "id: t-multi\n"
            "vuln_class: ssrf\n"
            "match:\n"
            "  class_profile: [ssrf, lfi]\n"
            "send:\n"
            "  method: GET\n"
            "  inject_at: param\n"
            "oracle:\n"
            "  type: diff\n"
        )
        t = load_template_file(p)
    assert t.match.class_profile == ["ssrf", "lfi"]


def test_vuln_class_outside_buckets_gets_no_default_class_profile():
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "t.yaml"
        p.write_text(
            "id: t-hhi\n"
            "vuln_class: host-header-injection\n"
            "match:\n"
            "  param_profile: []\n"
            "send:\n"
            "  method: GET\n"
            "  inject_at: header\n"
            "  header_name: Host\n"
            "oracle:\n"
            "  type: diff\n"
        )
        t = load_template_file(p)
    assert t.match.class_profile == []
