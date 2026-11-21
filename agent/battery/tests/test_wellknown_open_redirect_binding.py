"""The battery's open-redirect template must BIND to a wellknown-seeder
open-redirect lead whose param is any name in the generic redirect-param
allowlist -- including `to`, which the template's param_profile historically
omitted. Proven end to end: a seeded `?to=` endpoint -> an assembled
open-redirect scenario that injects the attacker URL into the `to` param.
"""
from __future__ import annotations

from amaterasu.agent import wellknown_seed as ws
from amaterasu.agent.battery.assemble import assemble
from amaterasu.agent.battery.loader import load_templates, match_templates


def _open_redirect_template():
    import pathlib
    tpl = pathlib.Path(__file__).resolve().parent.parent / "templates" / "open-redirect"
    return next(t for t in load_templates(tpl) if t.id == "open-redirect-param")


def test_template_param_profile_covers_the_generic_allowlist():
    t = _open_redirect_template()
    profile = {p.lower() for p in t.match.param_profile}
    for name in ws.REDIRECT_PARAMS:
        assert name.lower() in profile, f"{name!r} missing from open-redirect param_profile"


def test_seeded_to_endpoint_binds_open_redirect_template():
    t = _open_redirect_template()
    ep = {"method": "GET", "url": "https://h/go?to=x", "path": "/go",
          "params": ["to"], "vuln_class": "open-redirect"}
    matched = match_templates([t], host_tech={}, endpoints=[ep])
    assert matched, "open-redirect template must bind to a ?to= endpoint"
    _t, bound = matched[0]
    assert bound["bound_param"] == "to"


def test_assemble_builds_open_redirect_scenario_for_to_param(tmp_path):
    ep = {"method": "GET", "url": "https://h/go?to=x", "path": "/go",
          "params": ["to"], "vuln_class": "open-redirect"}
    scenarios = assemble(
        host="h", fingerprint={}, endpoints=[ep], suspected=[],
        in_scope=["h"])
    redirect = [s for s in scenarios if s.vuln_class == "open-redirect"]
    assert redirect, "battery must assemble an open-redirect scenario for a ?to= lead"
    s = redirect[0]
    assert s.param == "to"
    assert s.inject_at == "param"
