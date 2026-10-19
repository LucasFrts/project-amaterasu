from pathlib import Path

from amaterasu.agent.battery import executor as ex
from amaterasu.agent.battery.loader import load_templates, match_templates
from amaterasu.agent.battery.oracle import evaluate

TPL = Path(__file__).resolve().parent.parent / "templates"


def _by_id(d, tid):
    return next(t for t in load_templates(d) if t.id == tid)


def test_templates_load():
    assert _by_id(TPL / "open-redirect", "open-redirect-param")
    assert _by_id(TPL / "cors", "cors-reflect-origin")
    assert _by_id(TPL / "host-header", "host-header-xfh-reflect")


def test_to_scenarios_preserves_literal_marker():
    # a header oracle's literal marker (attacker origin) must NOT be replaced by a
    # random canary — payload and oracle must agree on the same literal.
    t = _by_id(TPL / "cors", "cors-reflect-origin")
    scenarios = ex.to_scenarios([(t, {"method": "GET", "path": "/", "params": [], "url": None})],
                                base_url="http://h")
    assert scenarios
    sc = scenarios[0]
    assert sc.marker == "https://evil.example"
    assert sc.payload == "https://evil.example"


def test_open_redirect_oracle_strong_on_location():
    t = _by_id(TPL / "open-redirect", "open-redirect-param")
    resp = {"status": 302, "headers": {"location": "https://evil.example/"}, "body": ""}
    r = evaluate(t.oracle, baseline=None, responses=[resp], marker=t.oracle.marker)
    assert r.hit and r.tier == "strong"


def test_cors_oracle_strong_on_acao_acac():
    t = _by_id(TPL / "cors", "cors-reflect-origin")
    resp = {"status": 200,
            "headers": {"access-control-allow-origin": "https://evil.example",
                        "access-control-allow-credentials": "true"}, "body": ""}
    r = evaluate(t.oracle, baseline=None, responses=[resp], marker=t.oracle.marker)
    assert r.hit and r.tier == "strong"


def test_xfh_oracle_reflection_weak():
    t = _by_id(TPL / "host-header", "host-header-xfh-reflect")
    resp = {"status": 200, "headers": {}, "body": '<a href="https://evil-xfh.example/reset">x</a>'}
    r = evaluate(t.oracle, baseline=None, responses=[resp], marker=t.oracle.marker)
    assert r.hit and t.tier == "weak"
