from pathlib import Path

from amaterasu.agent.battery.loader import load_templates
from amaterasu.agent.battery.oracle import evaluate
from amaterasu.agent.battery.payloads import resolve

XSS_DIR = Path(__file__).resolve().parent.parent / "templates" / "xss"


def test_xss_templates_load():
    ts = load_templates(XSS_DIR)
    assert len(ts) >= 3
    assert all(t.vuln_class == "xss" for t in ts)
    assert all(t.oracle.type == "reflection" for t in ts)


def test_xss_payload_refs_resolve():
    for t in load_templates(XSS_DIR):
        out = resolve(t.send, marker="ab12cd34")
        assert "ab12cd34" in out


def test_xss_oracle_strong_in_executable_context():
    t = load_templates(XSS_DIR)[0]
    marker = "ab12cd34"
    t.oracle.marker = marker
    resp = {"status": 200, "headers": {}, "body": f"<div><script>var a={marker}</script></div>"}
    r = evaluate(t.oracle, baseline={"body": "<div></div>"}, responses=[resp], marker=marker)
    assert r.hit and r.tier == "strong"


def test_xss_oracle_weak_when_encoded():
    t = load_templates(XSS_DIR)[0]
    marker = "ab12cd34"
    t.oracle.marker = marker
    resp = {"status": 200, "headers": {}, "body": f"shown as plain text {marker} here"}
    r = evaluate(t.oracle, baseline={"body": "shown as plain text"}, responses=[resp], marker=marker)
    assert r.hit and r.tier == "weak"
