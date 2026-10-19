from pathlib import Path

from amaterasu.agent.battery.loader import load_templates
from amaterasu.agent.battery.oracle import evaluate

TPL = Path(__file__).resolve().parent.parent / "templates"
LFI_DIR = TPL / "lfi"
DISC_DIR = TPL / "info-disclosure"


def _by_id(d, tid):
    return next(t for t in load_templates(d) if t.id == tid)


def test_lfi_and_disclosure_templates_load():
    lfi = {t.id for t in load_templates(LFI_DIR)}
    disc = {t.id for t in load_templates(DISC_DIR)}
    assert "lfi-etc-passwd" in lfi
    assert {"disclosure-git-config", "disclosure-actuator-env", "disclosure-api-docs"} <= disc


def test_lfi_signature_strong():
    t = _by_id(LFI_DIR, "lfi-etc-passwd")
    resp = {"status": 200, "headers": {}, "body": "root:x:0:0:root:/root:/bin/bash\n"}
    r = evaluate(t.oracle, baseline=None, responses=[resp], marker=None)
    assert r.hit and r.tier == "strong"


def test_git_config_signature_strong():
    t = _by_id(DISC_DIR, "disclosure-git-config")
    resp = {"status": 200, "headers": {}, "body": "[core]\n\trepositoryformatversion = 0\n"}
    r = evaluate(t.oracle, baseline=None, responses=[resp], marker=None)
    assert r.hit and r.tier == "strong"


def test_actuator_env_signature_strong():
    t = _by_id(DISC_DIR, "disclosure-actuator-env")
    resp = {"status": 200, "headers": {}, "body": '{"activeProfiles":[],"propertySources":[]}'}
    r = evaluate(t.oracle, baseline=None, responses=[resp], marker=None)
    assert r.hit and r.tier == "strong"


def test_api_docs_signature_strong():
    t = _by_id(DISC_DIR, "disclosure-api-docs")
    resp = {"status": 200, "headers": {}, "body": '{"openapi":"3.0.0","paths":{"/x":{}}}'}
    r = evaluate(t.oracle, baseline=None, responses=[resp], marker=None)
    assert r.hit and r.tier == "strong"


def test_disclosure_signature_absent_no_hit():
    t = _by_id(DISC_DIR, "disclosure-git-config")
    resp = {"status": 404, "headers": {}, "body": "Not Found"}
    r = evaluate(t.oracle, baseline=None, responses=[resp], marker=None)
    assert not r.hit
