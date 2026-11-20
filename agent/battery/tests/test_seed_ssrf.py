from pathlib import Path

from amaterasu.agent.battery.loader import load_templates
from amaterasu.agent.battery.oracle import NullCollaborator, evaluate

SSRF_DIR = Path(__file__).resolve().parent.parent / "templates" / "ssrf"


class _HitCollaborator:
    def new_token(self):
        return ("tok", "tok.oob.example")

    def polled(self, token):
        return token == "tok"


def test_ssrf_template_loads():
    ts = load_templates(SSRF_DIR)
    ids = {t.id for t in ts}
    assert "ssrf-url-param" in ids
    # the OOB (blind) arm uses the `oob` oracle; the direct-response arm uses
    # the `ssrf-metadata` body-signature oracle (added alongside it).
    assert {t.oracle.type for t in ts} <= {"oob", "ssrf-metadata"}
    assert any(t.oracle.type == "oob" for t in ts)


def _oob_template():
    return next(t for t in load_templates(SSRF_DIR) if t.oracle.type == "oob")


def test_ssrf_weak_without_collaborator():
    t = _oob_template()
    resp = {"status": 200, "headers": {}, "body": ""}
    r = evaluate(t.oracle, baseline=None, responses=[resp], marker=None, collaborator=NullCollaborator())
    assert r.tier != "strong"


def test_ssrf_strong_on_oob_callback():
    t = _oob_template()
    resp = {"status": 200, "headers": {}, "body": ""}
    r = evaluate(t.oracle, baseline=None, responses=[resp], marker="tok", collaborator=_HitCollaborator())
    assert r.hit and r.tier == "strong"
