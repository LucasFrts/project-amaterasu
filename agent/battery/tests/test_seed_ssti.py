from pathlib import Path

from amaterasu.agent.battery.loader import load_templates
from amaterasu.agent.battery.oracle import evaluate

SSTI_DIR = Path(__file__).resolve().parent.parent / "templates" / "ssti"


def _by_id(tid):
    return next(t for t in load_templates(SSTI_DIR) if t.id == tid)


def test_ssti_templates_load():
    ids = {t.id for t in load_templates(SSTI_DIR)}
    assert {"ssti-polyglot", "ssti-engine-fingerprint"} <= ids


def test_ssti_polyglot_strong_after_second_arith():
    t = _by_id("ssti-polyglot")
    r = evaluate(t.oracle, baseline={"body": "x"},
                 responses=[{"body": "result 49 end"}, {"body": "result 72 end"}], marker=None)
    assert r.hit and r.tier == "strong"


def test_ssti_polyglot_weak_on_single_arith():
    t = _by_id("ssti-polyglot")
    r = evaluate(t.oracle, baseline={"body": "x"}, responses=[{"body": "result 49 end"}], marker=None)
    assert r.tier == "weak"  # one arithmetic alone could be coincidence
