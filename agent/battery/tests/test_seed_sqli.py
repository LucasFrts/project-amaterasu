from pathlib import Path

from amaterasu.agent.battery.loader import load_templates
from amaterasu.agent.battery.oracle import evaluate
from amaterasu.agent.battery.payloads import resolve
from amaterasu.agent.battery.schema import OracleSpec

SQLI_DIR = Path(__file__).resolve().parent.parent / "templates" / "sqli"


def test_sqli_templates_load():
    ts = load_templates(SQLI_DIR)
    ids = {t.id for t in ts}
    assert {"sqli-error", "sqli-boolean", "sqli-time"} <= ids
    assert all(t.vuln_class == "sqli" for t in ts)


def test_sqli_payload_refs_resolve():
    for t in load_templates(SQLI_DIR):
        assert resolve(t.send, marker="m") is not None


def test_sqli_error_oracle_strong():
    resp = {"status": 500, "headers": {}, "body": "ORA-00933: SQL command not properly ended"}
    r = evaluate(OracleSpec(type="sql-error"), baseline=None, responses=[resp], marker=None)
    assert r.hit and r.tier == "strong"


def test_sqli_time_oracle_strong_two_confirms():
    spec = OracleSpec(type="time", expect="5000")
    base = {"elapsed_ms": 30}
    slow = {"elapsed_ms": 5300}
    r = evaluate(spec, baseline=base, responses=[slow, slow], marker=None)
    assert r.tier == "strong"


def test_sqli_boolean_len_differs_strong():
    spec = OracleSpec(type="diff", expect="len-differs")
    true_resp = {"status": 200, "headers": {}, "body": "A" * 5000}
    false_resp = {"status": 200, "headers": {}, "body": "A" * 50}
    r = evaluate(spec, baseline=None, responses=[true_resp, false_resp], marker=None)
    assert r.hit and r.tier == "strong"


def test_sqli_boolean_len_similar_not_strong():
    spec = OracleSpec(type="diff", expect="len-differs")
    a = {"status": 200, "headers": {}, "body": "A" * 1000}
    b = {"status": 200, "headers": {}, "body": "A" * 1005}
    r = evaluate(spec, baseline=None, responses=[a, b], marker=None)
    assert r.tier != "strong"
