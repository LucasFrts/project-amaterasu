import json
from pathlib import Path

from amaterasu.eval.oracle_juiceshop import extract_signals, detected

FIX = Path(__file__).resolve().parent / "fixtures"


def _load_state():
    return json.loads((FIX / "state_sample.json").read_text())


def _load_events():
    return [json.loads(l) for l in (FIX / "events_sample.jsonl").read_text().splitlines() if l.strip()]


def test_detected_true_for_sqli_login():
    sig = extract_signals(_load_state(), _load_events())
    entry = {"vuln_class": "sqli", "endpoint_hint": "/rest/user/login"}
    assert detected(entry, sig) is True


def test_detected_true_for_idor_basket_from_events():
    sig = extract_signals(_load_state(), _load_events())
    entry = {"vuln_class": "idor", "endpoint_hint": "/rest/basket/"}
    assert detected(entry, sig) is True


def test_detected_false_for_absent_endpoint():
    sig = extract_signals(_load_state(), _load_events())
    entry = {"vuln_class": "jwt", "endpoint_hint": "/rest/user/whoami"}
    assert detected(entry, sig) is False
