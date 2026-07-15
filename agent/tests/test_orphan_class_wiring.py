"""Spec 5 Task 4 — orphan vuln classes now emitted by a deterministic rule."""
from amaterasu.agent import endpoint_matrix as em
from amaterasu.agent import personas as p


def _classes(ep):
    return {c for c, _param, _t, _r in em._raw_classes(ep)}


def test_password_reset_endpoint_emits_account_takeover():
    got = _classes({"method": "POST", "path": "/rest/user/reset-password"})
    assert "account-takeover" in got


def test_money_mutation_endpoint_emits_race_condition():
    got = _classes({"method": "POST", "path": "/api/wallet/withdraw"})
    assert "race-condition" in got


def test_socketio_fingerprint_emits_websocket():
    sigs = {s["vuln_class"] for s in p.tech_signals({"server": {"tech": ["socket.io"]}})}
    assert "websocket" in sigs


def test_ldap_fingerprint_emits_ldap():
    sigs = {s["vuln_class"] for s in p.tech_signals({"server": {"tech": ["OpenLDAP"]}})}
    assert "ldap" in sigs


def test_emitted_classes_constant_covers_new_endpoint_classes():
    assert {"account-takeover", "race-condition"} <= em.EMITTED_CLASSES
