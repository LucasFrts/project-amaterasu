"""valid_identifier source for the account-enum probe: captured session + JWT.

The eval and every CDP-capture flow write targets/<apex>/sessions/*.json (NOT
credentials.json), so the account-enum valid_identifier must be recoverable from a
session — a plain identity field, or a JWT in its cookies/headers.
"""
import base64
import json

from amaterasu.agent import orchestrator as orch
from amaterasu.agent import session as sess


def _jwt(payload: dict) -> str:
    def b(o):
        return base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b"=").decode()
    return f"{b({'alg': 'none', 'typ': 'JWT'})}.{b(payload)}.sig"


def test_identifier_from_jwt_nested_email():
    # juice-shop shape: email lives under payload.data, username is empty
    ctx = {"headers": {"Authorization": "Bearer " + _jwt(
        {"data": {"username": "", "email": "eval-user-a@juice.sh"}})}}
    assert orch._identifier_from_jwt(ctx) == "eval-user-a@juice.sh"


def test_identifier_from_jwt_cookie_toplevel():
    ctx = {"cookies": {"token": _jwt({"username": "alice"})}}
    assert orch._identifier_from_jwt(ctx) == "alice"


def test_identifier_from_jwt_none_without_token():
    assert orch._identifier_from_jwt({"headers": {}, "cookies": {}}) is None


def test_session_valid_identifier_plain_field(tmp_path):
    sess.save(tmp_path, {"name": "u1", "email": "plain@h.t"})
    assert orch._session_valid_identifier(tmp_path) == "plain@h.t"


def test_session_valid_identifier_from_jwt(tmp_path):
    sess.save(tmp_path, {"name": "eval-user-a",
                         "headers": {"Authorization": "Bearer " + _jwt(
                             {"data": {"email": "eval-user-a@juice.sh"}})},
                         "cookies": {}})
    assert orch._session_valid_identifier(tmp_path) == "eval-user-a@juice.sh"


def test_session_valid_identifier_none_when_no_sessions(tmp_path):
    assert orch._session_valid_identifier(tmp_path) is None
