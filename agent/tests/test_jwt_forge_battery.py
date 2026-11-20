"""JWT-forgery battery class: deterministic forge + differential authz-replay.

A forge (alg:none / weak HS256 secret) is high-impact but was skill-only with no
oracle. Confirmation here is DIFFERENTIAL through `impact_validation`: a forged
token must UNLOCK a privileged response the base token cannot reach. These tests
pin the FP-safety contract:

  * forged -> 200 privileged, base -> 403  => CONFIRM (strong)
  * forged -> 200, base -> 200 same body   => NO confirm (server ignores token)
  * forged itself denied                    => NO confirm
  * base response never established (refused)=> NO confirm
  * "token accepted / 200" alone            => NEVER a confirm
"""
import base64
import hashlib
import hmac
import json
from pathlib import Path

from amaterasu.agent.battery import jwt_forge as jf
from amaterasu.agent import impact_validation as iv


# --- helpers ----------------------------------------------------------------

def _seg(obj) -> str:
    raw = json.dumps(obj, separators=(",", ":"), sort_keys=True).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _hs256(signing_input: str, secret: str) -> str:
    dig = hmac.new(secret.encode(), signing_input.encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(dig).rstrip(b"=").decode()


def _make_token(header, payload, secret="s3cr3t-weak"):
    hb, pb = _seg(header), _seg(payload)
    return f"{hb}.{pb}.{_hs256(hb + '.' + pb, secret)}"


_BASE_TOKEN = _make_token({"alg": "HS256", "typ": "JWT"},
                          {"sub": "7", "role": "user"}, secret="secret")


class _Gate:
    def allows(self, _url):
        return True


# --- forge primitives -------------------------------------------------------

def test_decode_roundtrip():
    header, payload, sig = jf.decode_jwt(_BASE_TOKEN)
    assert header["alg"] == "HS256"
    assert payload["role"] == "user" and payload["sub"] == "7"
    assert sig  # third segment present


def test_forge_alg_none_strips_sig_and_escalates():
    forged = jf.forge_alg_none(_BASE_TOKEN, {"role": "admin", "isAdmin": True},
                               alg_variants=["none", "None"])
    assert len(forged) == 2
    for tok in forged:
        h, p, sig = jf.decode_jwt(tok)
        assert h["alg"] in ("none", "None")
        assert sig == ""                 # empty signature
        assert p["role"] == "admin"      # escalated claim
        assert p["isAdmin"] is True
        assert p["sub"] == "7"           # untouched claim preserved


def test_crack_hs256_finds_weak_secret():
    secret = jf.crack_hs256(_BASE_TOKEN, ["nope", "secret", "admin"])
    assert secret == "secret"


def test_crack_hs256_returns_none_on_strong_secret():
    strong = _make_token({"alg": "HS256"}, {"sub": "1"}, secret="S#9!longRandom_"*3)
    assert jf.crack_hs256(strong, ["secret", "admin", "password"]) is None


def test_forge_weak_secret_signs_valid_escalated_token():
    forged = jf.forge_weak_secret(_BASE_TOKEN, {"role": "admin"}, "secret")
    hb, pb, sig = forged.split(".")
    assert _hs256(hb + "." + pb, "secret") == sig      # signature verifies
    _, p, _ = jf.decode_jwt(forged)
    assert p["role"] == "admin"


def test_forge_tokens_dispatches_on_technique():
    an = jf.forge_tokens(_BASE_TOKEN, {"technique": "alg-none",
                                       "escalate_claims": {"role": "admin"},
                                       "alg_variants": ["none"]})
    assert len(an) == 1 and jf.decode_jwt(an[0])[2] == ""
    ws = jf.forge_tokens(_BASE_TOKEN, {"technique": "weak-secret-hs256",
                                       "escalate_claims": {"role": "admin"},
                                       "secret_wordlist": ["secret"]})
    assert len(ws) == 1


def test_cracker_fn_is_driven_when_supplied():
    seen = {}

    def fake_jwt_tool(token, wordlist):
        seen["called"] = True
        return "secret"

    out = jf.crack_hs256(_BASE_TOKEN, ["unused"], cracker_fn=fake_jwt_tool)
    assert out == "secret" and seen.get("called")


# --- identity extraction + forged-identity construction ---------------------

def test_extract_jwt_from_header_identity():
    ident = {"name": "u", "headers": {"Authorization": f"Bearer {_BASE_TOKEN}"}}
    assert jf.extract_jwt_from_identity(ident) == _BASE_TOKEN


def test_extract_jwt_from_cookie_identity():
    ident = {"name": "u", "cookies": {"session": _BASE_TOKEN}}
    assert jf.extract_jwt_from_identity(ident) == _BASE_TOKEN


def test_build_forged_identity_swaps_token_in_place():
    ident = {"name": "u", "headers": {"Authorization": f"Bearer {_BASE_TOKEN}"}}
    forged_tok = jf.forge_alg_none(_BASE_TOKEN, {"role": "admin"})[0]
    fid = jf.build_forged_identity(ident, _BASE_TOKEN, forged_tok)
    assert fid["headers"]["Authorization"] == f"Bearer {forged_tok}"
    assert fid["name"] != ident["name"]          # distinct label
    assert ident["headers"]["Authorization"].endswith(_BASE_TOKEN)  # original untouched


# --- the FP-safe differential (through impact_validation) --------------------

def _diff_send_fn(forged_tok, *, forged_resp, base_resp, unauth_resp=None):
    """A send_fn that returns `forged_resp` when the forged token is present on the
    wire, `base_resp` when the original token is present, else `unauth_resp`."""
    def send(method, url, headers, body):
        blob = " ".join(f"{k}:{v}" for k, v in (headers or {}).items())
        if forged_tok in blob:
            return dict(forged_resp)
        if _BASE_TOKEN in blob:
            return dict(base_resp)
        return dict(unauth_resp or {"status": 401, "headers": {}, "body": "no auth"})
    return send


def _cand():
    return {"vuln_class": "jwt-forgery", "url": "https://h.t/api/admin/users",
            "method": "GET"}


def _base_ident():
    return {"name": "low", "headers": {"Authorization": f"Bearer {_BASE_TOKEN}"},
            "origin_apex": "h.t"}


def test_differential_confirms_when_forge_unlocks_privilege():
    base_ident = _base_ident()
    forged_tok = jf.forge_alg_none(_BASE_TOKEN, {"role": "admin"})[0]
    forged_ident = jf.build_forged_identity(base_ident, _BASE_TOKEN, forged_tok)
    send = _diff_send_fn(
        forged_tok,
        forged_resp={"status": 200, "headers": {}, "body": '{"users":["a","b"],"admin":true}'},
        base_resp={"status": 403, "headers": {}, "body": "forbidden"})
    res = iv.forge_differential(_cand(), base_identity=base_ident,
                                forged_identity=forged_ident, scope_gate=_Gate(),
                                send_fn=send)
    assert res and res["ran"] and res["forge"]
    assert res["top"]["confidence"] == "strong"
    assert res["top"]["vuln_class"] == "jwt-forgery"


def test_differential_no_confirm_when_server_ignores_token():
    # base and forged get the SAME authorized body -> token not honored -> FP-safe
    base_ident = _base_ident()
    forged_tok = jf.forge_alg_none(_BASE_TOKEN, {"role": "admin"})[0]
    forged_ident = jf.build_forged_identity(base_ident, _BASE_TOKEN, forged_tok)
    same = {"status": 200, "headers": {}, "body": '{"profile":"your own data"}'}
    send = _diff_send_fn(forged_tok, forged_resp=same, base_resp=dict(same))
    res = iv.forge_differential(_cand(), base_identity=base_ident,
                                forged_identity=forged_ident, scope_gate=_Gate(),
                                send_fn=send)
    assert res and res["ran"]
    assert res["top"]["confidence"] == "none"


def test_differential_no_confirm_when_forged_itself_denied():
    base_ident = _base_ident()
    forged_tok = jf.forge_alg_none(_BASE_TOKEN, {"role": "admin"})[0]
    forged_ident = jf.build_forged_identity(base_ident, _BASE_TOKEN, forged_tok)
    send = _diff_send_fn(
        forged_tok,
        forged_resp={"status": 401, "headers": {}, "body": "invalid signature"},
        base_resp={"status": 403, "headers": {}, "body": "forbidden"})
    res = iv.forge_differential(_cand(), base_identity=base_ident,
                                forged_identity=forged_ident, scope_gate=_Gate(),
                                send_fn=send)
    assert res and res["ran"]
    assert res["top"]["confidence"] == "none"


def test_differential_falls_back_when_base_not_established():
    # base replay refused (e.g. destructive/out-of-scope) -> cannot prove the
    # differential -> must NOT confirm. The forged side is authorized 200.
    base_ident = _base_ident()
    forged_tok = jf.forge_alg_none(_BASE_TOKEN, {"role": "admin"})[0]
    forged_ident = jf.build_forged_identity(base_ident, _BASE_TOKEN, forged_tok)

    def send(method, url, headers, body):
        blob = " ".join(f"{k}:{v}" for k, v in (headers or {}).items())
        if forged_tok in blob:
            return {"status": 200, "headers": {}, "body": '{"admin":true}'}
        # base + unauth come back with no body -> "not established"
        return {"refused": "egress-down"}

    res = iv.forge_differential(_cand(), base_identity=base_ident,
                                forged_identity=forged_ident, scope_gate=_Gate(),
                                send_fn=send)
    # ran but base unestablished -> verdict none (never a false strong)
    assert (res is None) or (res["top"]["confidence"] == "none")


def test_differential_out_of_scope_forged_returns_none():
    class Deny:
        def allows(self, _url):
            return False
    res = iv.forge_differential(_cand(), base_identity=_base_ident(),
                                forged_identity=_base_ident(), scope_gate=Deny(),
                                send_fn=lambda *a: {"status": 200, "body": "x"})
    assert res is None   # scope gate refuses forged -> no baseline -> fall back


# --- routing (mirrors _route_authz_leads) -----------------------------------

def test_route_forge_leads_stages_strong_differential():
    base_ident = _base_ident()
    specs = [{"technique": "alg-none", "escalate_claims": {"role": "admin"},
              "alg_variants": ["none"]}]

    def confirm_fn(cand, *, base_identity, forged_identity, scope_gate, send_fn):
        return {"ran": True, "forge": True,
                "top": {"vuln_class": "jwt-forgery", "confidence": "strong",
                        "why": "forged unlocked /admin base cannot reach"}}

    staged = jf.route_forge_leads([_cand()], specs, base_identity=base_ident,
                                  scope_gate=_Gate(), send_fn=lambda *a: None,
                                  confirm_fn=confirm_fn)
    assert len(staged) == 1
    assert staged[0]["vuln_class"] == "jwt-forgery"
    assert staged[0]["battery_evidence"]["tier"] == "strong"
    assert staged[0]["battery_evidence"]["otype"] == "jwt-forge-authz-diff"
    assert staged[0]["battery_evidence"]["technique"] == "alg-none"


def test_route_forge_leads_skips_without_token():
    staged = jf.route_forge_leads([_cand()], [{"technique": "alg-none"}],
                                  base_identity={"name": "no-jwt"},
                                  scope_gate=_Gate(), send_fn=lambda *a: None,
                                  confirm_fn=lambda *a, **k: {"ran": True,
                                      "top": {"confidence": "strong"}})
    assert staged == []   # no JWT on the base identity -> nothing to forge


def test_route_forge_leads_weak_not_staged():
    def confirm_fn(cand, **k):
        return {"ran": True, "top": {"vuln_class": "jwt-forgery", "confidence": "none"}}

    staged = jf.route_forge_leads([_cand()],
                                  [{"technique": "alg-none", "escalate_claims": {"role": "admin"}}],
                                  base_identity=_base_ident(), scope_gate=_Gate(),
                                  send_fn=lambda *a: None, confirm_fn=confirm_fn)
    assert staged == []   # only a strong differential stages


# --- shipped YAML specs load + are well-formed ------------------------------

def test_yaml_specs_load_and_declare_techniques():
    specs = jf.load_forge_specs()
    techs = {s["technique"] for s in specs}
    assert "alg-none" in techs
    assert "weak-secret-hs256" in techs
    for s in specs:
        assert s["vuln_class"] == "jwt-forgery"
        assert s["escalate_claims"]           # non-empty privilege escalation
        assert s.get("safety") == "read-only"  # ROE: forge+replay a READ, no writes


def test_specs_dir_is_under_battery_jwt():
    root = Path(jf.__file__).resolve().parent / "jwt"
    assert (root / "alg-none.yaml").exists()
    assert (root / "weak-secret-hs256.yaml").exists()
