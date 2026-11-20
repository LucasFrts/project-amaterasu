"""Non-blind (direct-response) SSRF metadata oracle + templates.

The OOB arm (`ssrf/url-param.yaml`, `type: oob`) only confirms a BLIND SSRF via
an out-of-band callback. These cover the direct-response arm: the app fetched a
cloud-metadata endpoint and reflected the metadata into its own HTTP response
body, so the proof is a deterministic metadata-service signature in the body --
no interactsh needed.

FP-safety is the whole point: a page that merely ECHOES the request URL
(`http://169.254.169.254/latest/meta-data/`) does NOT contain any signature
token, and even a hypothetical payload that did contain a token is suppressed by
the not-in-request guard.
"""

from pathlib import Path

from amaterasu.agent.battery.loader import load_templates
from amaterasu.agent.battery.oracle import evaluate
from amaterasu.agent.battery.schema import OracleSpec

SSRF_DIR = Path(__file__).resolve().parent.parent / "templates" / "ssrf"

# the exact URL the battery injects (payloads.py `ssrf/metadata`)
_AWS_PAYLOAD = "http://169.254.169.254/latest/meta-data/"


def _resp(body="", status=200, headers=None):
    return {"status": status, "headers": headers or {}, "body": body, "elapsed_ms": 10}


def _spec():
    return OracleSpec(type="ssrf-metadata")


# --- oracle unit tests ------------------------------------------------------

def test_metadata_strong_on_iam_credentials_path():
    # a non-blind SSRF leaks the IMDS iam directory into the app's own body
    body = "fetched: ami-id\ninstance-id\niam/security-credentials/\n"
    r = evaluate(_spec(), baseline=None, responses=[_resp(body=body)],
                 marker=None, payload=_AWS_PAYLOAD)
    assert r.hit and r.tier == "strong"
    assert "iam/security-credentials/" in r.evidence.get("signature", "")


def test_metadata_strong_on_ec2_directory_tokens():
    for tok in ("ami-id", "instance-id", "instance-type"):
        body = f"result>>> {tok} <<<"
        r = evaluate(_spec(), baseline=None, responses=[_resp(body=body)],
                     marker=None, payload=_AWS_PAYLOAD)
        assert r.hit and r.tier == "strong", tok


def test_metadata_strong_on_gcp_and_azure_tokens():
    for tok in ("computeMetadata", "Metadata-Flavor", "/metadata/instance"):
        r = evaluate(_spec(), baseline=None, responses=[_resp(body=f"x {tok} y")],
                     marker=None, payload=_AWS_PAYLOAD)
        assert r.hit and r.tier == "strong", tok


def test_metadata_no_match_on_mere_payload_reflection():
    # the page echoes our injected URL verbatim -- NOT proof, no token present
    echoed = f"You requested: {_AWS_PAYLOAD} (invalid host)"
    r = evaluate(_spec(), baseline=None, responses=[_resp(body=echoed)],
                 marker=None, payload=_AWS_PAYLOAD)
    assert not r.hit and r.tier == "none"


def test_metadata_no_match_on_ordinary_body():
    r = evaluate(_spec(), baseline=None, responses=[_resp(body="welcome to the app")],
                 marker=None, payload=_AWS_PAYLOAD)
    assert not r.hit


def test_metadata_not_in_request_guard_suppresses_reflected_token():
    # a (contrived) request whose own body carries a signature token: a server
    # that reflects it back must NOT confirm -- the token came from US, not the
    # metadata service.
    payload = '{"webhook":"http://x/computeMetadata"}'
    body = f"echo: {payload}"
    r = evaluate(_spec(), baseline=None, responses=[_resp(body=body)],
                 marker=None, payload=payload)
    assert not r.hit


def test_metadata_baseline_preexistence_guard():
    # token already present in the app's baseline (it legitimately shows the
    # word) -> not SSRF-induced
    body = "ami-id is a column in our dashboard"
    r = evaluate(_spec(), baseline=_resp(body="ami-id is a column in our dashboard"),
                 responses=[_resp(body=body)], marker=None, payload=_AWS_PAYLOAD)
    assert not r.hit


def test_metadata_strong_even_on_5xx_status():
    # SSRF often surfaces the fetched metadata inside a 500 error page; the
    # signature is proof regardless of status (exempt from the judgeable gate)
    body = "500: upstream returned iam/security-credentials/role-name"
    r = evaluate(_spec(), baseline=None, responses=[_resp(body=body, status=500)],
                 marker=None, payload=_AWS_PAYLOAD)
    assert r.hit and r.tier == "strong"


# --- template wiring tests --------------------------------------------------

def test_direct_response_param_template_present():
    ts = {t.id: t for t in load_templates(SSRF_DIR)}
    assert "ssrf-metadata-direct-param" in ts
    t = ts["ssrf-metadata-direct-param"]
    assert t.oracle.type == "ssrf-metadata"
    assert t.send.inject_at == "param"
    assert t.send.payload_ref == "ssrf/metadata"
    assert t.tier == "strong"


def test_webhook_body_template_present_and_minimal_write():
    ts = {t.id: t for t in load_templates(SSRF_DIR)}
    assert "ssrf-metadata-webhook-body" in ts
    t = ts["ssrf-metadata-webhook-body"]
    assert t.oracle.type == "ssrf-metadata"
    assert t.send.inject_at == "body"
    assert t.send.method == "POST"
    assert (t.send.content_type or "").startswith("application/json")
    assert t.safety == "minimal-write"
    # the body payload drives the metadata URL into webhook-style param names
    for name in ("url", "callback", "webhook", "dest", "uri", "target"):
        assert name in (t.send.payload or "") or t.send.payload_ref is not None


def test_webhook_body_payload_carries_metadata_and_webhook_keys():
    from amaterasu.agent.battery.payloads import PAYLOADS
    body = PAYLOADS["ssrf/metadata-webhook-body"]
    assert "169.254.169.254" in body
    for name in ("url", "callback", "webhook", "dest", "uri", "target"):
        assert f'"{name}"' in body


def test_oob_arm_still_intact():
    # the blind-SSRF OOB template must remain alongside the new direct arm
    ts = {t.id: t for t in load_templates(SSRF_DIR)}
    assert "ssrf-url-param" in ts
    assert ts["ssrf-url-param"].oracle.type == "oob"
