from amaterasu.agent.battery.oracle import (
    NullCollaborator,
    OracleResult,
    evaluate,
    normalize_type,
)
from amaterasu.agent.battery.schema import OracleSpec


def _resp(body="", status=200, headers=None, elapsed_ms=10):
    return {"status": status, "headers": headers or {}, "body": body, "elapsed_ms": elapsed_ms}


def test_reflection_strong_in_executable_context():
    spec = OracleSpec(type="reflection", expect="unencoded", marker="ab12cd34")
    resp = _resp(body='<div><script>var x="ab12cd34</script>"</script></div>')
    r = evaluate(spec, baseline=_resp(body="<div></div>"), responses=[resp], marker="ab12cd34")
    assert isinstance(r, OracleResult)
    assert r.hit and r.tier == "strong"


def test_reflection_weak_when_encoded():
    spec = OracleSpec(type="reflection", expect="unencoded", marker="ab12cd34")
    resp = _resp(body="value is ab12cd34 shown as text")
    r = evaluate(spec, baseline=_resp(body="value is"), responses=[resp], marker="ab12cd34")
    assert r.hit and r.tier == "weak"


def test_reflection_no_hit_when_marker_in_baseline():
    spec = OracleSpec(type="reflection", marker="ab12cd34")
    resp = _resp(body="ab12cd34")
    r = evaluate(spec, baseline=_resp(body="ab12cd34 already here"), responses=[resp], marker="ab12cd34")
    assert not r.hit  # baseline pre-existence => false-positive trap


def test_sql_error_strong():
    resp = _resp(status=500, body="You have an error in your SQL syntax near")
    r = evaluate(OracleSpec(type="sql-error"), baseline=None, responses=[resp], marker=None)
    assert r.hit and r.tier == "strong"


def test_time_strong_requires_two_confirmations():
    base = _resp(elapsed_ms=40)
    slow = _resp(elapsed_ms=5200)
    spec = OracleSpec(type="time", expect="5000")
    r = evaluate(spec, baseline=base, responses=[slow, slow], marker=None)
    assert r.hit and r.tier == "strong"
    r1 = evaluate(spec, baseline=base, responses=[slow], marker=None)
    assert r1.tier == "weak"


def test_ssti_strong_only_after_second_arithmetic():
    spec = OracleSpec(type="diff", expect="49", confirm=[{"expect": "72"}])
    r = evaluate(
        spec,
        baseline=_resp(body="x"),
        responses=[_resp(body="49"), _resp(body="72")],
        marker=None,
    )
    assert r.hit and r.tier == "strong"
    r1 = evaluate(spec, baseline=_resp(body="x"), responses=[_resp(body="49")], marker=None)
    assert r1.tier == "weak"  # single arithmetic => coincidence risk


def test_signature_strong_on_known_bytes():
    resp = _resp(body="[core]\n\trepositoryformatversion = 0")
    r = evaluate(OracleSpec(type="signature", expect="[core]"), baseline=None, responses=[resp], marker=None)
    assert r.hit and r.tier == "strong"


def test_header_oracle_cors_reflect():
    resp = _resp(
        headers={
            "access-control-allow-origin": "https://evil.example",
            "access-control-allow-credentials": "true",
        }
    )
    r = evaluate(
        OracleSpec(type="header", expect="acao-reflects+acac-true", marker="https://evil.example"),
        baseline=None,
        responses=[resp],
        marker="https://evil.example",
    )
    assert r.hit and r.tier == "strong"


def test_open_redirect_requires_marker_host_not_bare_slashes():
    spec = OracleSpec(type="header", expect="location-to-marker", marker="https://evil.example/")
    # benign protocol-relative redirect to a DIFFERENT host -> not a hit
    benign = _resp(headers={"location": "//cdn.good.example/asset.js"}, status=302)
    assert evaluate(spec, baseline=None, responses=[benign], marker="https://evil.example/").tier != "strong"
    # protocol-relative redirect to OUR marker host -> strong
    evil = _resp(headers={"location": "//evil.example/x"}, status=302)
    assert evaluate(spec, baseline=None, responses=[evil], marker="https://evil.example/").hit


def test_oob_weak_with_null_collaborator():
    r = evaluate(
        OracleSpec(type="oob"),
        baseline=None,
        responses=[_resp()],
        marker="tok123",
        collaborator=NullCollaborator(),
    )
    assert r.tier != "strong"


def test_normalize_type_maps_forge_vocab():
    assert normalize_type("reflect") == "reflection"
    assert normalize_type("timing") == "time"
    assert normalize_type("error") == "sql-error"
    assert normalize_type("callback") == "oob"
    assert normalize_type("diff") == "diff"
