"""Task 11 — deterministic candidate merger (dedup + schema-enforce)."""
from amaterasu.tools.technique_kb.merge import merge_candidates, write_entries
from amaterasu.agent import technique_kb as tkb


def _c(vc="sqli", payloads=("' OR 1=1--",), otype="auth-state-change", id="x"):
    return {"id": id, "vuln_class": vc, "title": f"{vc} technique",
            "injection_points": [{"in": "json-body", "field": "email"}],
            "payloads": list(payloads),
            "oracle": {"type": otype, "signal": "s"}}


def test_merge_dedups_and_drops_invalid():
    cands = [
        _c(id="a"),
        _c(id="b"),  # duplicate of a (same vc+payloads+oracle type)
        {"id": "bad", "vuln_class": "sqli", "payloads": []},  # invalid: no oracle/payloads
        _c(vc="xss", payloads=("<img/>",), otype="dom-render", id="c"),
    ]
    out = merge_candidates(cands)
    assert len(out) == 2
    assert {e["vuln_class"] for e in out} == {"sqli", "xss"}


def test_write_entries_roundtrips_through_loader(tmp_path):
    write_entries([_c(id="rt")], tmp_path)
    loaded = tkb.load(root=tmp_path)
    assert len(loaded) == 1 and loaded[0]["vuln_class"] == "sqli"


def test_write_entries_no_slug_collision(tmp_path):
    a = _c(id="dup", payloads=("' OR 1=1--",))
    b = _c(id="dup", payloads=("admin'--",), otype="error-leak")  # distinct -> both kept
    kept = merge_candidates([a, b])
    assert len(kept) == 2
    write_entries(kept, tmp_path)
    assert len(tkb.load(root=tmp_path)) == 2, "distinct entries must not clobber each other"
