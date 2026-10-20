"""Task 10 — KB vs challenge-category coverage metric (informational gate)."""
from amaterasu.eval import technique_coverage as tc


def _kb(*classes):
    return [{"vuln_class": c, "oracle": {"type": "diff"}, "payloads": ["x"]}
            for c in classes]


def test_coverage_is_fraction_of_covered_classes():
    kb = _kb("sqli", "xss")
    assert tc.coverage(kb, ["sqli", "xss", "idor", "ssrf"]) == 0.5
    assert tc.coverage(kb, ["sqli", "xss"]) == 1.0
    assert tc.coverage([], ["sqli"]) == 0.0
    assert tc.coverage(kb, []) == 0.0   # no classes -> defined as 0, never divide-by-zero


def test_real_kb_meets_threshold():
    from amaterasu.agent import technique_kb as tkb
    real = tkb.load()
    classes = sorted({tkb.coerce_vuln_class(e["vuln_class"]) for e in real})
    assert tc.coverage(real, classes) >= tc.COVERAGE_THRESHOLD
