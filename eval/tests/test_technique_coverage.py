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
    # Measured over a FIXED key-class list (not the KB's own classes, which would
    # be trivially 1.0) so this is a real regression floor.
    from amaterasu.agent import technique_kb as tkb
    real = tkb.load()
    assert tc.coverage(real, tc.KEY_CLASSES) >= tc.COVERAGE_THRESHOLD
