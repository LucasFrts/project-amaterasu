from amaterasu.agent.vuln_catalog import (
    CATALOG, always_on_classes, always_on_leads, normalize_vuln_class,
)
from amaterasu.agent.personas import skill_dir_for


def test_every_catalog_class_resolves_to_a_skill():
    # skill-filter safety: an unresolvable class would be silently dropped.
    for cls in CATALOG:
        assert skill_dir_for(cls) is not None, f"{cls} has no skill"


def test_always_on_includes_baseline_classes():
    got = set(always_on_classes())
    assert {"security-misconfig", "info-disclosure", "cors", "host-header"} <= got


def test_always_on_leads_are_suspected_shaped():
    leads = always_on_leads("example.com")
    assert leads, "expected baseline leads"
    for l in leads:
        assert set(l) >= {"vuln_class", "signal", "confidence", "evidence"}
        assert l["vuln_class"] in always_on_classes()
        assert 0.0 < l["confidence"] <= 1.0


def test_catalog_tiers_are_valid():
    valid = {"always-on", "tech-conditional", "endpoint-conditional", "kb-proposed"}
    for cls, meta in CATALOG.items():
        assert meta["tier"] in valid


# ---------------------------------------------------------------------------
# Family 2 / Task 2.2 (SP-D): taxonomy-drift telemetry. The pass-through
# behavior for an unrecognized token is a DELIBERATE design decision (see
# finding_gate.py:57-64 and this module's own docstring) and must NOT change —
# only visibility into how often it happens is being added, additively.
# ---------------------------------------------------------------------------

class _FakeElog:
    def __init__(self):
        self.calls = []

    def subsystem(self, name, **counters):
        self.calls.append((name, counters))


def test_normalize_vuln_class_unknown_token_passes_through_unchanged():
    # The documented design decision: no behavior change to the return value.
    assert normalize_vuln_class("totally_unknown_class") == "totally_unknown_class"


def test_normalize_vuln_class_logs_unrecognized_token_when_elog_given():
    fake = _FakeElog()
    result = normalize_vuln_class("totally_unknown_class", elog=fake, caller="test_caller")
    assert result == "totally_unknown_class"  # unchanged, per the design decision above
    assert len(fake.calls) == 1
    name, counters = fake.calls[0]
    assert name == "vuln_class_unrecognized"
    assert counters.get("raw") == "totally_unknown_class"
    assert counters.get("caller") == "test_caller"


def test_normalize_vuln_class_does_not_log_known_token():
    fake = _FakeElog()
    result = normalize_vuln_class("sqli", elog=fake, caller="test_caller")
    assert result == "sqli"
    assert fake.calls == []


def test_iiv_is_canonical_and_standalone_family():
    from amaterasu.agent.vuln_catalog import normalize_vuln_class, CANONICAL_CLASSES
    from amaterasu.agent.finding_gate import family_of
    assert normalize_vuln_class("improper-input-validation") == "improper-input-validation"
    assert "improper-input-validation" in CANONICAL_CLASSES
    # standalone family: does not merge into any other class
    assert family_of("improper-input-validation") == "improper-input-validation"
    assert family_of("improper-input-validation") != family_of("sqli")


def test_iiv_has_a_skill_dir():
    from amaterasu.agent.personas import skill_dir_for
    assert skill_dir_for("improper-input-validation")


def test_normalize_vuln_class_list_takes_first_element():
    # Breakage: without coercion a list raises AttributeError on .strip()
    # (the eval-found auth_hunt crash).
    assert normalize_vuln_class(["idor", "broken-auth"]) == "idor"


def test_normalize_vuln_class_empty_list_is_empty():
    assert normalize_vuln_class([]) == ""


def test_normalize_vuln_class_list_skips_empty_entries():
    # Breakage: without coercion raises; naive [0] would give "".
    assert normalize_vuln_class(["", "  ", "sqli"]) == "sqli"
    assert normalize_vuln_class(("", "SQLi")) == "sqli"


def test_normalize_vuln_class_none_is_empty():
    assert normalize_vuln_class(None) == ""


def test_normalize_vuln_class_other_non_str_is_empty():
    # Breakage: int/dict are truthy-or-not but .strip() raises without coercion.
    assert normalize_vuln_class(123) == ""
    assert normalize_vuln_class({"a": 1}) == ""
    assert normalize_vuln_class([1, None]) == ""


def test_normalize_vuln_class_valid_string_path_unchanged():
    assert normalize_vuln_class("totally_unknown_class") == "totally_unknown_class"
    assert normalize_vuln_class("  SQLi ") == "sqli"
