"""Editorialized freeform vuln_class strings from the hunter (e.g.
"sqli (union-based, sqlite — escalate ...)", "reflected xss / log injection /
ssrf via log endpoint") defeated the EXACT-key lookups in skill_dir_for /
routing_gate / tool_playbook, so the right specialist skill + class toolchain
were never selected. coerce_vuln_class maps such strings to the earliest
recognized canonical class; normalize_vuln_class (identity/dedup) is left
untouched (passthrough of unknowns is deliberate there)."""
from amaterasu.agent.vuln_catalog import coerce_vuln_class, normalize_vuln_class


def test_coerce_strips_sqli_editorialization():
    assert coerce_vuln_class("sqli (union-based, sqlite — escalate from confirmed error-based)") == "sqli"


def test_coerce_picks_earliest_class_in_multiclass_narrative():
    assert coerce_vuln_class("reflected xss / log injection / ssrf via log endpoint") == "xss"


def test_coerce_rce_before_deserialization_detail():
    assert coerce_vuln_class("rce (insecure deserialization of node object)") == "rce"


def test_coerce_phrase_synonym():
    assert coerce_vuln_class("Cross-Site Scripting in search") == "xss"


def test_coerce_clean_canonical_is_idempotent():
    assert coerce_vuln_class("auth-bypass") == "auth-bypass"
    assert coerce_vuln_class("sqli") == "sqli"


def test_coerce_unknown_passes_through_like_normalize():
    s = "totally novel unmapped thing"
    assert coerce_vuln_class(s) == normalize_vuln_class(s) == s


def test_normalize_still_passthrough_for_freeform():
    # dedup/identity path must NOT be coerced (would merge distinct findings)
    assert normalize_vuln_class("sqli (union-based ...)") == "sqli (union-based ...)"
