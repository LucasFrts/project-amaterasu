"""Item 8: identity labels normalize to the canonical registered session name through
the replay / identity path, so an abbreviated/misspelled label the LLM supplies
(userA, eval_user_a, EVAL-USER-A) resolves to the real session instead of refusing
and leaking an inconsistent spelling into telemetry."""
from amaterasu.agent import session as S
from amaterasu.agent import impact_validation as iv

REG = ["eval-user-a", "eval-user-b"]


def test_exact_name_returns_itself():
    assert S.canonical_identity("eval-user-a", REG) == "eval-user-a"


def test_separator_and_case_insensitive_match():
    assert S.canonical_identity("eval_user_a", REG) == "eval-user-a"
    assert S.canonical_identity("EVAL-USER-A", REG) == "eval-user-a"
    assert S.canonical_identity("eval user b", REG) == "eval-user-b"


def test_unique_suffix_abbreviation_resolves():
    # "userA" is a suffix of exactly one registered name once normalized -> resolves
    assert S.canonical_identity("userA", REG) == "eval-user-a"
    assert S.canonical_identity("userB", REG) == "eval-user-b"


def test_ambiguous_label_does_not_resolve():
    # "eval-user" is a substring of BOTH -> ambiguous -> None (never misattribute)
    assert S.canonical_identity("eval-user", REG) is None


def test_unknown_label_returns_none():
    assert S.canonical_identity("administrator", REG) is None
    assert S.canonical_identity("", REG) is None
    assert S.canonical_identity("none", REG) is None


def test_impact_validation_resolves_abbreviated_identity_name():
    # a candidate naming "userA" must bind to the real eval-user-a context, not fall
    # through to the first-listed identity (which would mislabel the owner).
    a = {"name": "eval-user-a"}
    b = {"name": "eval-user-b"}
    owner, other = iv._resolve_identities({"identity": "userB"}, [a, b])
    assert owner is b and other is a
