"""On a Juice Shop run the Strategist wrote impact bets about "Scoold", "private
Q&A data" and "H2 stacked CREATE ALIAS" — a different application with a
different database. Memory was empty (0 items), so nothing contaminated it: the
digest it reasons over carried only counters and class names, never a single fact
about WHAT the target is. The fingerprint had `title: "OWASP Juice Shop"` all
along.

An ungrounded theory biases every hunt brief downstream, so the deterministic
identity facts must be in the digest."""
from __future__ import annotations

from amaterasu.agent.strategist import state_digest

_STATE = {
    "confirmed": [], "candidates": [], "hypotheses": [], "probe_memory": [],
    "suspected": [{"vuln_class": "xss"}],
    "fingerprint": {
        "server": {"title": "OWASP Juice Shop",
                   "tech": ["Angular", "Express", "Node.js"],
                   "webserver": "Express"},
    },
}


def test_digest_names_the_application_it_is_theorising_about():
    d = state_digest(_STATE)
    assert "OWASP Juice Shop" in d


def test_digest_carries_the_stack_so_bets_match_the_real_database():
    d = state_digest(_STATE)
    assert "Angular" in d and "Express" in d


def test_identity_line_is_explicit_about_being_unknown():
    # Silence reads as "no constraint" to an LLM; an explicit unknown does not.
    d = state_digest({"confirmed": [], "candidates": []})
    assert "unknown" in d.lower()


def test_counters_and_classes_are_still_present():
    d = state_digest(_STATE)
    assert "CONFIRMED=0" in d and "SUSPECTED=['xss']" in d


def test_digest_never_raises_on_a_malformed_fingerprint():
    for fp in (None, {}, {"server": None}, {"server": {"tech": "Angular"}}):
        assert isinstance(state_digest({"fingerprint": fp}), str)
