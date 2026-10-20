"""Task 9 — curated guard: no Juice Shop challenge / target identity leaks into the
committed KB or the agent module. CURATED literal list, never derived from
challenges.yml (a derived list false-positives on legitimate vocab)."""
import re
from pathlib import Path

# Juice Shop challenge names / target identities. If a KB entry or agent module
# contains any of these as a word, it has overfit to the benchmark — fail CI.
DENY = {
    "juice shop", "juice-shop", "juiceshop", "owasp juice",
    "bjoern", "bender", "morty", "uvogin", "amy", "mc safesearch",
    "score board", "scoreboard", "christmas special", "easter egg",
    "deluxe fraud", "wurstbrot",
}

_ROOT = Path(__file__).resolve().parent.parent.parent  # repo root (pkg dir)
_KB = _ROOT / "knowledge-base" / "technique-kb"
_AGENT_MODULE = _ROOT / "agent" / "technique_kb.py"


def _hits(text: str) -> set[str]:
    low = text.lower()
    return {term for term in DENY if re.search(r"\b" + re.escape(term) + r"\b", low)}


def test_no_challenge_names_in_kb():
    offenders = {}
    for p in _KB.glob("**/*.yml"):
        h = _hits(p.read_text())
        if h:
            offenders[str(p)] = h
    assert not offenders, f"benchmark identities leaked into KB: {offenders}"


def test_no_challenge_names_in_agent_module():
    assert not _hits(_AGENT_MODULE.read_text())
