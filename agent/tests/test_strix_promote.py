"""promote_strix_leads: filter already-hunted, rank by severity, cap, drive an
injected re-hunt seam, and attribute candidates only to the re-hunt's result.
Pure control flow — all I/O injected, so no network/LLM/orchestrator import."""
from amaterasu.agent.strix_promote import promote_strix_leads


def _lead(url, cls, sev="high"):
    return {"url": url, "param": None, "vuln_class": cls, "severity": sev}


def test_promote_skips_already_hunted():
    leads = [_lead("u1", "sqli"), _lead("u2", "xss")]
    hunted = {("u1", None, "sqli")}
    calls = []
    r = promote_strix_leads(leads, already_hunted=hunted, cap=5,
                            rehunt_fn=lambda L: calls.append(L["url"]),
                            candidates_before_fn=lambda: 0)
    assert calls == ["u2"] and r["rehunted"] == 1 and r["seeded"] == 2


def test_promote_respects_cap_ranked_by_severity():
    leads = [_lead("u1", "sqli", "low"), _lead("u2", "rce", "critical"),
             _lead("u3", "xss", "high")]
    calls = []
    promote_strix_leads(leads, already_hunted=set(), cap=2,
                        rehunt_fn=lambda L: calls.append(L["url"]),
                        candidates_before_fn=lambda: 0)
    assert calls == ["u2", "u3"]            # critical, then high; low dropped by cap


def test_promote_only_counts_candidates_from_rehunt():
    state = {"n": 0}

    def rehunt(L):
        state["n"] = 1                       # the re-hunt promoted one candidate
    r = promote_strix_leads([_lead("u1", "sqli")], already_hunted=set(), cap=5,
                            rehunt_fn=rehunt, candidates_before_fn=lambda: state["n"])
    assert r["candidates"] == 1


def test_promote_none_rehunt_fn_is_noop():
    r = promote_strix_leads([_lead("u1", "sqli")], already_hunted=set(), cap=5,
                            rehunt_fn=None, candidates_before_fn=lambda: 0)
    assert r["rehunted"] == 0 and r["candidates"] == 0
