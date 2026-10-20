"""promote_strix_leads: filter already-hunted, rank by severity, cap, drive an
injected re-hunt seam, and attribute candidates only to the re-hunt's result.
Pure control flow — all I/O injected, so no network/LLM/orchestrator import."""
from amaterasu.agent.strix_promote import promote_strix_leads


def _lead(url, cls, sev="high"):
    return {"url": url, "param": None, "vuln_class": cls, "severity": sev}


def test_promote_skips_already_hunted():
    # already_hunted uses the REAL Worklist.key string format "url|param|vuln_class"
    # (sd.state["tested"]), NOT a tuple — the dedup must match it.
    leads = [_lead("u1", "sqli"), _lead("u2", "xss")]
    hunted = {"u1||sqli"}                     # param "" (absent) | class, pivots.Worklist.key shape
    calls = []
    r = promote_strix_leads(leads, already_hunted=hunted, cap=5,
                            rehunt_fn=lambda L: calls.append(L["url"]) or {})
    assert calls == ["u2"] and r["rehunted"] == 1 and r["seeded"] == 2


def test_promote_respects_cap_ranked_by_severity():
    leads = [_lead("u1", "sqli", "low"), _lead("u2", "rce", "critical"),
             _lead("u3", "xss", "high")]
    calls = []
    promote_strix_leads(leads, already_hunted=set(), cap=2,
                        rehunt_fn=lambda L: calls.append(L["url"]) or {})
    assert calls == ["u2", "u3"]            # critical, then high; low dropped by cap


def test_promote_totals_rehunt_counts():
    r = promote_strix_leads([_lead("u1", "sqli"), _lead("u2", "rce")],
                            already_hunted=set(), cap=5,
                            rehunt_fn=lambda L: {"candidates": 1, "confirmed": 1})
    assert r["rehunted"] == 2 and r["candidates"] == 2 and r["confirmed"] == 2


def test_promote_none_rehunt_fn_is_noop():
    r = promote_strix_leads([_lead("u1", "sqli")], already_hunted=set(), cap=5,
                            rehunt_fn=None)
    assert r["rehunted"] == 0 and r["candidates"] == 0 and r["confirmed"] == 0
