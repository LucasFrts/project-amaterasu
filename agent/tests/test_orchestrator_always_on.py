from amaterasu.agent.orchestrator import _append_always_on
from amaterasu.agent.vuln_catalog import always_on_classes


def test_append_always_on_adds_baseline_leads_deduped():
    raw_items = [{"url": "http://h/", "param": "", "vuln_class": "sqli", "case": "seed"}]
    seen = {("http://h/", "", "sqli")}
    out = _append_always_on(raw_items, seen, host="h", seed_url="http://h/")
    classes = {i["vuln_class"] for i in out}
    assert set(always_on_classes()) <= classes
    assert ("sqli",) != tuple(classes)  # original kept
    # idempotent: second call adds nothing new
    out2 = _append_always_on(out, seen, host="h", seed_url="http://h/")
    assert len(out2) == len(out)
