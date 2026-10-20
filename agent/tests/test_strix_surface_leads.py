"""Strix findings must become native hunt surface-leads (not only observability
hypotheses) so a native re-hunt can promote them via evidence.gate(). The freeform
strix class (cwe/title) is coerced to canonical so it routes to the right specialist."""
import json

from amaterasu.agent.strix_integration import to_surface_lead, strix_surface_leads


def test_to_surface_lead_maps_and_coerces_class():
    f = {"id": "s1", "title": "reflected xss / log injection", "endpoint": "https://h/x?q=1",
         "method": "GET", "severity": "high", "poc_description": "marker reflected"}
    lead = to_surface_lead(f)
    assert lead["vuln_class"] == "xss"           # freeform title coerced
    assert lead["url"] == "https://h/x?q=1"
    assert lead["case"] == "strix" and lead["source"] == "strix"
    assert lead["strix_finding_id"] == "s1"
    assert lead["severity"] == "high"


def test_to_surface_lead_uses_cwe_then_title():
    assert to_surface_lead({"id": "s2", "cwe": "sqli (union-based)",
                            "target": "https://h/a"})["vuln_class"] == "sqli"


class _Gate:
    """Scope gate stub: allows only hosts containing 'inscope'."""
    def allows(self, url):
        return "inscope" in str(url)


def test_leads_exclude_out_of_scope(tmp_path):
    run = tmp_path / "strix_runs"
    run.mkdir()
    (run / "vulnerabilities.json").write_text(json.dumps([
        {"id": "ok", "title": "sqli", "endpoint": "https://inscope.test/a", "severity": "high"},
        {"id": "bad", "title": "ssrf", "endpoint": "https://evil.test/x",
         "description": "callback to https://evil.test/x", "severity": "critical"},
    ]))
    leads = strix_surface_leads(run, _Gate())
    ids = {l["strix_finding_id"] for l in leads}
    assert ids == {"ok"}                          # out-of-scope finding not seeded
