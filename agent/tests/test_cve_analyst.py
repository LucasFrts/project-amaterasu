import json
from amaterasu.agent.cve_analyst import run_cve_analyst
from amaterasu.agent.provider import FakeProvider

_CANDS = [{"cve_id": "CVE-2026-48017", "product": "DbGate", "fp_version": "7.1.8",
           "version_range": "<=7.1.8", "severity": "HIGH", "cvss": 8.8,
           "impact_vector": "RCE", "exploit_links": ["https://poc.example/dbgate"],
           "tier": "confirmed-version", "confidence": 0.9}]
_PLAYBOOK = "nuclei (0.95, normal): -severity critical,high,medium"

_REPLY = json.dumps([{"cve_id": "CVE-2026-48017", "verdict": "confirmed",
                      "evidence": "version banner 7.1.8 on /api", "poc": {"source": "link",
                      "content": "https://poc.example/dbgate"},
                      "exploitation_steps": "1. hit /api ...", "severity": "HIGH", "cvss": 8.8}])


def test_run_cve_analyst_parses_definitive_array():
    prov = FakeProvider([_REPLY])
    out = run_cve_analyst("db.t.com", _CANDS, _PLAYBOOK, in_scope=["*.t.com"], provider=prov)
    assert len(out) == 1
    assert out[0]["cve_id"] == "CVE-2026-48017" and out[0]["verdict"] == "confirmed"


def test_run_cve_analyst_payload_has_candidates_and_playbook():
    prov = FakeProvider([_REPLY])
    run_cve_analyst("db.t.com", _CANDS, _PLAYBOOK, in_scope=["*.t.com"], provider=prov)
    sent = prov.calls[0]
    assert "CVE-2026-48017" in sent and "tool_playbook" in sent and "nuclei" in sent


def test_run_cve_analyst_is_tool_enabled():
    prov = FakeProvider([_REPLY])
    run_cve_analyst("db.t.com", _CANDS, _PLAYBOOK, in_scope=["*.t.com"], provider=prov)
    assert prov.last_kwargs.get("tools_on") is True


def test_run_cve_analyst_empty_candidates_short_circuits():
    prov = FakeProvider([_REPLY])
    assert run_cve_analyst("db.t.com", [], _PLAYBOOK, in_scope=["*.t.com"], provider=prov) == []
    assert prov.calls == []  # no LLM call when nothing to analyse


def test_run_cve_analyst_non_array_reply_failsoft():
    prov = FakeProvider(["sorry, no JSON here"])
    assert run_cve_analyst("db.t.com", _CANDS, _PLAYBOOK, in_scope=["*.t.com"], provider=prov) == []


def test_run_cve_analyst_confirm_gates_aggressive_in_prompt():
    prov = FakeProvider([_REPLY, _REPLY])
    run_cve_analyst("db.t.com", _CANDS, _PLAYBOOK, in_scope=["*.t.com"], provider=prov, confirm=False)
    assert "NOT permitted" in prov.calls[0]  # aggressive tools forbidden without --confirm
    run_cve_analyst("db.t.com", _CANDS, _PLAYBOOK, in_scope=["*.t.com"], provider=prov, confirm=True)
    assert "NOT permitted" not in prov.calls[1]
    assert "permitted" in prov.calls[1].lower()


def test_run_cve_analyst_filters_non_dict_and_missing_cve_id():
    reply = json.dumps([
        {"cve_id": "CVE-2026-1", "verdict": "confirmed"},
        {"verdict": "confirmed"},          # no cve_id -> dropped
        "garbage-string",                  # non-dict -> dropped
        {"cve_id": "", "verdict": "rejected"},  # empty cve_id -> dropped
    ])
    prov = FakeProvider([reply])
    out = run_cve_analyst("db.t.com", _CANDS, _PLAYBOOK, in_scope=["*.t.com"], provider=prov)
    assert [c["cve_id"] for c in out] == ["CVE-2026-1"]


def test_run_cve_analyst_fires_on_fp_products_without_local_candidates():
    prov = FakeProvider([_REPLY])
    out = run_cve_analyst("db.t.com", [], _PLAYBOOK, in_scope=["*.t.com"],
                          provider=prov, fp_products=[("dbgate", "7.1.8")])
    assert out and out[0]["cve_id"] == "CVE-2026-48017"
    assert prov.calls  # LLM WAS called, unlike the plain-empty-candidates case


def test_run_cve_analyst_payload_includes_fp_products():
    prov = FakeProvider([_REPLY])
    run_cve_analyst("db.t.com", [], _PLAYBOOK, in_scope=["*.t.com"],
                    provider=prov, fp_products=[("dbgate", "7.1.8")])
    sent = prov.calls[0]
    assert "fp_products" in sent and "dbgate" in sent and "7.1.8" in sent


def test_run_cve_analyst_still_short_circuits_when_both_empty():
    prov = FakeProvider([_REPLY])
    out = run_cve_analyst("db.t.com", [], _PLAYBOOK, in_scope=["*.t.com"],
                          provider=prov, fp_products=[])
    assert out == [] and prov.calls == []


def test_end_to_end_candidates_playbook_to_confirmed_seed(tmp_path):
    """match_cves + recommend_tools -> run_cve_analyst -> _confirmed_cve_seeds."""
    from amaterasu.agent.cve_match import match_cves
    from amaterasu.agent import tool_playbook as tp
    from amaterasu.agent.orchestrator import _confirmed_cve_seeds

    idx = tmp_path / "_index.json"
    idx.write_text(json.dumps({"CVE-2026-48017": {
        "cve_id": "CVE-2026-48017", "product": "DbGate", "vendor": "DbGate",
        "version_range": "<=7.1.8", "severity": "HIGH", "cvss": 8.8,
        "impact_vector": "RCE", "exploit_links": ["https://poc.example/dbgate"]}}))
    cat = tmp_path / "tools.yaml"
    cat.write_text("tools:\n  - name: nuclei\n    engine: kali\n")

    fp = {"server": {"versions": {"dbgate": "7.1.8"}, "tech": ["DbGate"], "webserver": ""},
          "client": {"frameworks": []}, "js": {"endpoints": []}}
    candidates = match_cves(fp, index_path=idx)
    assert candidates and candidates[0]["cve_id"] == "CVE-2026-48017"
    playbook = tp.format_playbook(tp.recommend_tools(fp, tools_path=cat))

    prov = FakeProvider([_REPLY])
    definitive = run_cve_analyst("db.t.com", candidates, playbook,
                                 in_scope=["*.t.com"], provider=prov)
    seeds = _confirmed_cve_seeds(definitive, "db.t.com")
    assert len(seeds) == 1 and seeds[0]["seed"]["cve_id"] == "CVE-2026-48017"
    assert "CVE-2026-48017" in prov.calls[0]  # candidate reached the analyst prompt
