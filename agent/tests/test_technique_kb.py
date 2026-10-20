"""Technique KB — loader, schema, oracle shim (Task 1)."""
import textwrap

from amaterasu.agent import technique_kb as tk


def _write(d, rel, body):
    p = d / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(textwrap.dedent(body))
    return p


def test_load_skips_malformed(tmp_path):
    _write(tmp_path, "sqli/ok.yml", """
        id: sqli-ok
        vuln_class: sqli
        title: valid entry
        injection_points: [{in: json-body, field: email}]
        payloads: ["' OR 1=1--"]
        oracle: {type: auth-state-change, signal: logged in without creds}
    """)
    _write(tmp_path, "xss/no_oracle.yml", """
        id: xss-bad
        vuln_class: xss
        title: missing oracle
        payloads: ["<script>1</script>"]
    """)
    _write(tmp_path, "bad/badclass.yml", """
        id: bad-class
        vuln_class: not-a-real-class-token-xyz
        title: bad class
        payloads: ["x"]
        oracle: {type: diff, signal: s}
    """)
    entries = tk.load(root=tmp_path)
    ids = {e["id"] for e in entries}
    assert ids == {"sqli-ok"}


def test_load_never_raises_on_garbage(tmp_path):
    _write(tmp_path, "sqli/garbage.yml", "::: not valid yaml :::\n  - [}{")
    assert tk.load(root=tmp_path) == []


def test_every_real_entry_valid():
    # The committed corpus must be schema-clean.
    for e in tk.load():
        assert tk.normalize_vuln_class(e["vuln_class"]) in tk._canonical_set()
        assert e["oracle"]["type"] in tk.ORACLE_TYPES
        assert e["payloads"] and all(isinstance(p, str) for p in e["payloads"])


def test_shim_oracle_type():
    assert tk.shim_oracle_type("body-reflection") == "reflect"
    assert tk.shim_oracle_type("timing-blind") == "timing"
    assert tk.shim_oracle_type("oob-interaction") == "callback"
    assert tk.shim_oracle_type("error-leak") == "error"
    assert tk.shim_oracle_type("dom-render") == "diff"
    assert tk.shim_oracle_type("auth-state-change") == "diff"
    assert tk.shim_oracle_type("content-diff") == "diff"


# ---- Task 2: lookup + render_technique_block ----

_SQLI = {"id": "s", "vuln_class": "sqli", "title": "sqli t",
         "tech_signature": {"surface": ["login"], "backend": ["sqlite"]},
         "injection_points": [{"in": "json-body", "field": "email"}],
         "payloads": ["' OR 1=1--"], "impact_class": True,
         "oracle": {"type": "auth-state-change", "signal": "logged in"}}
_SQLI2 = {"id": "s2", "vuln_class": "sqli", "title": "sqli weak",
          "tech_signature": {"surface": [], "backend": []},
          "injection_points": [{"in": "query-param", "field": "id"}],
          "payloads": ["1 OR 1=1"], "impact_class": False,
          "oracle": {"type": "error-leak", "signal": "db error"}}


def test_lookup_canonicalizes_and_matches():
    fp = {"server": {"tech": ["sqlite3"]}}
    hits = tk.lookup("sqli (union-based)", fp, kb=[_SQLI])
    assert [h["id"] for h in hits] == ["s"]
    assert tk.lookup("", fp, kb=[_SQLI]) == []


def test_lookup_surface_matches_lead():
    fp = {}
    lead_hit = {"url": "https://x/rest/user/login"}
    lead_miss = {"url": "https://x/rest/products/search"}
    assert tk.lookup("sqli", fp, lead=lead_hit, kb=[_SQLI])
    # surface=[login] does not appear in the search lead and backend empty in fp
    assert tk.lookup("sqli", fp, lead=lead_miss, kb=[_SQLI]) == []


def test_lookup_ranks_impact_first():
    fp = {"server": {"tech": ["sqlite"]}}
    lead = {"url": "https://x/login"}
    hits = tk.lookup("sqli", fp, lead=lead, kb=[_SQLI2, _SQLI])
    assert hits[0]["id"] == "s"   # impact_class entry ranks first


def test_render_block_contains_oracle_and_injection():
    block = tk.render_technique_block([_SQLI])
    assert "json-body" in block and "logged in" in block
    assert tk.render_technique_block([]) == ""


# ---- Task 3: seed_payloads (forge-shaped) ----

from amaterasu.agent.payload_forge import _ORACLE_TYPES as _FORGE_ORACLE_TYPES  # noqa: E402


def test_seed_payloads_forge_shaped():
    scen = tk.seed_payloads("sqli", {"server": {"tech": ["sqlite"]}},
                            lead={"url": "https://x/rest/user/login"})
    assert scen, "expected >=1 seeded scenario for a KB-covered class"
    for s in scen:
        assert str(s["oracle"]["expect"]).strip()
        assert s["oracle"]["type"] in _FORGE_ORACLE_TYPES
        assert isinstance(s["kb_oracle"], dict) and s["kb_oracle"].get("type")
        assert isinstance(s["payload"], str) and s["payload"].strip()


def test_seed_payloads_unknown_class_empty():
    assert tk.seed_payloads("totally-unknown-class", {}) == []
    assert tk.seed_payloads("", {}) == []


# ---- Task 5: recommend_tools (EXPOSED-filtered) ----

from amaterasu.agent.tool_playbook import VULN_CLASS_TOOLS  # noqa: E402

_HUMAN_OR_UNREACHABLE = {"fuxploider", "multipart-mutator", "h1-race", "x8",
                         "wpscan", "chrome"}


def _exposed_names():
    from amaterasu.agent.mcp import arsenal_mcp_server as a
    return set(a.EXPOSED)


def test_recommend_only_exposed():
    exposed = _exposed_names()
    for cls in VULN_CLASS_TOOLS:
        recs = tk.recommend_tools(cls)
        assert set(recs) <= exposed
        assert not (set(recs) & _HUMAN_OR_UNREACHABLE)


def test_recommend_blank_and_editorialized():
    assert tk.recommend_tools("") == []
    assert tk.recommend_tools("sqli (union-based)") == ["sqlmap"]
