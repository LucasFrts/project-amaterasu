"""Task 8 — technique-kb YAML corpus feeds RAG as tagged chunks."""
import textwrap

from amaterasu.rag import ingest


def test_technique_kb_chunks(tmp_path):
    p = tmp_path / "sqli" / "e.yml"
    p.parent.mkdir(parents=True)
    p.write_text(textwrap.dedent("""
        id: sqli-e
        vuln_class: sqli
        title: tautology login bypass
        injection_points: [{in: json-body, field: email}]
        payloads: ["' OR 1=1--"]
        oracle: {type: auth-state-change, signal: logged in without creds}
    """))
    chunks = ingest.technique_kb_chunks(tmp_path)
    assert chunks, "expected >=1 chunk from a technique-kb entry"
    c = chunks[0]
    assert c.source == "technique-kb"
    assert "sqli" in c.vuln_class
    assert c.doc_id == "sqli-e"
    assert "tautology" in c.title
    assert "' OR 1=1--" in c.text and "auth-state-change" in c.text
