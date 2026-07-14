from amaterasu.agent.vector_feeder import propose_classes


class _FakeProvider:
    def __init__(self, reply): self.reply = reply; self.calls = 0
    def complete(self, prompt, **kw):
        self.calls += 1
        return self.reply


def _fake_rag(text, k=6):
    class H:  # minimal Hit-like
        vuln_class = ["deserialization", "rce"]
        ref = "CVE-2025-55182"; title = "React2Shell"; source = "bbd"
    return [H()]


def test_proposes_new_class_with_kb_evidence():
    prov = _FakeProvider('```json\n[{"vuln_class":"deserialization","confidence":0.4}]\n```')
    out = propose_classes("h", {"tech": ["react"]}, [{"path": "/api/x", "method": "POST"}],
                          provider=prov, rag_query_fn=_fake_rag, existing_classes={"xss"})
    assert any(s["vuln_class"] == "deserialization" for s in out)
    assert all(s.get("evidence") for s in out)   # KB ref attached
    assert prov.calls == 1                         # bounded: one call


def test_skips_classes_already_suspected():
    prov = _FakeProvider('```json\n[{"vuln_class":"xss","confidence":0.9}]\n```')
    out = propose_classes("h", {}, [], provider=prov, rag_query_fn=_fake_rag,
                          existing_classes={"xss"})
    assert all(s["vuln_class"] != "xss" for s in out)


def test_none_provider_returns_empty_and_makes_no_calls():
    out = propose_classes("h", {}, [], provider=None, rag_query_fn=_fake_rag,
                          existing_classes=set())
    assert out == []
