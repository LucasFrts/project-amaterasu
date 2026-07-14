from amaterasu.agent.orchestrator import _merge_feeder_suspected


class _Prov:
    def complete(self, *a, **k):
        return '```json\n[{"vuln_class":"deserialization","confidence":0.4}]\n```'


def _rag(text, k=6):
    class H:
        vuln_class = ["deserialization"]; ref = "CVE-x"; title = "t"; source = "bbd"
    return [H()]


def test_merge_feeder_adds_new_class():
    base = [{"vuln_class": "xss", "signal": "", "confidence": 0.7, "evidence": ""}]
    out = _merge_feeder_suspected(
        base, host="h", fingerprint={"tech": ["react"]}, endpoints=[],
        provider=_Prov(), rag_query_fn=_rag, cache={})
    classes = {s["vuln_class"] for s in out}
    assert "xss" in classes and "deserialization" in classes


def test_merge_feeder_mock_is_noop():
    base = [{"vuln_class": "xss", "signal": "", "confidence": 0.7, "evidence": ""}]
    out = _merge_feeder_suspected(
        base, host="h", fingerprint={}, endpoints=[],
        provider=None, rag_query_fn=_rag, cache={})
    assert out == base
