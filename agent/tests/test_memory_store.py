from amaterasu.agent.memory.record import MemoryRecord
from amaterasu.agent.memory.store import MemoryStore


class FakeEmbedder:
    """Deterministic 3-dim vectors keyed on a substring, so nearest-neighbour is
    predictable without the real model."""
    def encode(self, texts):
        out = []
        for t in texts:
            t = t.lower()
            out.append([1.0 if "idor" in t else 0.0,
                        1.0 if "ssrf" in t else 0.0,
                        1.0 if "xss" in t else 0.0])
        return out


def _store(tmp_path):
    return MemoryStore(tmp_path / "chroma", "run_memory",
                       embedder=FakeEmbedder())


def _rec(vuln_class, claim, text, ts="2026-07-09T00:00:00Z"):
    return MemoryRecord(host="app.x.com", vuln_class=vuln_class, kind="probe",
                        claim=claim, text=text, ts=ts)


def test_add_then_search_returns_nearest(tmp_path):
    s = _store(tmp_path)
    s.add([_rec("idor", "id not checked", "idor on id param"),
           _rec("ssrf", "url fetch", "ssrf via url param")])
    hits = s.search("idor lead", k=1)
    assert len(hits) == 1
    assert hits[0]["vuln_class"] == "idor"


def test_same_fingerprint_dedups(tmp_path):
    s = _store(tmp_path)
    s.add([_rec("idor", "id not checked", "first observation")])
    s.add([_rec("idor", "id not checked", "second observation", ts="later")])
    assert s.count() == 1   # same host|class|claim → upsert, not a second row


def test_within_batch_duplicate_fingerprints_do_not_drop_batch(tmp_path):
    # chromadb.upsert rejects a batch that repeats the same id (even though it
    # tolerates ids already in the collection). intel_records can emit the same
    # RAG passage twice in one call → identical fingerprints. The batch must be
    # deduped in-place, not lost wholesale.
    s = _store(tmp_path)
    s.add([_rec("idor", "id not checked", "idor lead A"),
           _rec("idor", "id not checked", "idor lead B"),   # same host|class|claim
           _rec("ssrf", "url fetch", "ssrf via url param")])
    assert s.count() == 2               # dup collapsed to 1, ssrf kept
    assert s.search("idor lead", k=1)[0]["vuln_class"] == "idor"


def test_missing_store_is_empty_not_crash(tmp_path):
    s = _store(tmp_path)
    assert s.search("anything", k=5) == []
    assert s.count() == 0
