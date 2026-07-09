from amaterasu.agent.memory.writer import MemoryWriter, record_for_event


class _CollectStore:
    def __init__(self):
        self.records = []
    def add(self, recs):
        self.records.extend(recs)


def _evt(type, detail, *, host="app.x.com", eid="e1"):
    return {"id": eid, "ts": "2026-07-09T00:00:00Z", "host": host,
            "phase": "hunt", "type": type, "detail": detail}


def test_consult_event_becomes_record():
    r = record_for_event(_evt("consult",
                              {"reason": "blocked", "advice_summary": "try X",
                               "leads": ["idor"]}))
    assert r is not None
    assert r.kind == "consult" and r.host == "app.x.com"
    assert "try X" in r.text


def test_heartbeat_is_skipped():
    assert record_for_event(_evt("heartbeat", {})) is None
    assert record_for_event(_evt("llm_call", {"cost_usd": 0.01})) is None


def test_unknown_kind_falls_back_not_crash():
    # a novel SP4 event kind we never special-cased still lands as memory
    r = record_for_event(_evt("copilot_surface", {"note": "new endpoint /admin"}))
    assert r is not None
    assert r.kind == "copilot_surface"


def test_ingest_events_writes_and_counts():
    store = _CollectStore()
    n = MemoryWriter(store).ingest_events([
        _evt("consult", {"reason": "blocked", "advice_summary": "a"}),
        _evt("heartbeat", {}),
    ])
    assert n == 1 and len(store.records) == 1


def test_non_dict_detail_does_not_crash():
    # String detail should not crash
    r = record_for_event(_evt("consult", "oops"))
    assert r is not None
    assert r.kind == "consult"

    # List detail should not crash
    r = record_for_event(_evt("consult", ["x"]))
    assert r is not None
    assert r.kind == "consult"


def test_ingest_event_single_path():
    store = _CollectStore()
    writer = MemoryWriter(store)

    # Consult event should return True and add 1 record
    result = writer.ingest_event(_evt("consult", {"reason": "test"}))
    assert result is True
    assert len(store.records) == 1

    # Heartbeat should return False and not add record
    result = writer.ingest_event(_evt("heartbeat", {}))
    assert result is False
    assert len(store.records) == 1


def test_ingest_path_missing_file_is_zero(tmp_path):
    store = _CollectStore()
    writer = MemoryWriter(store)

    # Missing file should return 0
    missing_path = tmp_path / "nope.jsonl"
    result = writer.ingest_path(missing_path)
    assert result == 0
