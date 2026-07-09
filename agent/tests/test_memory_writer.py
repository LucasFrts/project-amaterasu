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
