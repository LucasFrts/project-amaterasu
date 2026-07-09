import json

from amaterasu.agent.memory.drain import EventDrain


class _CollectWriter:
    def __init__(self):
        self.seen = []
    def ingest_events(self, events):
        self.seen.extend(events)
        return len(events)


def _write_events(path, rows):
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")


def test_drain_ingests_only_new_events(tmp_path):
    p = tmp_path / "events.jsonl"
    _write_events(p, [{"id": "e0", "type": "consult", "detail": {"reason": "x"}}])
    w = _CollectWriter()
    d = EventDrain(w, p)
    assert d.drain() == 1
    # append one more; only the new one is ingested on the next drain
    _write_events(p, [{"id": "e0", "type": "consult", "detail": {"reason": "x"}},
                      {"id": "e1", "type": "hunt_verdict", "detail": {"outcome": "killed"}}])
    assert d.drain() == 1
    assert [e["id"] for e in w.seen] == ["e0", "e1"]


def test_drain_none_writer_is_zero(tmp_path):
    p = tmp_path / "events.jsonl"
    _write_events(p, [{"id": "e0", "type": "consult", "detail": {}}])
    assert EventDrain(None, p).drain() == 0


def test_drain_missing_file_is_zero(tmp_path):
    assert EventDrain(_CollectWriter(), tmp_path / "nope.jsonl").drain() == 0
