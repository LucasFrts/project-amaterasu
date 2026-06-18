import json

from fastapi.testclient import TestClient


def _build_app(targets_dir):
    from amaterasu.dashboard.backend.main import create_app
    return create_app(targets_dir=targets_dir)


def test_get_targets_empty(tmp_path):
    app = _build_app(tmp_path)
    client = TestClient(app)
    resp = client.get("/api/targets")
    assert resp.status_code == 200
    assert resp.json() == []


def test_get_target_404_when_missing(tmp_path):
    app = _build_app(tmp_path)
    client = TestClient(app)
    resp = client.get("/api/targets/nope")
    assert resp.status_code == 404


def test_get_target_and_events_roundtrip(tmp_path):
    from .test_reader import _make_apex
    apex_dir = _make_apex(tmp_path, "snapchat.com")
    (apex_dir / "events.jsonl").write_text(
        '{"ts": "2026-06-18T10:00:00Z", "host": null, "phase": "recon", "type": "session_start", "detail": {}}\n')

    app = _build_app(tmp_path)
    client = TestClient(app)

    resp = client.get("/api/targets/snapchat.com")
    assert resp.status_code == 200
    assert resp.json()["name"] == "snapchat.com"

    resp = client.get("/api/targets/snapchat.com/events")
    assert resp.status_code == 200
    events = resp.json()
    assert len(events) == 1
    assert events[0]["type"] == "session_start"
