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


def test_get_evidence_serves_file(tmp_path):
    apex_dir = tmp_path / "snapchat.com" / "evidence"
    apex_dir.mkdir(parents=True)
    (apex_dir / "tool_0.txt").write_text("# tool: subfinder\nhello\n")
    client = TestClient(_build_app(tmp_path))
    resp = client.get("/api/targets/snapchat.com/evidence/evidence/tool_0.txt")
    assert resp.status_code == 200
    assert "# tool: subfinder" in resp.text


def test_get_evidence_404_when_missing(tmp_path):
    (tmp_path / "snapchat.com").mkdir()
    client = TestClient(_build_app(tmp_path))
    resp = client.get("/api/targets/snapchat.com/evidence/evidence/nope.txt")
    assert resp.status_code == 404


def test_get_evidence_blocks_path_traversal(tmp_path):
    (tmp_path / "snapchat.com").mkdir()
    (tmp_path / "secret.txt").write_text("TOP SECRET")
    client = TestClient(_build_app(tmp_path))
    resp = client.get("/api/targets/snapchat.com/evidence/../../secret.txt")
    assert resp.status_code in (403, 404)
    assert "TOP SECRET" not in resp.text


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


def test_websocket_streams_new_events(tmp_path):
    from .test_reader import _make_apex
    apex_dir = _make_apex(tmp_path, "snapchat.com")
    events_path = apex_dir / "events.jsonl"
    events_path.write_text("")

    app = _build_app(tmp_path)
    client = TestClient(app)

    with client.websocket_connect("/api/targets/snapchat.com/stream") as ws:
        with events_path.open("a") as f:
            f.write('{"ts": "2026-06-18T10:00:00Z", "host": null, "phase": "hunt", "type": "decision", "detail": {}}\n')
        msg = ws.receive_json()
        assert msg["type"] == "decision"


def test_websocket_survives_partial_line_write(tmp_path):
    """A reader poll can land mid-append from the orchestrator process: the
    chunk read ends without a trailing newline. The stream must not crash or
    disconnect, and once the line is completed on a later write, the full
    event must still be delivered (not silently dropped)."""
    from .test_reader import _make_apex
    apex_dir = _make_apex(tmp_path, "snapchat.com")
    events_path = apex_dir / "events.jsonl"
    events_path.write_text("")

    app = _build_app(tmp_path)
    client = TestClient(app)

    partial = '{"ts": "2026-06-18T10:00:00Z", "host": null, "phase": "hunt"'
    rest = ', "type": "decision", "detail": {}}\n'

    with client.websocket_connect("/api/targets/snapchat.com/stream") as ws:
        # Simulate a write caught mid-append: no trailing newline yet.
        with events_path.open("a") as f:
            f.write(partial)

        # Give the poll loop a beat to read the partial chunk without
        # raising/disconnecting.
        import time
        time.sleep(1.2)

        # Now complete the line.
        with events_path.open("a") as f:
            f.write(rest)

        msg = ws.receive_json()
        assert msg["type"] == "decision"


def test_graph_route(tmp_path):
    from .test_reader import _make_apex
    apex_dir = _make_apex(tmp_path, "snapchat.com")
    (apex_dir / "events.jsonl").write_text(
        '{"id":"e0","parent":null,"ts":"t","host":"a.t.com","phase":"hunt","type":"finding","detail":{}}\n')
    app = _build_app(tmp_path)
    client = TestClient(app)
    r = client.get("/api/targets/snapchat.com/graph")
    assert r.status_code == 200
    body = r.json()
    assert "nodes" in body and "edges" in body
    assert {n["id"] for n in body["nodes"]} >= {"target:snapchat.com", "host:a.t.com", "e0"}


def test_graph_route_404_when_missing(tmp_path):
    app = _build_app(tmp_path)
    client = TestClient(app)
    assert client.get("/api/targets/nope/graph").status_code == 404


def test_post_directive(tmp_path):
    (tmp_path / "x").mkdir(exist_ok=True)
    (tmp_path / "x" / "state.json").write_text('{"name":"x","subdomains":[]}')
    app = _build_app(tmp_path)
    client = TestClient(app)
    r = client.post("/api/targets/x/directives", json={"seed_host": "api.x", "vuln_class": "ssti"})
    assert r.status_code == 200 and r.json()["status"] == "pending"
    bad = client.post("/api/targets/x/directives", json={"hint": "no host"})
    assert bad.status_code == 400


def test_post_directive_404_missing_apex(tmp_path):
    app = _build_app(tmp_path)
    client = TestClient(app)
    r = client.post("/api/targets/nope/directives", json={"seed_host": "a.x"})
    assert r.status_code == 404


def test_get_consults_returns_pairs(tmp_path):
    apex_dir = tmp_path / "t.com"
    apex_dir.mkdir()
    (apex_dir / "state.json").write_text(json.dumps({"name": "t.com", "subdomains": []}))
    (apex_dir / "consults.jsonl").write_text("\n".join(json.dumps(l) for l in [
        {"consult_id": "t.com-0", "ts": "2026-07-07T00:00:00Z", "host": "t.com",
         "deepseek": {"advice": {"assessment": "ds"}}, "fable": {"status": "pending"}},
        {"consult_id": "t.com-0", "kind": "fable_update",
         "fable": {"advice": {"assessment": "fb"}, "status": "ok"}},
    ]) + "\n")
    client = TestClient(_build_app(tmp_path))
    res = client.get("/api/targets/t.com/consults")
    assert res.status_code == 200
    data = res.json()
    assert len(data) == 1
    assert data[0]["fable"]["advice"]["assessment"] == "fb"


def test_get_consults_empty_when_absent(tmp_path):
    apex_dir = tmp_path / "t.com"
    apex_dir.mkdir()
    (apex_dir / "state.json").write_text(json.dumps({"name": "t.com", "subdomains": []}))
    client = TestClient(_build_app(tmp_path))
    res = client.get("/api/targets/t.com/consults")
    assert res.status_code == 200
    assert res.json() == []


def test_get_copilot_returns_snapshot(tmp_path):
    apex_dir = tmp_path / "t.com"
    apex_dir.mkdir()
    (apex_dir / "state.json").write_text(json.dumps({"name": "t.com", "subdomains": []}))
    (apex_dir / "copilot.json").write_text(json.dumps(
        {"surface": [{"url": "https://t.com/x", "in_scope": True}],
         "cards": [{"vuln_class": "idor", "url": "https://t.com/x"}], "ts": "T"}))
    client = TestClient(_build_app(tmp_path))
    res = client.get("/api/targets/t.com/copilot")
    assert res.status_code == 200
    data = res.json()
    assert data["cards"][0]["vuln_class"] == "idor"


def test_get_copilot_empty_when_absent(tmp_path):
    apex_dir = tmp_path / "t.com"
    apex_dir.mkdir()
    (apex_dir / "state.json").write_text(json.dumps({"name": "t.com", "subdomains": []}))
    client = TestClient(_build_app(tmp_path))
    res = client.get("/api/targets/t.com/copilot")
    assert res.status_code == 200
    assert res.json() == {"surface": [], "cards": []}
