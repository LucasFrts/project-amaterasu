from fastapi.testclient import TestClient

from amaterasu.dashboard.backend.main import create_app


def _client(tmp_path):
    return TestClient(create_app(targets_dir=tmp_path))


def _valid():
    return {"users": [
        {"label": "A", "username": "userA", "password": "pw1", "note": ""},
        {"label": "B", "username": "userB", "password": "pw2", "note": ""},
    ]}


def test_get_empty_when_none(tmp_path):
    (tmp_path / "t.com").mkdir()
    r = _client(tmp_path).get("/api/targets/t.com/credentials")
    assert r.status_code == 200
    assert r.json() == {"users": []}


def test_put_then_get_roundtrip(tmp_path):
    (tmp_path / "t.com").mkdir()
    c = _client(tmp_path)
    r = c.put("/api/targets/t.com/credentials", json=_valid())
    assert r.status_code == 200
    assert r.json()["users"][0]["username"] == "userA"
    assert c.get("/api/targets/t.com/credentials").json()["users"][1]["username"] == "userB"


def test_put_rejects_fewer_than_two_users(tmp_path):
    (tmp_path / "t.com").mkdir()
    body = {"users": [_valid()["users"][0]]}
    r = _client(tmp_path).put("/api/targets/t.com/credentials", json=body)
    assert r.status_code == 400


def test_path_traversal_blocked(tmp_path):
    r = _client(tmp_path).get("/api/targets/..%2f..%2fetc/credentials")
    assert r.status_code in (403, 404)
