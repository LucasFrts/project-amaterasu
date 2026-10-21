from amaterasu.agent import credentials as C


def _store():
    return {"users": [
        {"label": "A", "username": "userA", "password": "pw1", "note": "main"},
        {"label": "B", "username": "userB", "password": "pw2", "note": "alt"},
    ]}


def test_load_missing_returns_empty(tmp_path):
    assert C.load(tmp_path / "t.com") == {"users": []}


def test_save_load_roundtrip(tmp_path):
    d = tmp_path / "t.com"
    p = C.save(d, _store())
    assert p == d / "credentials.json"
    assert C.load(d)["users"][0]["username"] == "userA"


def test_normalize_coerces_shape():
    n = C.normalize({"users": [{"username": "u", "password": "p", "extra": "x"}]})
    u = n["users"][0]
    assert set(u.keys()) == {"label", "username", "password", "note"}
    assert u["label"] == "" and u["note"] == ""
    assert C.normalize({}) == {"users": []}
    assert C.normalize({"users": None}) == {"users": []}


def test_validate_rules():
    assert C.validate(_store()) == []
    one = {"users": [_store()["users"][0]]}
    assert any("2" in m for m in C.validate(one))            # <2 users
    nopw = {"users": [{"username": "u", "password": ""},
                      {"username": "v", "password": "p"}]}
    assert C.validate(nopw)                                   # empty password flagged


def test_pick_by_label():
    s = _store()
    assert C.pick(s, "B")["username"] == "userB"


def test_pick_no_label_returns_first():
    assert C.pick(_store())["username"] == "userA"


def test_pick_unknown_label_falls_back_to_first():
    assert C.pick(_store(), "nope")["username"] == "userA"


def test_pick_empty_store_returns_none():
    assert C.pick({"users": []}) is None
