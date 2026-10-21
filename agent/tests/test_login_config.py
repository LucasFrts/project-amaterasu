from amaterasu.agent import login_config as LC


def test_load_missing_returns_none(tmp_path):
    assert LC.load(tmp_path / "t.com") is None


def test_save_load_roundtrip(tmp_path):
    d = tmp_path / "t.com"
    p = LC.save(d, {"login_url": "https://t.com/login"})
    assert p == d / "login.json"
    loaded = LC.load(d)
    assert loaded["login_url"] == "https://t.com/login"
    assert loaded["user_selector"] == ""   # normalized default


def test_normalize_fills_defaults_and_drops_unknown_keys():
    n = LC.normalize({"login_url": "https://x/login", "bogus": "y"})
    assert set(n.keys()) == {"login_url", "user_selector", "pass_selector",
                              "submit_selector", "credential_label",
                              "live_marker", "probe_url", "opener_selector"}
    assert n["login_url"] == "https://x/login"


def test_normalize_includes_opener_selector_key():
    assert LC.normalize({"opener_selector": "#login-btn"})["opener_selector"] == "#login-btn"


def test_normalize_defaults_opener_selector_to_empty_string():
    assert LC.normalize({})["opener_selector"] == ""


def test_load_round_trips_opener_selector(tmp_path):
    d = tmp_path / "t.com"
    LC.save(d, {"opener_selector": "#x"})
    assert LC.load(d)["opener_selector"] == "#x"
