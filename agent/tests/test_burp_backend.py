from amaterasu.agent.browser_backend import BurpBackend


def test_observe_network_delegates_to_history_fn():
    rows = [{"reqid": 1, "method": "GET", "url": "https://h.test/a", "status": 200}]
    b = BurpBackend(history_fn=lambda: rows, detail_fn=lambda ref: {})
    assert b.observe_network() == rows


def test_observe_network_none_is_empty():
    b = BurpBackend(history_fn=lambda: None, detail_fn=lambda ref: {})
    assert b.observe_network() == []


def test_get_request_delegates_to_detail_fn():
    b = BurpBackend(history_fn=lambda: [],
                    detail_fn=lambda ref: {"url": "https://h.test/a", "headers": {"Cookie": "x=1"}})
    d = b.get_request(1)
    assert d["url"] == "https://h.test/a" and d["headers"]["Cookie"] == "x=1"


def test_get_request_none_is_empty_shape():
    b = BurpBackend(history_fn=lambda: [], detail_fn=lambda ref: None)
    assert b.get_request(9) == {"url": "", "headers": {}}


def test_burp_backend_has_no_driving_methods():
    # Burp is a traffic SOURCE, not a driver — it must not expose navigate/click/evaluate.
    b = BurpBackend(history_fn=lambda: [], detail_fn=lambda ref: {})
    assert not hasattr(b, "navigate") and not hasattr(b, "click") and not hasattr(b, "evaluate")
