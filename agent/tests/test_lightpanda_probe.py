from amaterasu.agent.lightpanda_probe import spa_detector, endpoint_liveness_batch


class _FakeBackend:
    """Minimal BrowserBackend stub. `dom_by_url` maps a navigated URL to the DOM
    text snapshot_dom() should return after that navigate() call; `evaluate_fn`
    (if given) answers evaluate() calls. Records calls for assertions."""

    def __init__(self, dom_by_url=None, evaluate_fn=None, fail_urls=None):
        self.dom_by_url = dom_by_url or {}
        self.evaluate_fn = evaluate_fn or (lambda script: False)
        self.fail_urls = set(fail_urls or [])
        self.navigated = []
        self.closed = False
        self._current = None

    def navigate(self, url):
        if url in self.fail_urls:
            raise RuntimeError(f"navigation failed: {url}")
        self.navigated.append(url)
        self._current = url

    def snapshot_dom(self):
        return self.dom_by_url.get(self._current, "")

    def evaluate(self, script):
        return self.evaluate_fn(script)

    def current_url(self):
        return self._current or ""

    def click(self, uid):
        raise NotImplementedError

    def set_cookies(self, cookies, domain):
        return 0

    def observe_network(self, since=None):
        return []

    def get_request(self, ref):
        return {}

    def close(self):
        self.closed = True


def _factory_for(backend):
    calls = {"n": 0}

    def factory():
        calls["n"] += 1
        return backend

    factory.calls = calls
    return factory


# --- spa_detector ---------------------------------------------------------

def test_spa_detector_detects_known_framework_global():
    backend = _FakeBackend(
        dom_by_url={"https://h.test": "My App\nLoading..."},
        evaluate_fn=lambda script: "__NEXT_DATA__" in script,
    )
    out = spa_detector("h.test", backend_factory=_factory_for(backend))
    assert out == {"is_spa": True, "title": "My App", "framework_hint": "next.js"}
    assert backend.navigated == ["https://h.test"]
    assert backend.closed is True   # quota accounting must fire


def test_spa_detector_detects_root_div_without_naming_framework():
    backend = _FakeBackend(
        dom_by_url={"https://h.test": "Untitled\n"},
        evaluate_fn=lambda script: "querySelector('#root')" in script,
    )
    out = spa_detector("h.test", backend_factory=_factory_for(backend))
    assert out["is_spa"] is True
    assert out["framework_hint"] is None
    assert out["title"] == "Untitled"


def test_spa_detector_not_spa_when_no_markers_match():
    backend = _FakeBackend(dom_by_url={"https://h.test": "Plain Page\nhello"})
    out = spa_detector("h.test", backend_factory=_factory_for(backend))
    assert out == {"is_spa": False, "title": "Plain Page", "framework_hint": None}
    assert backend.closed is True


def test_spa_detector_degrades_safely_on_navigate_failure():
    backend = _FakeBackend(fail_urls={"https://h.test"})
    out = spa_detector("h.test", backend_factory=_factory_for(backend))
    assert out == {"is_spa": False, "title": "", "framework_hint": None}
    assert backend.closed is True   # still closed even though navigate raised


def test_spa_detector_degrades_safely_when_backend_factory_fails():
    def factory():
        raise RuntimeError("no quota")

    out = spa_detector("h.test", backend_factory=factory)
    assert out == {"is_spa": False, "title": "", "framework_hint": None}


def test_spa_detector_never_constructs_lightpanda_backend_directly():
    # Must go through the injected factory only — never reach past it.
    backend = _FakeBackend(dom_by_url={"https://h.test": "Title\n"})
    factory = _factory_for(backend)
    spa_detector("h.test", backend_factory=factory)
    assert factory.calls["n"] == 1


# --- endpoint_liveness_batch ----------------------------------------------

def test_endpoint_liveness_batch_shared_session_one_open_one_close():
    backend = _FakeBackend(dom_by_url={
        "https://h.test/a": "A Title\n" + ("x" * 100),
        "https://h.test/b": "B Title\n" + ("y" * 100),
    })
    factory = _factory_for(backend)
    out = endpoint_liveness_batch(
        ["https://h.test/a", "https://h.test/b"], backend_factory=factory)
    assert factory.calls["n"] == 1          # ONE shared session, not one per URL
    assert backend.navigated == ["https://h.test/a", "https://h.test/b"]
    assert backend.closed is True
    assert out == [
        {"url": "https://h.test/a", "js_rendered": True, "rendered_title": "A Title"},
        {"url": "https://h.test/b", "js_rendered": True, "rendered_title": "B Title"},
    ]


def test_endpoint_liveness_batch_short_body_is_not_js_rendered():
    backend = _FakeBackend(dom_by_url={"https://h.test/a": "Shell\n"})
    out = endpoint_liveness_batch(["https://h.test/a"], backend_factory=_factory_for(backend))
    assert out == [{"url": "https://h.test/a", "js_rendered": False, "rendered_title": "Shell"}]


def test_endpoint_liveness_batch_caps_at_cap_argument():
    urls = [f"https://h.test/{i}" for i in range(20)]
    backend = _FakeBackend(dom_by_url={u: "T\n" + "z" * 100 for u in urls})
    out = endpoint_liveness_batch(urls, backend_factory=_factory_for(backend), cap=3)
    assert len(out) == 3
    assert [r["url"] for r in out] == urls[:3]
    assert backend.navigated == urls[:3]


def test_endpoint_liveness_batch_default_cap_is_eight():
    urls = [f"https://h.test/{i}" for i in range(20)]
    backend = _FakeBackend(dom_by_url={u: "T\n" + "z" * 100 for u in urls})
    out = endpoint_liveness_batch(urls, backend_factory=_factory_for(backend))
    assert len(out) == 8


def test_endpoint_liveness_batch_one_url_failure_does_not_abort_batch():
    backend = _FakeBackend(
        dom_by_url={"https://h.test/a": "A\n" + "z" * 100,
                    "https://h.test/c": "C\n" + "z" * 100},
        fail_urls={"https://h.test/b"},
    )
    out = endpoint_liveness_batch(
        ["https://h.test/a", "https://h.test/b", "https://h.test/c"],
        backend_factory=_factory_for(backend))
    assert [r["url"] for r in out] == ["https://h.test/a", "https://h.test/b", "https://h.test/c"]
    assert out[1] == {"url": "https://h.test/b", "js_rendered": False, "rendered_title": ""}
    assert out[0]["js_rendered"] is True and out[2]["js_rendered"] is True
    assert backend.closed is True   # batch still closes cleanly after a mid-batch failure


def test_endpoint_liveness_batch_backend_open_failure_returns_empty_list():
    def factory():
        raise RuntimeError("no quota")

    out = endpoint_liveness_batch(["https://h.test/a"], backend_factory=factory)
    assert out == []


def test_endpoint_liveness_batch_empty_urls_returns_empty_list_without_opening_backend():
    factory = _factory_for(_FakeBackend())
    out = endpoint_liveness_batch([], backend_factory=factory)
    assert out == []
    assert factory.calls["n"] == 0
