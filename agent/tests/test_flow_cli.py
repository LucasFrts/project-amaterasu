from amaterasu.agent import flow as flow_mod


class _Backend:
    def __init__(self, rows): self.rows = rows
    def observe_network(self, since=None): return list(self.rows)
    def get_request(self, ref): return {"headers": {}, "body": None, "resp_body": ""}


def _rows(n, host="shop.test"):
    return [{"reqid": str(i), "method": "GET", "url": f"https://{host}/step{i}",
             "status": 200} for i in range(n)]


class _Chrome:
    def __init__(self): self.argv = None; self.killed = False
    def __call__(self, argv): self.argv = argv; return self
    def kill(self): self.killed = True
    def wait(self, timeout=None): return 0


def test_record_persists_an_ordered_flow(tmp_path):
    chrome = _Chrome()
    out = flow_mod.record(
        "shop.test", apex_dir=tmp_path, task="buy a thing", name="checkout",
        flow_type="checkout", in_patterns=["*.shop.test", "shop.test"],
        out_patterns=[], chrome_fn=chrome,
        backend_fn=lambda port: _Backend(_rows(3)),
        driver_fn=lambda task, cdp_port: {"status": "completed", "steps": 3,
                                          "cost_usd": 0.02, "why": "done"})
    assert out["status"] == "completed"
    loaded = flow_mod.flow_recorder.load_flow(tmp_path, "checkout")
    assert [s["seq"] for s in loaded["steps"]] == [0, 1, 2]
    assert loaded["task"] == "buy a thing"


def test_chrome_is_launched_with_the_cdp_port_the_driver_gets(tmp_path):
    seen = {}
    chrome = _Chrome()
    flow_mod.record(
        "shop.test", apex_dir=tmp_path, task="t", name="f", flow_type=None,
        in_patterns=["shop.test"], out_patterns=[], chrome_fn=chrome,
        backend_fn=lambda port: seen.setdefault("backend_port", port) or _Backend([]),
        driver_fn=lambda task, cdp_port: seen.setdefault("driver_port", cdp_port) or
        {"status": "completed", "steps": 0, "cost_usd": 0.0, "why": ""})
    argv_joined = " ".join(chrome.argv)
    assert str(seen["driver_port"]) in argv_joined
    assert seen["driver_port"] == seen["backend_port"]


def test_a_stalled_driver_still_persists_what_was_recorded(tmp_path):
    """Operator takeover depends on this: the driver giving up must never cost the
    steps already captured."""
    out = flow_mod.record(
        "shop.test", apex_dir=tmp_path, task="t", name="partial", flow_type=None,
        in_patterns=["shop.test"], out_patterns=[], chrome_fn=_Chrome(),
        backend_fn=lambda port: _Backend(_rows(2)),
        driver_fn=lambda task, cdp_port: {"status": "stalled", "steps": 2,
                                          "cost_usd": 0.01, "why": "captcha wall"})
    assert out["status"] == "stalled"
    loaded = flow_mod.flow_recorder.load_flow(tmp_path, "partial")
    assert len(loaded["steps"]) == 2


def test_an_unavailable_driver_still_records(tmp_path):
    """If browser-use cannot start at all, the Chrome and the recorder still stand —
    the operator drives by hand and the flow is captured anyway."""
    out = flow_mod.record(
        "shop.test", apex_dir=tmp_path, task="t", name="manual", flow_type=None,
        in_patterns=["shop.test"], out_patterns=[], chrome_fn=_Chrome(),
        backend_fn=lambda port: _Backend(_rows(4)),
        driver_fn=lambda task, cdp_port: {"status": "unavailable", "steps": 0,
                                          "cost_usd": 0.0, "why": "venv missing"})
    assert out["status"] == "unavailable"
    assert len(flow_mod.flow_recorder.load_flow(tmp_path, "manual")["steps"]) == 4


def test_out_of_scope_steps_are_recorded_but_tagged(tmp_path):
    rows = _rows(1) + [{"reqid": "9", "method": "GET",
                        "url": "https://tracker.evil/beacon", "status": 200}]
    flow_mod.record(
        "shop.test", apex_dir=tmp_path, task="t", name="mixed", flow_type=None,
        in_patterns=["shop.test"], out_patterns=[], chrome_fn=_Chrome(),
        backend_fn=lambda port: _Backend(rows),
        driver_fn=lambda task, cdp_port: {"status": "completed", "steps": 2,
                                          "cost_usd": 0.0, "why": ""})
    steps = flow_mod.flow_recorder.load_flow(tmp_path, "mixed")["steps"]
    assert [s["in_scope"] for s in steps] == [True, False]


def test_chrome_is_always_shut_down_even_when_the_driver_raises(tmp_path):
    chrome = _Chrome()
    def boom(task, cdp_port):
        raise RuntimeError("driver exploded")
    flow_mod.record(
        "shop.test", apex_dir=tmp_path, task="t", name="crash", flow_type=None,
        in_patterns=["shop.test"], out_patterns=[], chrome_fn=chrome,
        backend_fn=lambda port: _Backend(_rows(1)),
        driver_fn=boom)
    assert chrome.killed is True, "a leaked Chrome keeps re-exploiting the target"


def test_chrome_is_killed_when_the_backend_cannot_attach(tmp_path):
    """CDPBackend can fail to attach if Chrome has not opened its port yet. The
    spawn must already be inside the guarded region, or the Chrome outlives the run
    and keeps hitting the target."""
    chrome = _Chrome()
    def boom(port):
        raise RuntimeError("cdp not up yet")
    flow_mod.record(
        "shop.test", apex_dir=tmp_path, task="t", name="noattach", flow_type=None,
        in_patterns=["shop.test"], out_patterns=[], chrome_fn=chrome,
        backend_fn=boom,
        driver_fn=lambda task, cdp_port: {"status": "completed", "steps": 0,
                                          "cost_usd": 0.0, "why": ""})
    assert chrome.killed is True, "Chrome leaked when the backend failed to attach"


def test_chrome_is_killed_even_when_persisting_fails(tmp_path, monkeypatch):
    chrome = _Chrome()
    monkeypatch.setattr(flow_mod.flow_recorder, "persist_flow",
                        lambda *a, **k: (_ for _ in ()).throw(OSError("disk full")))
    flow_mod.record(
        "shop.test", apex_dir=tmp_path, task="t", name="nopersist", flow_type=None,
        in_patterns=["shop.test"], out_patterns=[], chrome_fn=chrome,
        backend_fn=lambda port: _Backend(_rows(1)),
        driver_fn=lambda task, cdp_port: {"status": "completed", "steps": 1,
                                          "cost_usd": 0.0, "why": ""})
    assert chrome.killed is True


def test_list_and_show_round_trip(tmp_path):
    flow_mod.record("shop.test", apex_dir=tmp_path, task="t", name="one",
                    flow_type=None, in_patterns=["shop.test"], out_patterns=[],
                    chrome_fn=_Chrome(), backend_fn=lambda port: _Backend(_rows(1)),
                    driver_fn=lambda task, cdp_port: {"status": "completed",
                                                      "steps": 1, "cost_usd": 0.0,
                                                      "why": ""})
    assert "one" in flow_mod.list_flows(tmp_path)
    assert flow_mod.show_flow(tmp_path, "one")["steps"][0]["seq"] == 0


def test_main_returns_nonzero_for_an_unknown_subcommand():
    assert flow_mod.main(["bogus"]) != 0
