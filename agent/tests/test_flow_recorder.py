import json

from amaterasu.agent import flow_recorder as fr


class _Backend:
    """Fake CDP traffic source. `rows` are the ordered network rows; `details` maps
    reqid -> the full request/response detail the recorder asks for."""
    def __init__(self, rows, details=None):
        self.rows = rows
        self.details = details or {}
        self.observed = []

    def observe_network(self, since=None):
        self.observed.append(since)
        return list(self.rows)

    def get_request(self, ref):
        return dict(self.details.get(ref, {}))


def _row(reqid, method, url, status=200):
    return {"reqid": reqid, "method": method, "url": url, "status": status}


def test_order_is_preserved_and_nothing_is_deduped():
    """The same endpoint hit three times is three steps. crawl's observe_once dedups
    by endpoint key and drops order — that produces a surface, not a flow."""
    rows = [_row("1", "POST", "https://shop.test/cart"),
            _row("2", "POST", "https://shop.test/cart"),
            _row("3", "POST", "https://shop.test/cart")]
    steps = fr.capture_ordered(_Backend(rows), in_scope_fn=lambda u: True)
    assert [s["seq"] for s in steps] == [0, 1, 2]
    assert len(steps) == 3
    assert all(s["url"] == "https://shop.test/cart" for s in steps)


def test_values_and_bodies_are_kept():
    rows = [_row("1", "POST", "https://shop.test/checkout")]
    details = {"1": {"headers": {"content-type": "application/json"},
                     "body": '{"qty": 1, "price": 100}',
                     "resp_body": '{"total": 100}'}}
    steps = fr.capture_ordered(_Backend(rows, details), in_scope_fn=lambda u: True)
    assert steps[0]["body"] == '{"qty": 1, "price": 100}'
    assert steps[0]["resp_body"] == '{"total": 100}'


def test_identity_headers_stripped_and_query_creds_redacted():
    rows = [_row("1", "GET",
                 "https://shop.test/orders?id=42&access_token=" + "A" * 44)]
    details = {"1": {"headers": {"Cookie": "session=abc", "Accept": "application/json"},
                     "body": None, "resp_body": ""}}
    steps = fr.capture_ordered(_Backend(rows, details), in_scope_fn=lambda u: True)
    hdrs = {k.lower() for k in steps[0]["headers"]}
    assert "cookie" not in hdrs
    assert "accept" in hdrs
    assert "A" * 44 not in steps[0]["url"]      # credential redacted
    assert "id=42" in steps[0]["url"]           # object ref kept


def test_out_of_scope_steps_are_tagged_not_dropped():
    rows = [_row("1", "GET", "https://shop.test/a"),
            _row("2", "GET", "https://tracker.evil/b")]
    steps = fr.capture_ordered(_Backend(rows),
                               in_scope_fn=lambda u: "shop.test" in u)
    assert len(steps) == 2, "an out-of-scope step must stay in the ledger"
    assert steps[0]["in_scope"] is True
    assert steps[1]["in_scope"] is False


def test_a_failing_detail_lookup_does_not_sink_the_capture():
    class _Boom(_Backend):
        def get_request(self, ref):
            raise RuntimeError("cdp gone")
    steps = fr.capture_ordered(_Boom([_row("1", "GET", "https://shop.test/a")]),
                               in_scope_fn=lambda u: True)
    assert len(steps) == 1
    assert steps[0]["headers"] == {} and steps[0]["body"] is None


def test_label_flow_assigns_step_types():
    steps = [{"seq": 0, "method": "GET", "url": "https://shop.test/products"},
             {"seq": 1, "method": "GET", "url": "https://shop.test/orders/42"},
             {"seq": 2, "method": "POST", "url": "https://shop.test/cart"},
             {"seq": 3, "method": "POST", "url": "https://shop.test/login"},
             {"seq": 4, "method": "POST", "url": "https://shop.test/payment/charge"}]
    out = fr.label_flow(steps)
    types = [s["step_type"] for s in out]
    assert types[0] == "read"
    assert types[1] == "read-object"
    assert types[2] == "state-change"
    assert types[3] == "auth"
    assert types[4] == "sensitive"
    assert out[4]["sensitive"] is True


def test_label_flow_never_overwrites_an_operator_label():
    steps = [{"seq": 0, "method": "GET", "url": "https://shop.test/x",
              "step_type": "sensitive", "operator_set": True}]
    assert fr.label_flow(steps)[0]["step_type"] == "sensitive"


def test_same_url_different_bodies_get_distinct_body_files(tmp_path):
    """crawl.persist_instances keys body files by a hash of endpoint_key, so repeated
    calls to one endpoint overwrite each other. In an ordered flow that is the NORMAL
    case — POST /cart three times with three payloads — so S1 keys by seq."""
    steps = [{"seq": 0, "method": "POST", "url": "https://shop.test/cart",
              "headers": {}, "body": '{"item": 1}', "resp_body": "ok-1",
              "resp_status": 200, "in_scope": True, "ts": 1},
             {"seq": 1, "method": "POST", "url": "https://shop.test/cart",
              "headers": {}, "body": '{"item": 2}', "resp_body": "ok-2",
              "resp_status": 200, "in_scope": True, "ts": 2}]
    fr.persist_flow(tmp_path, "checkout", steps, meta={"task": "buy something"})
    loaded = fr.load_flow(tmp_path, "checkout")
    bodies = [s["body"] for s in loaded["steps"]]
    assert bodies == ['{"item": 1}', '{"item": 2}'], "body files collided"
    resp = [s["resp_body"] for s in loaded["steps"]]
    assert resp == ["ok-1", "ok-2"]


def test_persist_and_load_round_trip_including_meta(tmp_path):
    steps = [{"seq": 0, "method": "GET", "url": "https://shop.test/a", "headers": {},
              "body": None, "resp_body": "hi", "resp_status": 200,
              "in_scope": True, "ts": 1}]
    meta = {"task": "browse", "driver": "browser-use", "model": "deepseek-v4-pro",
            "status": "completed", "cost_usd": 0.01,
            "caps": {"max_steps": 40, "max_cost_usd": 0.5}}
    fr.persist_flow(tmp_path, "browse", steps, meta=meta)
    loaded = fr.load_flow(tmp_path, "browse")
    assert loaded["name"] == "browse"
    assert loaded["task"] == "browse" or loaded["meta"]["task"] == "browse"
    assert loaded["status"] == "completed"
    assert loaded["steps"][0]["url"] == "https://shop.test/a"
    assert len(loaded["steps"]) == 1


def test_a_truncated_flow_is_still_persisted(tmp_path):
    """A cap-reached flow keeps what it recorded — truncation is a normal outcome."""
    steps = [{"seq": 0, "method": "GET", "url": "https://shop.test/a", "headers": {},
              "body": None, "resp_body": "", "resp_status": 200,
              "in_scope": True, "ts": 1}]
    fr.persist_flow(tmp_path, "partial", steps,
                    meta={"status": "cap_reached", "task": "t"})
    assert fr.load_flow(tmp_path, "partial")["status"] == "cap_reached"


def test_load_missing_flow_returns_none(tmp_path):
    assert fr.load_flow(tmp_path, "nope") is None


def test_steps_jsonl_is_one_json_object_per_line(tmp_path):
    steps = [{"seq": i, "method": "GET", "url": f"https://shop.test/{i}",
              "headers": {}, "body": None, "resp_body": "", "resp_status": 200,
              "in_scope": True, "ts": i} for i in range(3)]
    fr.persist_flow(tmp_path, "f", steps, meta={"task": "t"})
    lines = (fr.flow_dir(tmp_path, "f") / "steps.jsonl").read_text().splitlines()
    assert len(lines) == 3
    assert all(json.loads(ln)["seq"] == i for i, ln in enumerate(lines))
