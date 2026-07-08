from amaterasu.agent import replay
from amaterasu.agent.scope_gate import ScopeGate

CTX_B = {"name": "userB", "cookies": {"sid": "B"}, "headers": {},
         "origin_apex": "x.test"}
INST = {"method": "GET", "url": "https://x.test/api/orders/8412",
        "headers": {"Accept": "application/json"}, "body": None}


def _recorder():
    seen = {}

    def send_fn(method, url, headers, body):
        seen.update(method=method, url=url, headers=headers, body=body)
        return {"status": 200, "headers": {}, "body": "ok"}
    return send_fn, seen


def test_replay_injects_identity_cookie():
    send_fn, seen = _recorder()
    replay.replay(INST, identity=CTX_B, scope_gate=ScopeGate(["x.test"]),
                  send_fn=send_fn)
    assert seen["headers"].get("Cookie") == "sid=B"
    assert seen["headers"].get("Accept") == "application/json"   # neutral kept


def test_replay_unauth_has_no_cookie():
    send_fn, seen = _recorder()
    replay.replay(INST, identity=None, scope_gate=ScopeGate(["x.test"]),
                  send_fn=send_fn)
    assert "Cookie" not in seen["headers"]


def test_replay_refuses_out_of_scope_url():
    send_fn, seen = _recorder()
    inst = {**INST, "url": "https://evil.test/x"}
    out = replay.replay(inst, identity=None, scope_gate=ScopeGate(["x.test"]),
                        send_fn=send_fn)
    assert out.get("refused") == "out-of-scope"
    assert seen == {}                                    # never sent


def test_replay_refuses_destructive_without_confirm():
    send_fn, seen = _recorder()
    inst = {**INST, "method": "DELETE"}
    out = replay.replay(inst, identity=CTX_B, scope_gate=ScopeGate(["x.test"]),
                        send_fn=send_fn)
    assert out.get("refused") == "destructive-needs-confirm"
    assert seen == {}


def test_replay_destructive_with_confirm_sends():
    send_fn, seen = _recorder()
    inst = {**INST, "method": "POST"}
    replay.replay(inst, identity=CTX_B, scope_gate=ScopeGate(["x.test"]),
                  send_fn=send_fn, confirm=True)
    assert seen["method"] == "POST"


def test_replay_refuses_out_of_scope_host_header():
    send_fn, seen = _recorder()
    inst = {**INST, "headers": {"Host": "evil.test"}}
    out = replay.replay(inst, identity=None, scope_gate=ScopeGate(["x.test"]),
                        send_fn=send_fn)
    assert out.get("refused") == "out-of-scope-host-header"
    assert seen == {}
