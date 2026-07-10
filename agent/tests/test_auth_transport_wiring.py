import json, types
from amaterasu.agent import orchestrator as o
from amaterasu.agent import session as session_mod


def _write_ctx(tmp_path, name, sess_val):
    session_mod.save(tmp_path, {"name": name, "origin_apex": "x.test",
                                "cookies": {"stripchat_com_sessionId": sess_val},
                                "headers": {}, "probe_url": f"https://x.test/api/{name}"})


class _FakeBackend:
    def __init__(self, name): self.name = name; self.navigated = []
    def navigate(self, url): self.navigated.append(url)
    def evaluate(self, js): return json.dumps({"status": 200, "body": self.name, "headers": {}})


def test_build_auth_send_fn_warms_and_routes(tmp_path):
    _write_ctx(tmp_path, "userA", "SESS-A")
    _write_ctx(tmp_path, "userB", "SESS-B")
    backends = {"userA": _FakeBackend("A"), "userB": _FakeBackend("B")}
    factory = types.SimpleNamespace(backend=lambda c: backends[c])

    send = o.build_auth_send_fn(tmp_path, ["userA", "userB"], factory, warm=True)
    # each context warmed to its probe_url
    assert backends["userA"].navigated == ["https://x.test/api/userA"]
    # a request carrying B's session cookie routes to backend B
    r = send("GET", "https://x.test/api/z", {"Cookie": "stripchat_com_sessionId=SESS-B"}, None)
    assert r["status"] == 200 and r["body"] == "B"
