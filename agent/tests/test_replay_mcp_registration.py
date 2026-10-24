import amaterasu.agent.mcp.replay_mcp_server as srv


def test_tools_registered():
    names = set(srv.registered_tool_names())
    assert "replay" in names and "replay_race" in names and "probe_many" in names


def test_replay_race_requires_justification_in_schema():
    import asyncio
    tools = {t.name: t for t in asyncio.run(srv.mcp.list_tools())}
    schema = tools["replay_race"].inputSchema
    assert "justification" in schema.get("required", [])


def test_mutating_replay_without_justification_refused_no_network(monkeypatch):
    # a POST without justification must refuse BEFORE build_send_fn (no network).
    # Test the plain impl (_replay) — always callable regardless of how FastMCP
    # wraps the decorated tool.
    def _boom(*a, **k):
        raise AssertionError("build_send_fn must not be called")
    monkeypatch.setattr(srv.replay_mod, "build_send_fn", _boom)
    out = srv._replay(url="https://x.test/a", method="POST", justification="")
    assert out["refused"] == "mutating-needs-justification"


def test_race_without_justification_refused_no_network(monkeypatch):
    monkeypatch.setattr(srv.replay_mod, "build_send_fn",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("no net")))
    out = srv._replay_race(url="https://x.test/a", method="POST", justification="")
    assert out["refused"] == "race-needs-justification"


def test_named_identity_missing_refused_no_network(monkeypatch):
    # a named identity that can't be loaded must REFUSE, not silently run as unauth.
    monkeypatch.setattr(srv.session_mod, "load", lambda apex_dir, name: None)
    monkeypatch.setattr(srv.replay_mod, "build_send_fn",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("no net")))
    out = srv._replay(url="https://x.test/a", as_identity="userB")  # GET, no justification
    assert out["refused"] == "unknown-identity:userB"


def test_race_bad_mode_refused_no_network(monkeypatch):
    monkeypatch.setattr(srv.replay_mod, "build_send_fn",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("no net")))
    out = srv._replay_race(url="https://x.test/a", method="POST",
                           justification="lead", mode="sideways")
    assert out["refused"] == "bad-mode:sideways"


def test_race_n_clamped_to_burst_cap(monkeypatch):
    from amaterasu.agent.config import RACE_BURST_N
    seen = {}

    def _fake_burst(inst, *, identity, scope_gate, send_fn, n, confirm):
        seen["n"] = n
        return {"signal": False, "statuses": [200]}

    monkeypatch.setattr(srv.replay_mod, "build_send_fn", lambda *a, **k: (lambda *x: {}))
    monkeypatch.setattr(srv, "_scope_gate", lambda: None)
    monkeypatch.setattr(srv.replay_mod, "burst", _fake_burst)
    out = srv._replay_race(url="https://x.test/a", method="POST",
                           justification="lead", n=9999)
    assert seen["n"] == RACE_BURST_N
    assert "statuses" not in out          # output stays bounded


def test_probe_many_refuses_write_method_never_sends(monkeypatch):
    def _boom(*a, **k):
        raise AssertionError("send_fn must not be called for a refused entry")
    monkeypatch.setattr(srv, "_scope_gate", lambda: _AllowAll())
    monkeypatch.setattr(srv.replay_mod, "build_send_fn", lambda *a, **k: _boom)
    out = srv._probe_many([{"url": "https://x.test/a", "method": "DELETE"}])
    assert len(out) == 1
    assert "method" in out[0]["refused"]


def test_probe_many_bounded_no_bodies(monkeypatch):
    monkeypatch.setattr(srv, "_scope_gate", lambda: _AllowAll())
    monkeypatch.setattr(srv.replay_mod, "build_send_fn",
                        lambda *a, **k: (lambda method, url, headers, body:
                                         {"status": 200, "headers": {}, "body": "x" * 999}))
    out = srv._probe_many([{"url": "https://x.test/a"}, {"url": "https://x.test/b"}])
    assert len(out) == 2
    assert all("body" not in r for r in out)
    assert out[0]["status"] == 200 and out[0]["len"] == 999


class _AllowAll:
    def allows(self, url):
        return True
