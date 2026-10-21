"""Auto-engage predicate for the Tier-1 session seed (orchestrator._maybe_seed_session)."""
import json
from argparse import Namespace

from amaterasu.agent import credentials as C
from amaterasu.agent import login as L
from amaterasu.agent import orchestrator as orch
from amaterasu.agent import replay as replay_mod
from amaterasu.agent import session as session_mod
from amaterasu.agent.scope_gate import ScopeGate

DESC = {"method": "POST", "path": "/login", "content": "json",
        "fields": {"username": "email", "password": "password"},
        "token": {"from": "json", "path": "token", "as_header": "Authorization: Bearer {token}"}}
STORE = {"users": [{"label": "A", "username": "a@x", "password": "p1"},
                   {"label": "B", "username": "b@x", "password": "p2"}], "login": DESC}


def _args(**kw):
    base = dict(apex="localhost", mock=False, no_seed_session=False, login_descriptor=None)
    base.update(kw)
    return Namespace(**base)


class _Spy:
    def __init__(self):
        self.calls = []

    def __call__(self, *a, **kw):
        self.calls.append((a, kw))
        return ["A", "B"]


def _wire(monkeypatch, apex_dir, store=STORE):
    spy = _Spy()
    monkeypatch.setattr(L, "seed_sessions", spy)
    monkeypatch.setattr(replay_mod, "build_send_fn", lambda *a, **k: "SEND")
    C.save(apex_dir, store)
    return spy


def test_engaged_when_creds_valid_and_sessions_empty(tmp_path, monkeypatch):
    spy = _wire(monkeypatch, tmp_path)
    out = orch._maybe_seed_session(_args(), tmp_path, ["localhost"], [])
    assert out == ["A", "B"] and len(spy.calls) == 1
    args, kw = spy.calls[0]
    assert args[0] == tmp_path
    assert "localhost" in args[1]
    assert args[3] == DESC
    assert kw["send_fn"] == "SEND"
    assert kw["save_fn"] is session_mod.save
    assert isinstance(kw["gate"], ScopeGate)
    assert kw["gate"].allows("localhost") is True
    assert kw["gate"].allows("evil.example") is False


def test_no_seed_session_flag_skips(tmp_path, monkeypatch):
    spy = _wire(monkeypatch, tmp_path)
    assert orch._maybe_seed_session(_args(no_seed_session=True), tmp_path, ["localhost"], []) is None
    assert spy.calls == []


def test_mock_skips(tmp_path, monkeypatch):
    spy = _wire(monkeypatch, tmp_path)
    assert orch._maybe_seed_session(_args(mock=True), tmp_path, ["localhost"], []) is None
    assert spy.calls == []


def test_existing_sessions_skip_and_are_not_clobbered(tmp_path, monkeypatch):
    spy = _wire(monkeypatch, tmp_path)
    session_mod.save(tmp_path, {"name": "captured", "origin_apex": "localhost",
                                "cookies": {"s": "1"}, "headers": {}})
    assert orch._maybe_seed_session(_args(), tmp_path, ["localhost"], []) is None
    assert spy.calls == []


def test_fewer_than_two_users_skips(tmp_path, monkeypatch):
    spy = _wire(monkeypatch, tmp_path, store={"users": [STORE["users"][0]], "login": DESC})
    assert orch._maybe_seed_session(_args(), tmp_path, ["localhost"], []) is None
    assert spy.calls == []


def test_no_credentials_file_skips(tmp_path, monkeypatch):
    spy = _Spy()
    monkeypatch.setattr(L, "seed_sessions", spy)
    assert orch._maybe_seed_session(_args(), tmp_path, ["localhost"], []) is None
    assert spy.calls == []


def test_login_descriptor_override_file_wins(tmp_path, monkeypatch):
    spy = _wire(monkeypatch, tmp_path, store={"users": STORE["users"]})  # no embedded login
    override = {**DESC, "path": "/override"}
    f = tmp_path / "desc.json"
    f.write_text(json.dumps(override), encoding="utf-8")
    orch._maybe_seed_session(_args(login_descriptor=str(f)), tmp_path, ["localhost"], [])
    assert spy.calls[0][0][3] == override


def test_no_descriptor_anywhere_still_engages_and_fails_loud(tmp_path, monkeypatch):
    spy = _wire(monkeypatch, tmp_path, store={"users": STORE["users"]})
    orch._maybe_seed_session(_args(), tmp_path, ["localhost"], [])
    assert len(spy.calls) == 1 and spy.calls[0][0][3] is None


def test_cli_flags_parse():
    p = orch._build_parser() if hasattr(orch, "_build_parser") else None
    if p is None:
        return
    ns = p.parse_args(["localhost", "--scope", "x", "--no-seed-session",
                       "--login-descriptor", "d.json"])
    assert ns.no_seed_session is True and ns.login_descriptor == "d.json"


def test_seed_skipped_when_egress_off_and_not_loopback(monkeypatch):
    from amaterasu.agent import targeturl as tu
    monkeypatch.setattr(tu, "loopback_host_egress", lambda: False)
    assert orch._seed_egress_allowed("off") is False
    assert orch._seed_egress_allowed("proxy") is True
    assert orch._seed_egress_allowed("direct") is True


def test_seed_runs_with_egress_off_on_loopback(monkeypatch):
    from amaterasu.agent import targeturl as tu
    monkeypatch.setattr(tu, "loopback_host_egress", lambda: True)
    assert orch._seed_egress_allowed("off") is True


def test_unreadable_override_emits_one_failure_and_returns_empty(tmp_path, monkeypatch):
    spy = _wire(monkeypatch, tmp_path)

    class _Ev:
        def __init__(self):
            self.events = []

        def emit(self, type, *, host=None, phase=None, detail=None, parent=None):
            self.events.append((type, detail or {}))

    ev = _Ev()
    missing = tmp_path / "does-not-exist.json"
    out = orch._maybe_seed_session(_args(login_descriptor=str(missing)), tmp_path,
                                   ["localhost"], [], elog=ev)
    assert out == []
    assert spy.calls == []                      # no fallthrough into seed_sessions
    fails = [t for t, _ in ev.events if t == "session_seed_failed"]
    assert len(fails) == 1
    assert "unreadable" in ev.events[0][1]["reason"]
