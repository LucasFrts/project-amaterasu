"""The OOB collaborator is threaded from the orchestrator battery phase into the
executor, and is EGRESS-GATED + FAIL-CLOSED.

- `_run_battery` forwards an injected collaborator to the real executor, so an
  OOB arm (blind SSRF) promotes to `strong` in the brief when the collaborator
  observes the exact per-lead token -- and stays weak (never a strong row)
  with no collaborator.
- `_build_oob_collaborator` returns a NullCollaborator for a mock run, with
  egress off, when egress is unsafe, and when no interactsh server is
  configured even on a safe tier.
"""
from types import SimpleNamespace

from amaterasu.agent import orchestrator as orch
from amaterasu.agent.battery.oracle import NullCollaborator
from amaterasu.agent.blackboard import Apex


def _apex(tmp_path, host="h"):
    apex = Apex(tmp_path / "apex")
    apex.add_subdomain(host, live=True, tech=[])
    sd = apex.subdomain(host)
    sd.state["fingerprint"] = {"server": "nginx"}
    sd.save()
    return apex, apex.subdomain(host)


def _ssrf_corpus_row(url="http://h/fetch?url=x"):
    class _Rec:
        pass
    rec = _Rec()
    rec.url = url
    rec.method = "GET"
    rec.content_type = None
    rec.headers = {}
    return {"record": rec, "inject_at": "param", "param": "url",
            "vuln_class": "ssrf", "tier": 2, "why": "test"}


class _ObservingCollaborator:
    host = "c0ffeec0ffee.oast.example"

    def __init__(self):
        self.minted = []

    def new_token(self):
        import secrets
        tok = secrets.token_hex(13)
        self.minted.append(tok)
        return tok, self.host

    def polled(self, token):
        return bool(token) and token in self.minted


def _ok_send(method, url, headers, body):
    # app fetched and reflected the callback URL back (would fool a reflection
    # oracle) -- the OOB oracle never reads the body, proof is the callback.
    return {"status": 200, "headers": {}, "body": f"fetched {url}"}


def test_run_battery_forwards_collaborator_and_ssrf_reaches_strong(tmp_path):
    _, sd = _apex(tmp_path)
    brief = orch._run_battery(sd, base_url="http://h", in_scope=["h"], send_fn=_ok_send,
                              corpus_items=[_ssrf_corpus_row()],
                              collaborator=_ObservingCollaborator())
    rows = brief.get("results", [])
    assert any(r.get("tier") == "strong" and r.get("vuln_class") == "ssrf" for r in rows), rows


def test_run_battery_ssrf_weak_without_collaborator(tmp_path):
    _, sd = _apex(tmp_path)
    brief = orch._run_battery(sd, base_url="http://h", in_scope=["h"], send_fn=_ok_send,
                              corpus_items=[_ssrf_corpus_row()])  # no collaborator
    rows = brief.get("results", [])
    assert not any(r.get("tier") == "strong" and r.get("vuln_class") == "ssrf" for r in rows), rows


# --- _build_oob_collaborator: egress gate + fail-closed ---------------------


def _rs(**kw):
    base = {"mock": False, "egress": "proxy", "provider": None,
            "vpn_check_fn": lambda: True}
    base.update(kw)
    return SimpleNamespace(**base)


def test_build_collaborator_null_on_mock_run():
    got = orch._build_oob_collaborator(_rs(mock=True))
    assert isinstance(got, NullCollaborator)


def test_build_collaborator_null_when_egress_off():
    got = orch._build_oob_collaborator(_rs(egress="off"))
    assert isinstance(got, NullCollaborator)


def test_build_collaborator_null_when_vpn_unsafe():
    got = orch._build_oob_collaborator(_rs(vpn_check_fn=lambda: False))
    assert isinstance(got, NullCollaborator)


def test_build_collaborator_null_when_no_server_configured(monkeypatch):
    monkeypatch.delenv("AMATERASU_INTERACTSH_SERVER", raising=False)
    monkeypatch.delenv("INTERACTSH_SERVER", raising=False)
    # egress is safe, but with no interactsh server the factory fails closed
    got = orch._build_oob_collaborator(_rs())
    assert isinstance(got, NullCollaborator)
