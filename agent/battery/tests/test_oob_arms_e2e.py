"""End-to-end proof that all THREE out-of-band battery arms reach `strong`
through `executor.run` when a wired collaborator observes the exact per-lead
token, and fail-closed to `weak` (a lead, never EVIDENCE) with no collaborator.

Arms under test:
  * ssrf/url-param        (blind-SSRF callback, {{oob_token}}.{{oob_domain}})
  * command-injection/oob (DNS/HTTP polyglot, <marker>.oob zone)
  * xxe/oob-exfil         (external-DTD exfil, {{oob_domain}}/{{oob_token}})

No real external DNS/HTTP traffic: the fake collaborator RECORDS every minted
token and reports exactly those as observed out-of-band, so the exact-token
match path is exercised with zero network.
"""
from pathlib import Path

import pytest

from amaterasu.agent.battery import executor as ex
from amaterasu.agent.battery.loader import host_tech, load_templates, match_templates
from amaterasu.agent.battery.oracle import NullCollaborator

TPL = Path(__file__).resolve().parent.parent / "templates"


class _ObservingCollaborator:
    """Fake interactsh collaborator: mints unguessable per-lead tokens and
    reports EXACTLY those (and nothing else) as observed out-of-band. Proves the
    executor injects the token on the wire AND the oracle confirms only on the
    exact token. No network."""

    host = "c0ffeec0ffee.oast.example"

    def __init__(self):
        self.minted: list[str] = []

    def new_token(self):
        import secrets
        tok = secrets.token_hex(13)
        self.minted.append(tok)
        return tok, self.host

    def polled(self, token):
        return bool(token) and token in self.minted


def _templates(subdir, tid):
    return [t for t in load_templates(TPL / subdir) if t.id == tid]


def _scenarios(subdir, tid, endpoint):
    ts = _templates(subdir, tid)
    assert ts, f"template {tid} not found under {subdir}"
    matched = match_templates(ts, host_tech=host_tech({}), endpoints=[endpoint])
    scenarios = ex.to_scenarios(matched, base_url="http://h")
    assert scenarios, f"{tid} bound no scenario to {endpoint}"
    return scenarios


# --- per-arm fixtures -------------------------------------------------------

_ARMS = {
    "ssrf": ("ssrf", "ssrf-url-param",
             {"method": "GET", "path": "/fetch", "params": ["url"], "url": "http://h/fetch"}),
    "command-injection": ("command-injection", "command-injection-oob",
                          {"method": "GET", "path": "/run", "params": ["cmd"], "url": "http://h/run"}),
    "xxe": ("xxe", "xxe-oob-exfil",
            {"method": "POST", "url": "http://h/svc", "path": "/svc", "params": [],
             "param": "", "inject_at": "body", "content_type": "application/xml",
             "body_shape": {"a": "str"}}),
}


@pytest.mark.parametrize("vuln_class", sorted(_ARMS))
def test_oob_arm_strong_on_observed_callback(vuln_class):
    subdir, tid, ep = _ARMS[vuln_class]
    scenarios = _scenarios(subdir, tid, ep)
    sent = []

    def send_fn(method, url, headers, body):
        # The app even ECHOES the payload back (would fool a reflection oracle);
        # the OOB oracle never reads the body, so proof is purely the callback.
        sent.append((url, body))
        return {"status": 200, "headers": {}, "body": f"{url} {body or ''}"}

    collab = _ObservingCollaborator()
    results = ex.run(scenarios, send_fn=send_fn, in_scope=["h"], max_scenarios=50,
                     collaborator=collab)

    strong = [r for r in results if r["oracle"].tier == "strong"]
    assert strong, (f"{tid} never reached strong: "
                    f"{[(r['scenario_id'], r.get('refused'), r['oracle'].tier) for r in results]}")
    assert strong[0]["vuln_class"] == vuln_class

    # the exact minted token reached the wire (host and/or path), no literal
    # placeholders left behind, and the token is one the collaborator minted.
    assert collab.minted, "collaborator was never asked to mint a token"
    token = strong[0]["oracle"].evidence.get("token")
    assert token in collab.minted
    wire = " ".join(f"{u} {b or ''}" for (u, b) in sent)
    assert token in wire
    assert "{{oob_token}}" not in wire and "{{oob_domain}}" not in wire
    # command-injection's placeholder zone was really swapped for the callback host
    if vuln_class == "command-injection":
        assert ".oob " not in wire and not wire.rstrip().endswith(".oob")
        assert _ObservingCollaborator.host in wire


@pytest.mark.parametrize("vuln_class", sorted(_ARMS))
def test_oob_arm_weak_without_collaborator(vuln_class):
    """Fail-closed: no collaborator (None) and an explicit NullCollaborator both
    cap every OOB arm at weak -- never a strong (EVIDENCE) verdict."""
    subdir, tid, ep = _ARMS[vuln_class]

    def send_fn(method, url, headers, body):
        return {"status": 200, "headers": {}, "body": f"{url} {body or ''}"}

    for collab in (None, NullCollaborator()):
        scenarios = _scenarios(subdir, tid, ep)
        results = ex.run(scenarios, send_fn=send_fn, in_scope=["h"], max_scenarios=50,
                         collaborator=collab)
        assert results
        assert all(r["oracle"].tier != "strong" for r in results), (
            f"{tid} wrongly reached strong with collaborator={collab!r}")


def test_null_collaborator_leaves_placeholders_literal():
    """With a NullCollaborator the OOB placeholders are never substituted, so no
    half-wired payload (a bare `{{oob_domain}}`) is ever sent -- the arm is a
    pure no-op lead."""
    scenarios = _scenarios("xxe", "xxe-oob-exfil", _ARMS["xxe"][2])
    sent = []

    def send_fn(method, url, headers, body):
        sent.append(body or "")
        return {"status": 200, "headers": {}, "body": "accepted"}

    ex.run(scenarios, send_fn=send_fn, in_scope=["h"], max_scenarios=50,
           collaborator=NullCollaborator())
    # placeholders remain literal (unwired) -- proves no partial substitution
    assert any("{{oob_domain}}" in b for b in sent)


if __name__ == "__main__":  # pragma: no cover
    pytest.main([__file__, "-q"])
