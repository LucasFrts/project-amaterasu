"""XXE battery class: deterministic signature file-read + blind OOB oracle,
content-type-gated to XML/SOAP endpoints. No entity-expansion/DoS templates.

Pinned behaviour:
- classic-file-read confirms ONLY on a real system-file signature in the body
  (Linux `root:x:0:` or a Windows win.ini marker), never on payload reflection,
  and only on a <400 response.
- oob-exfil confirms ONLY on a collaborator callback of an unguessable per-lead
  token; weak (lead only) with no collaborator.
- both templates bind ONLY to endpoints whose content-type is XML/SOAP, never a
  JSON endpoint and never the bare apex.
- no billion-laughs / entity-expansion template exists (ROE: no DoS).
"""
from pathlib import Path

import pytest

from amaterasu.agent.battery import executor as ex
from amaterasu.agent.battery import payloads as payloads_mod
from amaterasu.agent.battery.loader import (host_tech, load_templates,
                                            match_templates)
from amaterasu.agent.battery.oracle import NullCollaborator, evaluate

XXE_DIR = Path(__file__).resolve().parent.parent / "battery" / "templates" / "xxe"


def _by_id(tid):
    return next(t for t in load_templates(XXE_DIR) if t.id == tid)


class _HitCollaborator:
    """A collaborator that mints a fixed token/host and reports it called back."""

    def __init__(self):
        self.minted = None

    def new_token(self):
        self.minted = ("perleadtoken123", "oob.collab.example")
        return self.minted

    def polled(self, token):
        return self.minted is not None and token == self.minted[0]


# --- templates load ---------------------------------------------------------


def test_xxe_templates_load():
    ids = {t.id for t in load_templates(XXE_DIR)}
    assert {"xxe-classic-file-read", "xxe-oob-exfil"} <= ids


def test_xxe_templates_are_read_only_no_dos():
    for t in load_templates(XXE_DIR):
        assert t.vuln_class == "xxe"
        # No destructive verb; a POST probe must be declared minimal-write.
        assert t.send.method in ("GET", "POST")
        # No entity-expansion / billion-laughs anywhere in the payloads.
        pl = payloads_mod.resolve(t.send, marker="m") if t.send.payload_ref or t.send.payload else ""
        low = pl.lower()
        assert "&lol" not in low and "billion" not in low
        # A DoS XXE nests many ENTITY defs that reference each other; a safe
        # file-read/OOB template defines at most one or two entities.
        assert low.count("<!entity") <= 2


# --- classic-file-read: signature oracle, FP-safe ---------------------------


def test_classic_file_read_strong_on_linux_passwd():
    t = _by_id("xxe-classic-file-read")
    resp = {"status": 200, "headers": {}, "body": "<x>root:x:0:0:root:/root:/bin/bash</x>"}
    r = evaluate(t.oracle, baseline=None, responses=[resp], marker=None)
    assert r.hit and r.tier == "strong"


def test_classic_file_read_strong_on_windows_marker():
    t = _by_id("xxe-classic-file-read")
    resp = {"status": 200, "headers": {},
            "body": "<x>[extensions]\n; for 16-bit app support</x>"}
    r = evaluate(t.oracle, baseline=None, responses=[resp], marker=None)
    assert r.hit and r.tier == "strong"


def test_classic_file_read_fp_safe_on_payload_reflection():
    """A server that merely echoes our XML payload back (no file was read) must
    NOT confirm: the system-file signature cannot appear by reflection."""
    t = _by_id("xxe-classic-file-read")
    reflected = payloads_mod.resolve(t.send, marker="m")
    assert "root:x:0:" not in reflected  # the payload itself never carries the sig
    resp = {"status": 200, "headers": {}, "body": f"<echo>{reflected}</echo>"}
    r = evaluate(t.oracle, baseline=None, responses=[resp], marker=None)
    assert not r.hit


def test_classic_file_read_no_hit_on_error_status():
    t = _by_id("xxe-classic-file-read")
    resp = {"status": 500, "headers": {}, "body": "root:x:0:0:leaked in a 500 error"}
    r = evaluate(t.oracle, baseline=None, responses=[resp], marker=None)
    assert not r.hit


# --- oob-exfil: collaborator oracle -----------------------------------------


def test_oob_exfil_weak_without_collaborator():
    t = _by_id("xxe-oob-exfil")
    resp = {"status": 200, "headers": {}, "body": ""}
    r = evaluate(t.oracle, baseline=None, responses=[resp], marker=None,
                 collaborator=NullCollaborator())
    assert r.tier != "strong"


def test_oob_exfil_strong_on_callback():
    t = _by_id("xxe-oob-exfil")
    resp = {"status": 200, "headers": {}, "body": ""}
    c = _HitCollaborator()
    c.new_token()
    r = evaluate(t.oracle, baseline=None, responses=[resp],
                 marker="perleadtoken123", collaborator=c)
    assert r.hit and r.tier == "strong"


# --- content-type gating ----------------------------------------------------


def _xxe_endpoint(content_type):
    return {"method": "POST", "url": "https://t.example/svc", "path": "/svc",
            "params": [], "param": "", "inject_at": "body",
            "content_type": content_type, "body_shape": {"a": "str"}}


def test_binds_only_to_xml_soap_endpoints():
    templates = load_templates(XXE_DIR)
    ht = host_tech({})
    xml_ep = _xxe_endpoint("application/xml")
    soap_ep = _xxe_endpoint("application/soap+xml")
    json_ep = _xxe_endpoint("application/json")
    apex_ep = {"method": "GET", "url": "https://t.example/", "path": "/",
               "params": [], "param": "", "inject_at": "param"}  # no content_type

    matched = match_templates(templates, host_tech=ht,
                              endpoints=[xml_ep, soap_ep, json_ep, apex_ep])
    bound_urls = {(t.id, id(ep)) for (t, ep) in matched}
    # fired on xml + soap, for BOTH templates
    assert len(matched) == 4
    for (t, ep) in matched:
        assert "xml" in (ep.get("content_type") or "").lower()
    # never bound to json or apex
    assert all(ep.get("content_type") != "application/json" for (_t, ep) in matched)
    assert all(ep.get("path") != "/" for (_t, ep) in matched)
    del bound_urls


def test_no_bind_when_no_xml_endpoint():
    """With no XML/SOAP endpoint present, XXE fires NOWHERE (never the apex)."""
    templates = load_templates(XXE_DIR)
    ht = host_tech({})
    json_ep = _xxe_endpoint("application/json")
    matched = match_templates(templates, host_tech=ht, endpoints=[json_ep])
    assert matched == []


# --- end-to-end through the executor ----------------------------------------


def test_classic_file_read_end_to_end_strong():
    """to_scenarios -> run(): a POST XML probe fires through the write gate and
    confirms strong on the signature (proves the class is wired, not just the
    oracle)."""
    templates = [t for t in load_templates(XXE_DIR) if t.id == "xxe-classic-file-read"]
    ht = host_tech({})
    ep = _xxe_endpoint("application/xml")
    matched = match_templates(templates, host_tech=ht, endpoints=[ep])
    scenarios = ex.to_scenarios(matched, base_url="https://t.example")
    assert scenarios

    sent = []

    def send_fn(method, url, headers, body):
        sent.append((method, url, headers, body))
        return {"status": 200, "headers": {}, "body": "root:x:0:0:root:/root:/bin/bash"}

    results = ex.run(scenarios, send_fn=send_fn, in_scope=["t.example"])
    strong = [r for r in results if r["oracle"].tier == "strong"]
    assert strong, [(r["scenario_id"], r.get("refused"), r["oracle"].evidence) for r in results]
    # it actually POSTed an XML body carrying the external-entity file read
    assert any(m == "POST" and b and "file:///etc/passwd" in b for (m, _u, _h, b) in sent)


def test_oob_exfil_end_to_end_token_wired_and_confirmed():
    """run() mints an unguessable per-lead collaborator token, substitutes it
    (and the callback host) into the sent payload, and confirms strong when the
    collaborator reports the callback."""
    templates = [t for t in load_templates(XXE_DIR) if t.id == "xxe-oob-exfil"]
    ht = host_tech({})
    ep = _xxe_endpoint("application/soap+xml")
    matched = match_templates(templates, host_tech=ht, endpoints=[ep])
    scenarios = ex.to_scenarios(matched, base_url="https://t.example")
    assert scenarios

    sent_bodies = []

    def send_fn(method, url, headers, body):
        sent_bodies.append(body)
        return {"status": 200, "headers": {}, "body": "accepted"}

    collab = _HitCollaborator()
    results = ex.run(scenarios, send_fn=send_fn, in_scope=["t.example"],
                     collaborator=collab)
    # the minted token + host reached the wire (no literal placeholders left)
    assert collab.minted is not None
    token, hostname = collab.minted
    assert any(body and token in body and hostname in body for body in sent_bodies)
    assert all(not (body and "{{oob_token}}" in body) for body in sent_bodies)
    strong = [r for r in results if r["oracle"].tier == "strong"]
    assert strong, [(r["scenario_id"], r.get("refused")) for r in results]


def test_oob_exfil_end_to_end_weak_without_collaborator():
    templates = [t for t in load_templates(XXE_DIR) if t.id == "xxe-oob-exfil"]
    ht = host_tech({})
    ep = _xxe_endpoint("application/xml")
    matched = match_templates(templates, host_tech=ht, endpoints=[ep])
    scenarios = ex.to_scenarios(matched, base_url="https://t.example")

    def send_fn(method, url, headers, body):
        return {"status": 200, "headers": {}, "body": "accepted"}

    results = ex.run(scenarios, send_fn=send_fn, in_scope=["t.example"])
    assert results
    assert all(r["oracle"].tier != "strong" for r in results)


if __name__ == "__main__":  # pragma: no cover
    pytest.main([__file__, "-q"])
