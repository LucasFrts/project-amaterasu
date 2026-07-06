from amaterasu.agent.verdict import parse_verdict, proof_check
from amaterasu.agent.config import PROOF_REQUIRED
from amaterasu.agent.evidence import gate

IN = lambda h: h == "h"
REQ = "GET / HTTP/1.1\nHost: h"


def _gate_for(cand):
    """Mirror the orchestrator's wiring decision: impact-class gets proof_check."""
    vc = str(cand.get("vuln_class", "")).lower()
    pc = proof_check if vc in PROOF_REQUIRED else None
    return gate(cand, IN, proof_check=pc)


def test_impact_confirmed_needs_proof():
    good = {"vuln_class": "ssrf", "request": REQ, "response": "root:x:0:0",
            "proof_note": "`root:x:0:0`"}
    bad = {"vuln_class": "ssrf", "request": REQ, "response": "nope",
           "proof_note": "`root:x:0:0`"}
    assert _gate_for(good)["verdict"] == "candidate"
    assert _gate_for(bad)["verdict"] == "hypothesis"


def test_nonimpact_confirmed_self_report_ok():
    c = {"vuln_class": "open-redirect", "request": REQ, "response": "Location: //evil",
         "proof_note": "redirects offsite"}
    assert _gate_for(c)["verdict"] == "candidate"


def test_killed_parses():
    assert parse_verdict({"status": "killed", "kill_reason": "no backend"})["status"] == "killed"
