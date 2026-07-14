"""The hunt body must define an AGILE execution discipline: orient once, then
execute. The prior prompt told the agent to consult memory + the KB "before you
craft a payload" — read as "before EVERY payload", which drove ~7 memory/RAG
searches per hunt and ~10 min/hunt research-spin on the Juice Shop eval.
"""
from amaterasu.agent.orchestrator import _hunt_body


def _item():
    return {"vuln_class": "sqli", "url": "http://localhost:3000/rest/products/search",
            "param": "q", "case": "js-catalog"}


def test_orientation_is_bounded_to_once_then_execute():
    body = _hunt_body(_item(), [])
    low = body.lower()
    # the orientation tools are still available...
    assert "mcp__memory__recall" in body
    assert "mcp__rag__rag_search" in body
    # ...but bounded to a single orientation step, not a per-payload mandate
    assert "once" in low
    assert "before you craft a payload" not in low       # old per-payload framing gone
    # execution-first: the agent is told to stop searching and send requests
    assert "do not re-query" in low or "stop searching" in low


def test_lead_has_a_crisp_objective():
    body = _hunt_body(_item(), [])
    low = body.lower()
    # a bounded, decisive action directive (a small number of requests, then decide)
    assert "decisive" in low or "2-4" in low or "2-3" in low
