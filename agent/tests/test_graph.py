from amaterasu.agent.graph import build_graph

EVENTS = [
    {"id": "e0", "parent": None, "ts": "t0", "host": None, "phase": "recon", "type": "phase_change", "detail": {}},
    {"id": "e1", "parent": None, "ts": "t1", "host": "api.x", "phase": "hunt", "type": "reasoning",
     "detail": {"summary": "reflected param", "next_action": "xss"}},
    {"id": "e2", "parent": "e1", "ts": "t2", "host": "api.x", "phase": "hunt", "type": "finding",
     "detail": {"vuln_class": "xss", "confirmed": False}},
    {"id": "e3", "parent": None, "ts": "t3", "host": "api.x", "phase": "fingerprint", "type": "tool_run",
     "detail": {"tool": "httpx", "exit": 0}},
]


def test_build_graph_nodes_and_edges():
    g = build_graph(EVENTS, apex="x")
    ids = {n["id"] for n in g["nodes"]}
    assert "target:x" in ids and "host:api.x" in ids
    assert {"e1", "e2", "e3"} <= ids            # event nodes present
    edges = {(e["source"], e["target"], e["kind"]) for e in g["edges"]}
    assert ("e1", "e2", "causal") in edges       # parent link
    assert ("host:api.x", "e1", "containment") in edges
    assert ("target:x", "host:api.x", "containment") in edges


def test_build_graph_is_deterministic():
    assert build_graph(EVENTS, apex="x") == build_graph(EVENTS, apex="x")


def test_build_graph_tolerates_dangling_parent():
    g = build_graph([{"id": "e9", "parent": "nope", "ts": "t", "host": "a.x",
                      "phase": "hunt", "type": "finding", "detail": {}}], apex="x")
    # dangling parent must not create a causal edge to a non-existent node
    assert all(e["kind"] != "causal" for e in g["edges"])
