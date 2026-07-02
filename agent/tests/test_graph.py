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


def test_hosted_llm_and_tool_call_thread_under_host():
    # Regression: llm_call/tool_call emitted with a real host must get a
    # host->event containment edge (before the fix _current_host stayed None, so
    # these floated in a disconnected side column on the Map).
    events = [
        {"id": "l1", "parent": None, "ts": "t1", "host": "api.x", "phase": "hunt",
         "type": "llm_call", "detail": {"model": "ds-pro"}},
        {"id": "t1", "parent": None, "ts": "t2", "host": "api.x", "phase": "hunt",
         "type": "tool_call", "detail": {"tool": "rag_search"}},
    ]
    g = build_graph(events, apex="x")
    edges = {(e["source"], e["target"], e["kind"]) for e in g["edges"]}
    assert ("host:api.x", "l1", "containment") in edges
    assert ("host:api.x", "t1", "containment") in edges
    # and they carry the host so the frontend sequenceEdges lane is the host, not GLOBAL
    by_id = {n["id"]: n for n in g["nodes"]}
    assert by_id["l1"]["host"] == "api.x"
    assert by_id["t1"]["host"] == "api.x"


def test_build_graph_is_deterministic():
    assert build_graph(EVENTS, apex="x") == build_graph(EVENTS, apex="x")


def test_build_graph_tolerates_dangling_parent():
    g = build_graph([{"id": "e9", "parent": "nope", "ts": "t", "host": "a.x",
                      "phase": "hunt", "type": "finding", "detail": {}}], apex="x")
    # dangling parent must not create a causal edge to a non-existent node
    assert all(e["kind"] != "causal" for e in g["edges"])


def test_event_nodes_carry_ts_and_phase():
    g = build_graph(EVENTS, apex="x")
    by_id = {n["id"]: n for n in g["nodes"]}
    assert by_id["e3"]["ts"] == "t3"
    assert by_id["e3"]["phase"] == "fingerprint"
    # structural nodes don't need ts but must not crash
    assert by_id["host:api.x"].get("ts") is None


def test_triage_batch_label_shows_host_count():
    events = [
        {"id": "b1", "parent": "l1", "ts": "t1", "host": "a.x", "phase": "triage",
         "type": "triage_batch",
         "detail": {"batch_hosts": ["a.x", "b.x", "c.x"], "model": "ds-flash", "suspected_count": 2}},
    ]
    g = build_graph(events, apex="x")
    node = next(n for n in g["nodes"] if n["id"] == "b1")
    assert node["label"] == "group triage (3 hosts)"
