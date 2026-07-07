"""Pure, deterministic event-log -> node/edge graph. No I/O. The graph is a
function of events.jsonl alone (single source of truth — never a stored artifact)."""
from __future__ import annotations


def _label(ev: dict) -> str:
    d = ev.get("detail") or {}
    t = ev.get("type")
    if t == "reasoning":
        return d.get("summary", "reasoning")[:80] or "reasoning"
    if t == "tool_run":
        return f"{d.get('tool', 'tool')} [{d.get('exit')}]"
    if t == "finding":
        vc = d.get("vuln_class", "finding")
        return f"{vc} ✓" if d.get("confirmed") else f"{vc} ?"
    if t == "consult":
        return f"consult: {d.get('reason', '')}"
    if t == "phase_change":
        return f"phase → {ev.get('phase')}"
    if t == "triage_batch":
        return f"group triage ({len(d.get('batch_hosts', []))} hosts)"
    if t == "lang_group":
        return f"+{d.get('variant_count', 0)} lang variants"
    return t or "event"


def build_graph(events: list[dict], *, apex: str) -> dict:
    nodes: list[dict] = []
    edges: list[dict] = []
    seen_ids: set[str] = set()
    hosts: set[str] = set()

    target_id = f"target:{apex}"
    nodes.append({"id": target_id, "type": "target", "host": None,
                  "label": apex, "data": {}})
    seen_ids.add(target_id)

    def ensure_host(h: str) -> str:
        hid = f"host:{h}"
        if h not in hosts:
            hosts.add(h)
            nodes.append({"id": hid, "type": "host", "host": h, "label": h, "data": {}})
            seen_ids.add(hid)
            edges.append({"id": f"{target_id}->{hid}", "source": target_id,
                          "target": hid, "kind": "containment"})
        return hid

    # First pass: event nodes (so causal edges can validate their endpoints).
    for ev in events:
        eid = ev.get("id")
        if not eid:
            continue
        nodes.append({"id": eid, "type": ev.get("type", "event"),
                      "host": ev.get("host"), "label": _label(ev),
                      "ts": ev.get("ts"), "phase": ev.get("phase"),
                      "data": ev.get("detail") or {}})
        seen_ids.add(eid)

    # Second pass: edges.
    for ev in events:
        eid = ev.get("id")
        if not eid:
            continue
        h = ev.get("host")
        if h:
            hid = ensure_host(h)
            edges.append({"id": f"{hid}->{eid}", "source": hid, "target": eid,
                          "kind": "containment"})
        parent = ev.get("parent")
        if parent and parent in seen_ids:
            edges.append({"id": f"{parent}->{eid}", "source": parent, "target": eid,
                          "kind": "causal"})

    return {"nodes": nodes, "edges": edges}
