"""Deterministic events.jsonl → memory ingestion. ZERO LLM. Known hunt events map
to a typed claim/text; unknown kinds fall back to a generic summary (so new SP4
event kinds still land); pure-telemetry noise is skipped. Never raises (spec §6)."""
from __future__ import annotations

import json

from amaterasu.agent.memory.record import MemoryRecord
from amaterasu.agent.telemetry import parse_events

# Events with no hunt semantics — pure telemetry/noise. Skipped.
_SKIP_TYPES = {"heartbeat", "llm_call", "tool_call", "phase"}


def _detail_str(detail: dict, *keys) -> str:
    for k in keys:
        v = detail.get(k)
        if v:
            return str(v)
    return ""


def record_for_event(evt: dict) -> MemoryRecord | None:
    if not isinstance(evt, dict):
        return None
    etype = str(evt.get("type", ""))
    if etype in _SKIP_TYPES:
        return None
    detail = evt.get("detail")
    if not isinstance(detail, dict):
        detail = {}
    host = evt.get("host") or ""
    ts = evt.get("ts") or ""
    eid = str(evt.get("id", ""))
    vuln_class = _detail_str(detail, "vuln_class")
    if not vuln_class:
        leads = detail.get("leads")
        if isinstance(leads, (list, tuple)) and leads:
            vuln_class = str(leads[0])
    # claim = the stable identifying summary; text = the fuller narrative line.
    claim = _detail_str(detail, "reason", "action", "kill_reason", "note",
                        "claim") or etype
    text = json.dumps({**detail, "type": etype}, default=str, sort_keys=True)[:800]
    return MemoryRecord(host=host, vuln_class=vuln_class, kind=etype,
                        claim=claim, text=text, ts=ts, source_event_id=eid)


class MemoryWriter:
    def __init__(self, store):
        self.store = store

    def ingest_event(self, evt: dict) -> bool:
        rec = record_for_event(evt)
        if rec is None:
            return False
        self.store.add([rec])
        return True

    def ingest_events(self, events: list[dict]) -> int:
        recs = [r for r in (record_for_event(e) for e in events) if r is not None]
        if recs:
            self.store.add(recs)
        return len(recs)

    def ingest_path(self, events_path) -> int:
        return self.ingest_events(parse_events(events_path))


class _NullStore:
    """No-op store — never embeds, never touches chroma or the network."""

    def add(self, records) -> None:
        return None


class NullMemoryWriter:
    """Explicit no-op writer for --mock and tests. Injected instead of relying on
    build_run_memory's fail-safe so the offline/no-network guarantee is a stated
    contract, not an accident of the embedder happening to fail (spec §6)."""

    store = _NullStore()

    def ingest_event(self, evt: dict) -> bool:
        return False

    def ingest_events(self, events: list[dict]) -> int:
        return 0

    def ingest_path(self, events_path) -> int:
        return 0
