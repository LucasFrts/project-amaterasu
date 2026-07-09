"""Position-tracked write-back: ingest new events.jsonl records into RunMemory at
each hunt-lead boundary (spec §4.5). Idempotent (Slice-1 dedup) — the index only
avoids re-work. Fail-safe: no writer / any error → 0, never raises."""
from __future__ import annotations

from pathlib import Path

from amaterasu.agent.telemetry import parse_events


class EventDrain:
    def __init__(self, writer, events_path):
        self.writer = writer
        self.events_path = Path(events_path)
        self._pos = 0

    def drain(self) -> int:
        if self.writer is None:
            return 0
        try:
            events = parse_events(self.events_path)
            fresh = events[self._pos:]
            if not fresh:
                return 0
            n = self.writer.ingest_events(fresh)
            self._pos = len(events)
            return n
        except Exception as exc:
            print(f"memory drain: failed ({exc}) — skipped")
            return 0
