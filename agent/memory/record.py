"""A single memory record: the semantic/narrative unit stored in a tier. The
fingerprint (host|vuln_class|claim) is the Chroma id so re-ingesting the same
claim upserts in place — dedup by construction (spec §2.2)."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass


@dataclass
class MemoryRecord:
    host: str
    vuln_class: str
    kind: str
    claim: str
    text: str
    ts: str
    app_fingerprint: str = ""
    source_event_id: str = ""

    def fingerprint(self) -> str:
        key = "|".join(s.strip().lower() for s in
                       (self.host, self.vuln_class, self.claim))
        # NOTE: plain "|" join is safe while host/vuln_class/claim are controlled; when claim sources broaden (Slice 2/3), switch to per-field hashing to remove any "|"-collision risk.
        return hashlib.sha256(key.encode("utf-8")).hexdigest()

    def to_metadata(self) -> dict:
        return {
            "host": self.host or "",
            "vuln_class": self.vuln_class or "",
            "kind": self.kind or "",
            "claim": self.claim or "",
            "ts": self.ts or "",
            "app_fingerprint": self.app_fingerprint or "",
            "source_event_id": self.source_event_id or "",
        }

    @staticmethod
    def from_hit(document: str, meta: dict, distance: float) -> dict:
        return {
            "host": meta.get("host", ""),
            "vuln_class": meta.get("vuln_class", ""),
            "kind": meta.get("kind", ""),
            "claim": meta.get("claim", ""),
            "text": document,
            "ts": meta.get("ts", ""),
            "app_fingerprint": meta.get("app_fingerprint", ""),
            "distance": distance,
        }
