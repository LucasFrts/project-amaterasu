"""Deterministic: analyst RAG hits → RunMemory records so the hunter PULLS them
via recall instead of receiving a prompt dump (spec §4). The analyst ranking is
preserved (still runs); only its delivery changes from push to pull."""
from __future__ import annotations

import json

from amaterasu.agent.memory.record import MemoryRecord


def _claim(hit: dict) -> str:
    for k in ("cve", "ref", "title", "skill", "source"):
        v = hit.get(k)
        if v:
            return str(v)
    return "intel"


def intel_records(host: str, vuln_class: str, intel: list[dict]) -> list[MemoryRecord]:
    out = []
    for hit in intel or []:
        if not isinstance(hit, dict):
            continue
        out.append(MemoryRecord(
            host=host or "", vuln_class=vuln_class or "", kind="intel",
            claim=_claim(hit), text=json.dumps(hit, default=str, sort_keys=True)[:800],
            ts=""))
    return out
