"""Two-phase manifest: indexed records + enrichment status."""
from __future__ import annotations

import json
import threading
from dataclasses import asdict
from pathlib import Path

from amaterasu.tools.watchstack_scraper.models import CveRecord, ContentSource


class Manifest:
    """Tracks CVEs by id. A record is 'index-only' after upsert_index and
    'detail' after record_enriched. needs_enrich is True until detail.
    """

    def __init__(self, index_path: Path, failures_path: Path):
        self.index_path = Path(index_path)
        self.failures_path = Path(failures_path)
        self._records: dict[str, dict] = {}
        self._lock = threading.Lock()
        if self.index_path.exists():
            self._records = json.loads(self.index_path.read_text())

    def get(self, cve_id: str) -> dict | None:
        with self._lock:
            return self._records.get(cve_id)

    def upsert_index(self, rec: CveRecord) -> None:
        with self._lock:
            existing = self._records.get(rec.cve_id, {})
            data = asdict(rec)
            # preserve enrichment status/fields from a prior detail fetch
            data["content_source"] = existing.get(
                "content_source", ContentSource.INDEX_ONLY.value)
            for k in ("file", "word_count", "fetched_at"):
                if k in existing:
                    data[k] = existing[k]
            self._records[rec.cve_id] = data

    def record_enriched(self, cve_id: str, file: str, word_count: int,
                        fetched_at: str) -> None:
        with self._lock:
            rec = self._records.setdefault(cve_id, {})
            rec["content_source"] = ContentSource.DETAIL.value
            rec["file"] = file
            rec["word_count"] = word_count
            rec["fetched_at"] = fetched_at

    def needs_enrich(self, cve_id: str) -> bool:
        with self._lock:
            rec = self._records.get(cve_id)
            if rec is None:
                return False
            return rec.get("content_source") != ContentSource.DETAIL.value

    def pending_enrich(self) -> list[str]:
        with self._lock:
            return [cid for cid, r in self._records.items()
                    if r.get("content_source") != ContentSource.DETAIL.value]

    def log_failure(self, cve_id: str, url: str, reason: str) -> None:
        self.failures_path.parent.mkdir(parents=True, exist_ok=True)
        entry = {"cve_id": cve_id, "url": url, "reason": reason}
        with self.failures_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")

    def save(self) -> None:
        with self._lock:
            self.index_path.parent.mkdir(parents=True, exist_ok=True)
            self.index_path.write_text(
                json.dumps(self._records, indent=2, ensure_ascii=False))
