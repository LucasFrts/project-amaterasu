"""Manifest persistence: resume logic + failure logging."""
from __future__ import annotations

import json
import threading
from pathlib import Path
from urllib.parse import urlparse

from amaterasu.tools.bbd_scraper.models import Post, ExtractResult, ContentSource


class Manifest:
    """Tracks which posts have been fetched; enables idempotent resume.

    A post is considered done only when its recorded content_source == "full".
    Posts that fell back to "excerpt" are retried on the next run.
    """

    def __init__(self, index_path: Path, failures_path: Path):
        self.index_path = Path(index_path)
        self.failures_path = Path(failures_path)
        self._records: dict[str, dict] = {}
        self._lock = threading.Lock()
        if self.index_path.exists():
            self._records = json.loads(self.index_path.read_text())

    def get(self, bbd_id: int) -> dict | None:
        with self._lock:
            return self._records.get(str(bbd_id))

    def needs_fetch(self, post: Post) -> bool:
        with self._lock:
            rec = self._records.get(str(post.bbd_id))
            if rec is None:
                return True
            return rec.get("content_source") != ContentSource.FULL.value

    def record(self, post: Post, result: ExtractResult, file: str,
               fetched_at: str, reason: str | None = None) -> None:
        with self._lock:
            self._records[str(post.bbd_id)] = {
                "url": post.url,
                "title": post.title,
                "source_domain": urlparse(post.url).netloc,
                "published": post.published,
                "added": post.added,
                "file": file,
                "content_source": result.content_source.value,
                "extracted_with": result.extracted_with.value,
                "word_count": result.word_count,
                "fetched_at": fetched_at,
            }
            if result.content_source == ContentSource.EXCERPT:
                self._log_failure(post, reason or "thin_content")

    def _log_failure(self, post: Post, reason: str) -> None:
        self.failures_path.parent.mkdir(parents=True, exist_ok=True)
        entry = {"bbd_id": post.bbd_id, "url": post.url, "reason": reason}
        with self.failures_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")

    def save(self) -> None:
        with self._lock:
            self.index_path.parent.mkdir(parents=True, exist_ok=True)
            self.index_path.write_text(
                json.dumps(self._records, indent=2, ensure_ascii=False)
            )
