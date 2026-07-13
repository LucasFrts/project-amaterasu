"""Load + validate the expected-vuln manifest. Read ONLY by the oracle/runner —
never handed to the hunt agent (black-box wall)."""
from __future__ import annotations

from pathlib import Path

import yaml

_REQUIRED = ("id", "vuln_class", "endpoint_hint", "expected_phase", "challenge_key")


def load_manifest(path: str | Path) -> list[dict]:
    entries = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or []
    if not isinstance(entries, list):
        raise ValueError("manifest must be a YAML list")
    for e in entries:
        missing = [k for k in _REQUIRED if k not in e]
        if missing:
            raise ValueError(f"manifest entry {e.get('id')!r} missing keys: {missing}")
    return entries
