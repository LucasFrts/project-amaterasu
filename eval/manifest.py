"""Load + validate the expected-vuln manifest (a file, or a directory of per-
category *.yaml). Read ONLY by the oracle/runner — never handed to the hunt agent."""
from __future__ import annotations

from pathlib import Path

import yaml

_REQUIRED = ("id", "vuln_class", "expected_phase", "challenge_key")


def _load_file(path: Path) -> list[dict]:
    entries = yaml.safe_load(path.read_text(encoding="utf-8")) or []
    if not isinstance(entries, list):
        raise ValueError(f"{path}: manifest must be a YAML list")
    for e in entries:
        missing = [k for k in _REQUIRED if k not in e]
        if missing:
            raise ValueError(f"manifest entry {e.get('id')!r} missing keys: {missing}")
    return entries


def load_manifest(path: str | Path) -> list[dict]:
    p = Path(path)
    if p.is_dir():
        out: list[dict] = []
        for f in sorted(p.glob("*.yaml")):
            out.extend(_load_file(f))
        return out
    return _load_file(p)
