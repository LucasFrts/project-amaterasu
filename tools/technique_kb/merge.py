"""Deterministic merger for the Technique-KB build swarm.

Miner subagents write candidate entries (JSON) to `_candidates/`; this merges
them into the committed YAML corpus: schema-enforce (reuse the loader's validator),
dedup by `(canonical vuln_class, normalized payload set, oracle type)`, and write
one `<class>/<slug>.yml` per surviving entry. Deterministic + idempotent — this is
quarantined build infra, never imported by the pipeline.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import yaml

from amaterasu.agent.technique_kb import _valid_entry, coerce_vuln_class


def slugify(s: str) -> str:
    out = re.sub(r"[^a-z0-9]+", "-", str(s or "").lower()).strip("-")
    return out or "entry"


def _dedup_key(e: dict) -> tuple:
    vc = coerce_vuln_class(str(e.get("vuln_class") or ""))
    payloads = frozenset(str(p).strip() for p in (e.get("payloads") or []))
    otype = str((e.get("oracle") or {}).get("type", "")).strip().lower()
    return (vc, payloads, otype)


def merge_candidates(candidates: list[dict]) -> list[dict]:
    """Schema-valid, de-duplicated entries (first-seen wins). Never raises."""
    seen: set[tuple] = set()
    out: list[dict] = []
    for c in candidates or []:
        if not _valid_entry(c):
            continue
        k = _dedup_key(c)
        if k in seen:
            continue
        seen.add(k)
        out.append(c)
    return out


def write_entries(entries: list[dict], root: Path) -> list[Path]:
    """Write each entry to `root/<class>/<slug>.yml`. Returns the paths written."""
    root = Path(root)
    written: list[Path] = []
    for e in entries:
        vc = coerce_vuln_class(str(e.get("vuln_class") or "")) or "misc"
        d = root / vc
        d.mkdir(parents=True, exist_ok=True)
        p = d / f"{slugify(e.get('id') or e.get('title'))}.yml"
        if p.exists():
            # Two distinct entries whose id/title slugify the same must not clobber
            # each other — disambiguate with a short dedup-key hash.
            h = hashlib.sha1(repr(_dedup_key(e)).encode()).hexdigest()[:8]
            p = d / f"{slugify(e.get('id') or e.get('title'))}-{h}.yml"
        p.write_text(yaml.safe_dump(e, sort_keys=False, allow_unicode=True))
        written.append(p)
    return written


def _load_candidates(cand_dir: Path) -> list[dict]:
    out: list[dict] = []
    for p in sorted(Path(cand_dir).glob("*.json")):
        try:
            doc = json.loads(p.read_text())
        except Exception:
            continue
        out.extend(doc if isinstance(doc, list) else [doc])
    return out


def main(cand_dir: str, out_root: str) -> int:
    merged = merge_candidates(_load_candidates(Path(cand_dir)))
    write_entries(merged, Path(out_root))
    print(f"merged {len(merged)} entries -> {out_root}")
    return len(merged)


if __name__ == "__main__":
    import sys
    here = Path(__file__).resolve().parent
    repo = here.parent.parent  # package dir (amaterasu)
    main(sys.argv[1] if len(sys.argv) > 1 else str(here / "_candidates"),
         sys.argv[2] if len(sys.argv) > 2 else str(repo / "knowledge-base" / "technique-kb"))
