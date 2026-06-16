"""Validate manifest.yaml: schema, orphans, impact-first coverage."""
from __future__ import annotations

import json
import sys

import yaml

from amaterasu.arsenal.config import (
    HIGH_IMPACT_CLASSES, MANIFEST, RAW_INVENTORY,
)
from amaterasu.arsenal.models import DECISIONS

_REQUIRED = ("id", "decision", "members")


def _base(member: str) -> str:
    """Strip a '#section' suffix from a member reference."""
    return member.split("#", 1)[0]


def validate_schema(caps: list[dict]) -> list[str]:
    errors: list[str] = []
    for cap in caps:
        cid = cap.get("id", "<no-id>")
        for key in _REQUIRED:
            if not cap.get(key):
                errors.append(f"{cid}: missing required field '{key}'")
        decision = cap.get("decision")
        if decision not in DECISIONS:
            errors.append(f"{cid}: bad decision '{decision}'")
        tier = cap.get("impact_tier")
        if tier is not None and tier not in (0, 1, 2, 3):
            errors.append(f"{cid}: impact_tier {tier} not in 0..3")
        members = {_base(m) for m in cap.get("members", [])}
        canonical = cap.get("canonical")
        if decision and decision != "drop":
            if not canonical:
                errors.append(f"{cid}: decision '{decision}' needs a canonical")
            elif _base(canonical) not in members:
                errors.append(f"{cid}: canonical '{canonical}' not in members")
        for mf in cap.get("merge_from") or []:
            if _base(mf) not in members:
                errors.append(f"{cid}: merge_from '{mf}' not in members")
    return errors


def find_orphans(caps: list[dict], raw_ids: set[str]) -> list[str]:
    covered = {_base(m) for cap in caps for m in cap.get("members", [])}
    return sorted(raw_ids - covered)


def coverage_gaps(caps: list[dict]) -> list[str]:
    """High-impact vuln classes with no adopted/merged/rewritten capability."""
    covered: set[str] = set()
    for cap in caps:
        if cap.get("decision") in ("adopt", "merge", "rewrite") and cap.get("vuln_class"):
            covered.add(cap["vuln_class"])
    return sorted(HIGH_IMPACT_CLASSES - covered)


def load_capabilities(path=MANIFEST) -> list[dict]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return data.get("capabilities", [])


def _load_raw_ids() -> set[str]:
    if not RAW_INVENTORY.exists():
        return set()
    return {a["id"] for a in json.loads(RAW_INVENTORY.read_text())}


def main(argv: list[str] | None = None) -> int:
    strict = argv is not None and "--strict" in argv
    caps = load_capabilities()
    errors = validate_schema(caps)
    orphans = find_orphans(caps, _load_raw_ids())
    gaps = coverage_gaps(caps)

    print(f"Capabilities: {len(caps)}")
    print(f"Schema errors: {len(errors)}")
    for e in errors:
        print(f"  ERR {e}")
    print(f"Orphan raw assets (in no cluster): {len(orphans)}")
    for o in orphans:
        print(f"  ORPHAN {o}")
    print(f"High-impact coverage gaps: {gaps or 'none'}")

    failed = bool(errors or orphans) or (strict and bool(gaps))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
