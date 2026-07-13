"""Generate per-vuln-class Juice Shop manifests from a /api/Challenges snapshot.
Impact is solved-flag-gated, so an entry needs only id/vuln_class/challenge_key;
endpoint_hint is optional and hand-added later. Run (target up):
    python3 -m amaterasu.eval.gen_juiceshop_specs   # writes eval/specs/juice-shop/*.yaml
"""
from __future__ import annotations

import json
import re
import urllib.request
from pathlib import Path

import yaml

_HERE = Path(__file__).resolve().parent


def _slug(cat: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", cat.lower()).strip("-")


def _id(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def gen_specs(challenges: list[dict], *, max_stars: int = 3) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for c in challenges:
        if int(c.get("difficulty", 99)) > max_stars:
            continue
        cat = c.get("category", "misc")
        entry = {"id": _id(c["name"]), "vuln_class": _slug(cat),
                 "expected_phase": "hunt", "challenge_key": c["name"],
                 "difficulty": int(c.get("difficulty", 0))}
        out.setdefault(_slug(cat), []).append(entry)
    return out


def main() -> int:
    base = "http://localhost:3000"
    data = json.loads(urllib.request.urlopen(base + "/api/Challenges", timeout=10).read())["data"]
    specs = gen_specs(data, max_stars=3)
    out_dir = _HERE / "specs" / "juice-shop"
    out_dir.mkdir(parents=True, exist_ok=True)
    for slug, entries in sorted(specs.items()):
        (out_dir / f"{slug}.yaml").write_text(
            yaml.safe_dump(entries, sort_keys=False), encoding="utf-8")
    total = sum(len(v) for v in specs.values())
    print(f"wrote {len(specs)} category files, {total} challenges to {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
