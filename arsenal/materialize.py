"""Materialize manifest capabilities into a unified skill corpus."""
from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

from amaterasu.arsenal.config import MANIFEST, RAW_INVENTORY, SKILLS_DIR

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

_FM_RE = re.compile(r"^---\n.*?\n---\n(.*)$", re.S)


def extract_body(text: str) -> str:
    """Return the markdown body, stripping a leading YAML frontmatter block."""
    m = _FM_RE.match(text)
    return (m.group(1).lstrip("\n") if m else text).rstrip()


def norm_hash(body: str) -> str:
    """Whitespace-collapsed hash for byte-identical dedup."""
    import hashlib
    norm = " ".join(body.split())
    return hashlib.sha1(norm.encode("utf-8")).hexdigest()


def base_id(member_id: str) -> str:
    """Strip a '#section' suffix from a member reference."""
    return member_id.split("#", 1)[0]


def _q(value: str) -> str:
    """Double-quote a string for YAML, escaping backslashes then quotes."""
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _safe(member_id: str) -> str:
    return member_id.replace("/", "-").replace("#", "-")


def _tags(vuln_class) -> str:
    return f"[{vuln_class}]" if vuln_class else "[]"


def render_skill(cap: dict, description: str | None, body: str) -> str:
    front = [
        "---",
        f"name: {cap['id']}",
        f"description: {_q(description or '')}",
        f"capability_id: {cap['id']}",
        f"doc_id: {cap['id']}",
        f"category: {cap.get('category') or 'null'}",
        f"vuln_class: {cap.get('vuln_class') or 'null'}",
        f"impact_tier: {cap['impact_tier']}",
        f"decision: {cap['decision']}",
        f"canonical: {cap['canonical']}",
        "sources:",
    ]
    front += [f"  - {m}" for m in cap.get("members", [])]
    front += [f"tags: {_tags(cap.get('vuln_class'))}", "---", ""]
    return "\n".join(front) + body.rstrip() + "\n"


def render_source(cap: dict, member_id: str, body: str) -> str:
    front = [
        "---",
        f"name: {_q(cap['id'] + ' · ' + member_id)}",
        f"capability_id: {cap['id']}",
        f"doc_id: {cap['id']}__{_safe(member_id)}",
        f"source_id: {member_id}",
        f"vuln_class: {cap.get('vuln_class') or 'null'}",
        f"impact_tier: {cap['impact_tier']}",
        f"tags: {_tags(cap.get('vuln_class'))}",
        "---",
        "",
    ]
    return "\n".join(front) + body.rstrip() + "\n"


def _resolve_body(member_id: str, inventory: dict) -> tuple[str | None, dict | None]:
    # A '#section' anchor (e.g. bughunter/hunt-rce#cmd-injection) is intentionally
    # coalesced to its base doc via base_id — we materialize the whole source, not
    # a sub-section. So two capabilities sharing a base (rce-injection /
    # command-injection) carry the same body under distinct doc_ids + impact tiers.
    entry = inventory.get(base_id(member_id))
    if not entry:
        return None, None
    path = Path(entry["path"])
    if not path.exists() or path.is_dir():
        return None, entry
    return extract_body(path.read_text(encoding="utf-8", errors="replace")), entry


def materialize_capability(cap: dict, inventory: dict, skills_dir: Path) -> tuple[int, int, int]:
    """Write SKILL.md (+ distinct sources/) for one capability.
    Returns (skills_written, sources_written, members_deduped)."""
    if cap.get("decision") == "drop":
        return (0, 0, 0)
    cap_dir = skills_dir / cap["id"]
    if cap_dir.exists():
        shutil.rmtree(cap_dir)          # clean rewrite -> idempotent
    cap_dir.mkdir(parents=True)

    canon_body, canon_entry = _resolve_body(cap["canonical"], inventory)
    description = (canon_entry or {}).get("description")
    (cap_dir / "SKILL.md").write_text(
        render_skill(cap, description, canon_body or ""), encoding="utf-8")

    written, deduped = 0, 0
    seen = {norm_hash(canon_body or "")}
    merge_from = cap.get("merge_from") or []
    if merge_from:
        sdir = cap_dir / "sources"
        sdir.mkdir()
        for mid in merge_from:
            body, _ = _resolve_body(mid, inventory)
            if body is None:
                continue
            h = norm_hash(body)
            if h in seen:
                deduped += 1
                continue
            seen.add(h)
            (sdir / f"{_safe(mid)}.md").write_text(
                render_source(cap, mid, body), encoding="utf-8")
            written += 1
        if written == 0:
            sdir.rmdir()                # no distinct sources -> drop empty dir
    return (1, written, deduped)


def materialize_all(manifest_path: Path = MANIFEST,
                    inventory_path: Path = RAW_INVENTORY,
                    skills_dir: Path = SKILLS_DIR,
                    limit: int | None = None) -> int:
    caps = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))["capabilities"]
    inventory = {a["id"]: a for a in json.loads(inventory_path.read_text())}
    skills_dir.mkdir(parents=True, exist_ok=True)
    n_skills = n_sources = n_dedup = 0
    for cap in caps:
        if cap.get("decision") == "drop":
            continue
        s, src, dd = materialize_capability(cap, inventory, skills_dir)
        n_skills += s
        n_sources += src
        n_dedup += dd
        if limit is not None and n_skills >= limit:
            break
    print(f"Materialized {n_skills} skills, {n_sources} source docs, "
          f"{n_dedup} members deduped -> {skills_dir}")
    return n_skills


def main(argv: list[str] | None = None) -> None:
    import argparse
    p = argparse.ArgumentParser(prog="amaterasu.arsenal.materialize",
                                description="Materialize manifest capabilities into skills.")
    p.add_argument("--limit", type=int, default=None)
    args = p.parse_args(argv)
    materialize_all(limit=args.limit)


if __name__ == "__main__":
    main()
