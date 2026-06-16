"""Walk all sources -> RawAsset list -> raw_inventory.json."""
from __future__ import annotations

import json
import sys
from dataclasses import asdict
from pathlib import Path

from amaterasu.arsenal.config import RAW_INVENTORY, SOURCES, WORKSPACE
from amaterasu.arsenal.models import RawAsset
from amaterasu.arsenal.parsers import (
    parse_command, parse_markdown_doc, parse_redteam_skill, parse_yaml_skill,
    infer_vuln_class, _read,
)


def _first_para(text: str) -> str | None:
    import re
    m = re.search(r"^#\s+(.+)$", text, re.M)
    body = text[m.end():] if m else text
    para = next((p.strip() for p in re.split(r"\n\s*\n", body) if p.strip()), None)
    return " ".join(para.split()) if para else None


def parse_tool_dir(path: Path, source: str, short: str,
                   category: str | None, kind: str) -> RawAsset:
    desc = None
    readmes = sorted(path.glob("README*"))
    if readmes:
        desc = _first_para(_read(readmes[0]))
    return RawAsset(
        id=f"{short}/{path.name}", source=source, path=str(path), name=path.name,
        description=desc, vuln_class=infer_vuln_class(f"{path.name} {desc or ''}"),
        category=category, has_code=True, has_tooling=True, kind=kind)


def parse_script(path: Path, source: str, short: str,
                 category: str | None, kind: str) -> RawAsset:
    return RawAsset(
        id=f"{short}/{path.stem}", source=source, path=str(path), name=path.stem,
        description=None, vuln_class=infer_vuln_class(path.stem),
        category=category, has_code=True, has_tooling=True, kind=kind)


PARSERS = {
    "yaml_skill": parse_yaml_skill,
    "redteam_skill": parse_redteam_skill,
    "markdown_doc": parse_markdown_doc,
    "command": parse_command,
    "tool_dir": parse_tool_dir,
    "script_file": parse_script,
}


def walk(sources=SOURCES, workspace: Path = WORKSPACE) -> list[RawAsset]:
    assets: list[RawAsset] = []
    for entry in sources:
        root = workspace / entry["root"]
        if not root.exists():
            continue
        fn = PARSERS[entry["parser"]]
        if entry["parser"] == "tool_dir":
            paths = [p for p in sorted(root.iterdir()) if p.is_dir()]
        else:
            paths = sorted(root.glob(entry["glob"]))
        for p in paths:
            try:
                assets.append(fn(p, entry["source"], entry["short"],
                                 entry.get("category"), entry.get("kind", "skill")))
            except Exception as exc:  # never let one bad asset abort the walk
                print(f"skip {p}: {type(exc).__name__}: {exc}", file=sys.stderr)
    # de-dup by id (first wins), then sort for stable output
    seen: dict[str, RawAsset] = {}
    for a in assets:
        seen.setdefault(a.id, a)
    return sorted(seen.values(), key=lambda a: a.id)


def write_inventory(assets: list[RawAsset]) -> None:
    RAW_INVENTORY.parent.mkdir(parents=True, exist_ok=True)
    RAW_INVENTORY.write_text(
        json.dumps([asdict(a) for a in assets], indent=2) + "\n", encoding="utf-8")


def main() -> None:
    assets = walk()
    write_inventory(assets)
    by_source: dict[str, int] = {}
    for a in assets:
        by_source[a.source] = by_source.get(a.source, 0) + 1
    print(f"Extracted {len(assets)} assets -> {RAW_INVENTORY}")
    for src, n in sorted(by_source.items()):
        print(f"  {src}: {n}")


if __name__ == "__main__":
    main()
