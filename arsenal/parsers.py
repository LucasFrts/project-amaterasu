"""Per-source-layout parsers turning an asset file into a RawAsset. PURE."""
from __future__ import annotations

import re
from pathlib import Path

import yaml

from amaterasu.arsenal.models import RawAsset
from amaterasu.rag.tag import tag_document

_YAML_FM = re.compile(r"^---\n(.*?)\n---\n(.*)$", re.S)


def infer_vuln_class(text: str | None) -> str | None:
    """First vuln class matched by the shared C tag dictionary, or None."""
    classes, _ = tag_document("", text or "", None, None)
    return classes[0] if classes else None


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def _build(source: str, short: str, path: Path, name: str,
           description: str | None, category: str | None, kind: str,
           has_code: bool = False, has_tooling: bool = False) -> RawAsset:
    # Prefer name-only match so an incidental mention in the description
    # doesn't shadow the primary class signalled by the asset's name.
    vuln_class = infer_vuln_class(name) or infer_vuln_class(description)
    return RawAsset(
        id=f"{short}/{name}",
        source=source, path=str(path), name=name,
        description=description, vuln_class=vuln_class, category=category,
        has_code=has_code, has_tooling=has_tooling, kind=kind,
    )


def parse_yaml_skill(path: Path, source: str, short: str,
                     category: str | None, kind: str) -> RawAsset:
    text = _read(path)
    m = _YAML_FM.match(text)
    fm = {}
    if m:
        try:
            fm = yaml.safe_load(m.group(1)) or {}
        except yaml.YAMLError:
            fm = {}
    name = fm.get("name") or path.parent.name
    return _build(source, short, path, name, fm.get("description"), category, kind)


def _first_prose_para(text: str) -> str | None:
    """First prose paragraph after the H1, skipping subheading-only blocks."""
    m = re.search(r"^#\s+(.+)$", text, re.M)
    body = text[m.end():] if m else text
    for block in re.split(r"\n\s*\n", body):
        b = block.strip()
        if b and not b.startswith("#"):
            return " ".join(b.split())
    return None


def parse_redteam_skill(path: Path, source: str, short: str,
                        category: str | None, kind: str) -> RawAsset:
    text = _read(path)
    # claude-red has two layouts: YAML frontmatter (majority) and a
    # "## Metadata / ## Description" markdown block. Try frontmatter first.
    fm = _extract_frontmatter(text)
    name = fm.get("name")
    desc = fm.get("description")
    if not name:
        m = re.search(r"\*\*Skill Name\*\*:\s*(.+)", text)
        if m:
            name = m.group(1).strip()
    if not name:
        m = re.search(r"^#\s*SKILL:\s*(.+)$", text, re.M)
        name = m.group(1).strip() if m else path.parent.name
    if not desc:
        m = re.search(r"##\s*Description\s*\n+(.+?)(?:\n##|\Z)", text, re.S)
        if m:
            desc = " ".join(m.group(1).split())
    if category is None and "Skills" in path.parts:
        i = path.parts.index("Skills")
        if i + 1 < len(path.parts):
            category = path.parts[i + 1]
    return _build(source, short, path, name, desc, category, kind)


def parse_markdown_doc(path: Path, source: str, short: str,
                       category: str | None, kind: str) -> RawAsset:
    text = _read(path)
    return _build(source, short, path, path.stem, _first_prose_para(text),
                  category, kind)


_FM_DESC_RE = re.compile(r"^description:\s*(.+)$", re.M)


def _extract_frontmatter(text: str) -> dict:
    """Parse YAML frontmatter; fall back to regex for unquoted values."""
    m = _YAML_FM.match(text)
    if not m:
        return {}
    raw = m.group(1)
    try:
        return yaml.safe_load(raw) or {}
    except yaml.YAMLError:
        fm: dict = {}
        dm = _FM_DESC_RE.search(raw)
        if dm:
            fm["description"] = dm.group(1).strip()
        return fm


def parse_command(path: Path, source: str, short: str,
                  category: str | None, kind: str) -> RawAsset:
    text = _read(path)
    fm = _extract_frontmatter(text)
    return _build(source, short, path, path.stem, fm.get("description"), category, kind)
