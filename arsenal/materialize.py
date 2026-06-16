"""Materialize manifest capabilities into a unified skill corpus."""
from __future__ import annotations

import re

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
