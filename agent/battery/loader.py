"""Load + validate battery templates from YAML; match them to a host.

Loading is fail-soft at the directory level (a malformed file is skipped and
logged, never crashes the battery) but fail-closed at the file level
(`load_template_file` raises on a missing required field).
"""

from __future__ import annotations

import logging
from pathlib import Path

import yaml

from .schema import Match, OracleSpec, Send, Template

log = logging.getLogger("amaterasu.battery.loader")

_TEMPLATE_ROOT = Path(__file__).resolve().parent / "templates"
_REQUIRED = ("id", "vuln_class", "send", "oracle")


def load_template_file(path: Path) -> Template:
    """Parse one template YAML into a Template. Raise ValueError if malformed."""
    raw = yaml.safe_load(Path(path).read_text())
    if not isinstance(raw, dict):
        raise ValueError(f"template {path}: not a mapping")
    missing = [k for k in _REQUIRED if k not in raw]
    if missing:
        raise ValueError(f"template {path}: missing required field(s) {missing}")

    m = raw.get("match") or {}
    s = raw["send"] or {}
    o = raw["oracle"] or {}
    if not isinstance(s, dict) or not isinstance(o, dict):
        raise ValueError(f"template {path}: send/oracle must be mappings")

    match = Match(
        tech_sig=list(m.get("tech_sig") or ["*"]),
        param_profile=list(m.get("param_profile") or []),
        path_profile=list(m.get("path_profile") or []),
    )
    send = Send(
        method=str(s.get("method", "GET")).upper(),
        inject_at=str(s.get("inject_at", "param")),
        payload_ref=s.get("payload_ref"),
        payload=s.get("payload"),
        content_type=s.get("content_type"),
        header_name=s.get("header_name"),
    )
    oracle = OracleSpec(
        type=str(o.get("type", "diff")),
        expect=o.get("expect"),
        marker=o.get("marker"),
        confirm=list(o.get("confirm") or []),
    )
    return Template(
        id=str(raw["id"]),
        vuln_class=str(raw["vuln_class"]),
        match=match,
        send=send,
        oracle=oracle,
        impact_tier=str(raw.get("impact_tier", "medium")),
        tier=str(raw.get("tier", "weak")),
        safety=str(raw.get("safety", "read-only")),
    )


def load_templates(root: Path | None = None) -> list[Template]:
    """Load every *.yaml template under `root` (default: bundled templates/).

    Malformed files are skipped with a log line, not raised.
    """
    base = Path(root) if root is not None else _TEMPLATE_ROOT
    out: list[Template] = []
    for path in sorted(base.rglob("*.yaml")):
        try:
            out.append(load_template_file(path))
        except Exception as exc:  # noqa: BLE001 - fail-soft per-file
            log.warning("skipping malformed template %s: %s", path, exc)
    return out
