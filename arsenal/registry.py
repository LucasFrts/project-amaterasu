"""Load + validate the curated tool registry (tools.yaml)."""
from __future__ import annotations

import yaml

from amaterasu.arsenal.config import TOOLS_YAML

SAFETY = {"passive", "active", "exploit"}
_REQUIRED = ("name", "category", "engine", "invoke", "safety", "output")
_USAGE = ("when_to_use", "what_for", "avoid_when")


def load_registry(path=TOOLS_YAML) -> list[dict]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return data.get("tools", [])


def index_by_name(tools: list[dict]) -> dict:
    return {t["name"]: t for t in tools}


def validate_registry(tools: list[dict]) -> list[str]:
    errors: list[str] = []
    for t in tools:
        name = t.get("name", "<no-name>")
        for key in _REQUIRED:
            if not t.get(key):
                errors.append(f"{name}: missing required field '{key}'")
        if t.get("safety") not in SAFETY:
            errors.append(f"{name}: bad safety '{t.get('safety')}'")
        for key in _USAGE:
            if not (t.get(key) or "").strip():
                errors.append(f"{name}: missing usage context '{key}'")
        if t.get("target_arg") and "{target}" not in (t.get("invoke") or ""):
            errors.append(f"{name}: target_arg set but invoke has no '{{target}}' placeholder")
    return errors
