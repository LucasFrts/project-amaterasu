"""Scope gate (reuses cbb ScopeChecker) + deterministic post-PoC scope audit."""
from __future__ import annotations

import importlib.util
import re
from urllib.parse import urlparse

from amaterasu.agent.config import SCOPE_CHECKER


def _load_scope_checker_cls():
    spec = importlib.util.spec_from_file_location("cbb_scope_checker", SCOPE_CHECKER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.ScopeChecker


class ScopeGate:
    def __init__(self, in_patterns: list[str], out_patterns: list[str] | None = None):
        self.in_patterns = in_patterns
        self._checker = _load_scope_checker_cls()(in_patterns, out_patterns or [])

    def allows(self, host_or_url: str) -> bool:
        return self._checker.is_in_scope(host_or_url)


_HOST_RE = re.compile(r"https?://([^/\s\"')]+)")


def scope_audit(text: str, gate: ScopeGate) -> list[str]:
    """Return the out-of-scope hostnames a PoC text touched (defense in depth)."""
    bad = []
    for m in _HOST_RE.findall(text or ""):
        host = urlparse("https://" + m if "://" not in m else m).hostname or m
        if not gate.allows("https://" + host) and host not in bad:
            bad.append(host)
    return bad
