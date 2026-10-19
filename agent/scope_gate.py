"""Scope gate (reuses cbb ScopeChecker) + deterministic post-PoC scope audit."""
from __future__ import annotations

import importlib.util
import ipaddress
import re
from urllib.parse import urlparse

from amaterasu.agent.config import SCOPE_CHECKER


def _host_only(host_or_url: str) -> str:
    try:
        h = host_or_url if "://" in host_or_url else "https://" + host_or_url
        return (urlparse(h).hostname or "").strip()
    except ValueError:
        return ""


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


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
        if self._checker.is_in_scope(host_or_url):
            return True
        # Loopback-IP <-> localhost equivalence. The vendored cbb ScopeChecker
        # cannot match bare IPs, so a tool that resolves localhost->127.0.0.1 (or
        # targets ::1) is wrongly DENIED even when localhost is in scope — which
        # breaks loopback/self-hosted hunting. A loopback address never leaves the
        # host, so treat it as localhost: allow IFF localhost is itself in scope.
        # Fail-closed for every non-loopback IP (no CIDR widening, no new hosts).
        host = _host_only(host_or_url)
        if host and _is_loopback(host) and self._checker.is_in_scope("https://localhost"):
            return True
        return False


_HOST_RE = re.compile(r"https?://([^/\s\"')]+)")
# Also catch hosts smuggled via a Host: header (SSRF / host-header pivots that
# never appear as a scheme'd URL), e.g. `curl -H "Host: evil.com" https://api/`.
# The negative lookbehind stops "host:" from matching inside a URL authority such
# as "localhost:3000" (which would wrongly flag the port "3000" as an OOS host and
# refuse every loopback probe) — a real header token is never preceded by a letter.
_HOSTHDR_RE = re.compile(r"(?<![A-Za-z])[Hh]ost:\s*([A-Za-z0-9._-]+)")


def scope_audit(text: str, gate: ScopeGate) -> list[str]:
    """Return the out-of-scope hostnames a PoC text touched (defense in depth)."""
    raw = list(_HOST_RE.findall(text or "")) + list(_HOSTHDR_RE.findall(text or ""))
    bad = []
    for m in raw:
        try:
            host = urlparse("https://" + m if "://" not in m else m).hostname or m
            if host and not gate.allows("https://" + host) and host not in bad:
                bad.append(host)
        except ValueError:
            # Malformed token (e.g. unbalanced '[' → urlparse "Invalid IPv6 URL").
            # Fail-closed: never crash the audit — record the raw token as a touch.
            if m and m not in bad:
                bad.append(m)
    return bad
