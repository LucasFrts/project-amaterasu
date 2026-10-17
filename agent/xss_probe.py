"""Deterministic reflected-XSS oracle — ground truth, not an LLM self-report.

The hunt agent is told it can drive dalfox/xsstrike via MCP, but a hunt that
never calls them (or hits a degraded arsenal container) leaves XSS candidates
resting on nothing but the model's own claim that its payload "reflected
unescaped". impact_validation.py gives authz candidates a deterministic
replay; this gives XSS candidates the equivalent: fire ONE benign marker at
the declared injection point and check the literal response body for it,
unescaped. Same technique dalfox/xsstrike run internally, just in-process so
validate's evidence never depends on the hunter remembering to invoke a tool.
Fully deterministic, fail-safe (never raises), non-destructive (no <script>,
no event handler, pure string-presence check), egress-only transport via the
existing replay.replay seam (scope + host-header gates apply as usual)."""
from __future__ import annotations

import secrets
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from amaterasu.agent import replay as replay_mod

_XSS_PHRASES = ("xss", "cross-site-scripting", "cross site scripting")


def _is_xss(vuln_class) -> bool:
    from amaterasu.agent.vuln_catalog import normalize_vuln_class
    t = normalize_vuln_class(str(vuln_class or "").strip().lower())
    return any(p in t for p in _XSS_PHRASES)


def skip_reason(cand: dict, *, send_fn) -> str | None:
    """Why xss_check will not run for this candidate, or None if it will.
    Attributable, same reasoning as impact_validation.skip_reason — a silent
    skip reads the same whether no XSS candidate ever arrived or injection-point
    extraction is broken, which is exactly how that module stayed dark before."""
    if send_fn is None:
        return "no_transport"
    if not _is_xss(cand.get("vuln_class")):
        return "not_xss"
    url = str(cand.get("url") or cand.get("endpoint") or "").strip()
    if not url:
        return "no_url"
    if _injection_point(url, cand.get("param")) is None:
        return "no_injection_point"
    return None


def _injection_point(url: str, param) -> str | None:
    """The query param to inject into: the candidate's declared `param` if
    present, else the URL's first query param. None when neither exists (a
    bare path with no param — nothing to probe without guessing)."""
    p = str(param or "").strip()
    if p:
        return p
    q = parse_qsl(urlsplit(url).query, keep_blank_values=True)
    return q[0][0] if q else None


def _probe_url(url: str, param: str, marker: str) -> str:
    parts = urlsplit(url)
    q = parse_qsl(parts.query, keep_blank_values=True)
    replaced = False
    new_q = []
    for k, v in q:
        if k == param and not replaced:
            new_q.append((k, marker))
            replaced = True
        else:
            new_q.append((k, v))
    if not replaced:
        new_q.append((param, marker))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(new_q), parts.fragment))


def xss_check(cand: dict, *, scope_gate, send_fn) -> dict | None:
    """Fire one benign marker probe and report whether it reflects unescaped.

    Returns None when the check could not run (skip, out-of-scope, refused,
    any error) — fall back to pure-LLM validate rather than injecting a
    misleading signal. Otherwise a compact verdict dict: {"ran": True,
    "reflected": bool, "escaped": bool, "marker": str, "probe_url": str}.
    `reflected=True` is strong evidence (the exact unescaped marker round-
    tripped); `escaped=True` means the app HTML-encoded it (not vulnerable to
    this simple case); neither means the marker never came back at all."""
    try:
        if not _is_xss(cand.get("vuln_class")):
            return None
        url = str(cand.get("url") or cand.get("endpoint") or "").strip()
        param = _injection_point(url, cand.get("param"))
        if not url or param is None:
            return None
        marker = "ama" + secrets.token_hex(4)
        payload = f'"><xss-{marker}>'
        probe_url = _probe_url(url, param, payload)
        instance = {"method": "GET", "url": probe_url, "headers": {}, "body": None}
        rec = replay_mod.replay(instance, identity=None, scope_gate=scope_gate,
                                send_fn=send_fn)
        if rec.get("refused") or "body" not in rec:
            return None
        body = str(rec.get("body", ""))
        reflected = payload in body
        escaped = (not reflected) and (marker in body)
        return {"ran": True, "reflected": reflected, "escaped": escaped,
                "marker": marker, "probe_url": probe_url}
    except Exception:
        return None
