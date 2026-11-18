"""DOM-render XSS oracle (generic, for any client-rendered SPA).

The server-body reflection check (`xss_probe`) cannot see client-rendered XSS:
a SPA writes the payload into the DOM after the HTML arrives, so a body that does
not contain the marker can still execute it. This oracle asserts over a RENDERED
DOM snapshot instead.

The browser is NOT built here. `dom_oracle_fn(url, marker)` is an injected seam
(mirrors `xss_probe`'s `send_fn`): a fake in tests, and in a real run the agent's
chrome-MCP rendered-DOM snapshot (or a thin CDP client). It returns
`{"dialog_fired": bool, "dom_html": str}` or `None` when no backend is available.
The assertion over that snapshot is deterministic; `None` always reads as
"unknown", never a confirmation.
"""
from __future__ import annotations

import re
import secrets


def _marker_unescaped(dom_html: str, marker: str) -> bool:
    """True when the marker sits inside a LIVE tag — a raw `<` with no intervening
    `>` before the marker (tag name / attribute / event handler). Marker that
    landed as element TEXT (`<div>...marker</div>`) or entity-escaped
    (`&lt;...marker...&gt;`) is inert -> False. This is context-scoped, so a stray
    `<` elsewhere in the snapshot neither false-confirms nor false-negates."""
    if not marker or marker not in dom_html:
        return False
    return re.search(r"<[^>]*" + re.escape(marker), dom_html) is not None


def dom_marker_executed(url: str, marker: str, *, dom_oracle_fn=None) -> bool | None:
    """Did `marker` execute in the rendered DOM at `url`?

    `True`  — a dialog/console exec fired, or the marker is present un-escaped in a
              live tag.
    `False` — the snapshot shows the marker only escaped/as text, or absent.
    `None`  — no backend / error (`dom_oracle_fn` missing or returned None):
              UNKNOWN, never a false confirm.
    Never raises."""
    if dom_oracle_fn is None:
        return None
    try:
        snap = dom_oracle_fn(url, marker)
    except Exception:
        return None
    if not isinstance(snap, dict):
        return None
    if snap.get("dialog_fired"):
        return True
    return _marker_unescaped(str(snap.get("dom_html") or ""), marker)


def skip_reason(cand: dict, *, dom_oracle_fn) -> str | None:
    """Why xss_dom_check will not run for this candidate, or None if it will.
    Attributable, same reasoning as xss_probe.skip_reason — a silent skip reads
    the same whether no XSS candidate ever arrived, there is no browser backend,
    or injection-point extraction is broken (which is exactly how xss_probe and
    impact_validation stayed dark before they got this telemetry)."""
    # Injection-point extraction is shared with the server-body probe — a DOM-XSS
    # lead is injected at the same place (a query key or an unresolved path
    # template), just asserted over the RENDERED DOM instead of the raw body.
    from amaterasu.agent.xss_probe import _injection_point, _is_xss
    if dom_oracle_fn is None:
        return "no_backend"
    if not _is_xss(cand.get("vuln_class")):
        return "not_xss"
    url = str(cand.get("url") or cand.get("endpoint") or "").strip()
    if not url:
        return "no_url"
    if _injection_point(url, cand.get("param")) is None:
        return "no_injection_point"
    return None


def xss_dom_check(cand: dict, *, scope_gate, dom_oracle_fn) -> dict | None:
    """Live DOM-render confirmation for a client-side / SPA XSS candidate.

    Mirrors `xss_probe.xss_check`, but asserts over the browser's RENDERED DOM
    instead of the raw HTTP body — the only path that can confirm a
    client-rendered XSS the server-body oracle is blind to (the payload lands in
    the DOM after the HTML arrives, so a body missing the marker can still run
    it). Fires ONE benign, non-destructive context-breaking marker
    (`"><xss-MARKER>` — no `<script>`, no event handler, no side effect; same
    inert probe `xss_probe` uses) and navigates a scope-gated browser to it.

    Scope is enforced HERE, fail-closed, BEFORE the oracle ever drives the
    browser — an out-of-scope URL returns None and nothing is navigated.

    Returns:
      {"ran": True, "executed": bool, "marker": str, "probe_url": str}
    or None when it could not run (not XSS, no injection point, out-of-scope, no
    backend, or the oracle returned UNKNOWN) — the caller falls back to the other
    evidence / pure-LLM validate rather than injecting a misleading signal.
    `executed=True` is strong evidence; it NEVER auto-confirms — the 7-Q gate
    still owns promote. Never raises."""
    from amaterasu.agent.xss_probe import _injection_point, _is_xss, _probe_url
    try:
        if dom_oracle_fn is None:
            return None
        if not _is_xss(cand.get("vuln_class")):
            return None
        url = str(cand.get("url") or cand.get("endpoint") or "").strip()
        point = _injection_point(url, cand.get("param"))
        if not url or point is None:
            return None
        # Fail-closed scope gate BEFORE building/navigating anything.
        if not scope_gate.allows(url):
            return None
        kind, key = point
        marker = "ama" + secrets.token_hex(4)
        payload = f'"><xss-{marker}>'
        probe_url = _probe_url(url, kind, key, payload)
        # Re-gate the fully-built probe URL (defense in depth — a crafted param
        # value must never smuggle the navigation off an in-scope host).
        if not scope_gate.allows(probe_url):
            return None
        verdict = dom_marker_executed(probe_url, f"xss-{marker}",
                                      dom_oracle_fn=dom_oracle_fn)
        if verdict is None:
            return None   # backend UNKNOWN — never a confirmation
        return {"ran": True, "executed": bool(verdict),
                "marker": marker, "probe_url": probe_url}
    except Exception:
        return None
