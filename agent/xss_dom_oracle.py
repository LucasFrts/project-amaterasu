"""DOM-render XSS oracle (generic, for any client-rendered SPA).

The server-body reflection check (`xss_probe`) cannot see client-rendered XSS:
a SPA writes the payload into the DOM after the HTML arrives, so a body that does
not contain the marker can still execute it. This oracle confirms over the LIVE
page instead.

CONFIRMATION REQUIRES A REAL EXECUTION SIDE-EFFECT, never reflection-in-text.
The classic DOM-XSS false positive is "the marker string is present in the
rendered DOM / a11y tree, therefore it executed" — that is REFLECTION, not
execution (an inert custom element `<xss-MARKER>`, an escaped entity, or plain
text all put the marker in the DOM while running NOTHING). So this oracle never
inspects DOM/HTML/a11y text for the marker. It fires a benign payload that, WHEN
IT EXECUTES, produces an observable side-effect in the page's JS context — it
sets a unique `window` global to a unique token — and then reads that side-effect
back via the browser's `Runtime.evaluate` seam. Reflection cannot set the global,
so reflection can never confirm. This is FP-safe by construction.

The browser is NOT built here. `dom_oracle_fn(url, probe)` is an injected seam
(mirrors `xss_probe`'s `send_fn`): a fake in tests, and in a real run the
browser-backend adapter (`browser_backend.make_dom_oracle`). `probe` is an opaque
execution descriptor `{"global": <js global name>, "expect": <unique token>}`.
The seam navigates a scope-gated browser to `url` and returns a side-effect
report `{"global_set": bool, "console_seen": bool, "dialog_fired": bool}` (any
true channel == executed), or `None` when no backend is available / on error.
`None` always reads as "unknown", never a confirmation.
"""
from __future__ import annotations

import secrets

_EXEC_PREFIX = "__amat_xss_"


def _exec_global(nonce: str) -> str:
    """The unique `window` global the benign payload sets when it executes."""
    return f"{_EXEC_PREFIX}{nonce}__"


def _exec_payload(gname: str, token: str) -> str:
    """A BENIGN, non-destructive execution-proof payload.

    It breaks out of an attribute/tag and fires an `onerror` handler that assigns
    a unique token to a unique `window` global — no attack, no DOM/state change,
    no network beyond a 404 on the bogus `src`. An `onerror` handler executes even
    when the markup is injected via `innerHTML` (where a `<script>` element would
    NOT run), which is exactly the client-side SPA sink the server-body reflection
    probe is structurally blind to. The assigned token is read back out-of-band via
    the page's JS context (`Runtime.evaluate`), so confirmation depends on
    EXECUTION, never on the payload text appearing anywhere in the DOM."""
    return f"\"><img src=x onerror=\"window['{gname}']='{token}'\">"


def _executed(snap: dict) -> bool:
    """Any observed EXECUTION side-effect -> executed. Deliberately reads ONLY the
    side-effect channels (global set / console nonce / real dialog). It never looks
    at reflected text — reflection is not execution."""
    return bool(snap.get("global_set") or snap.get("console_seen")
                or snap.get("dialog_fired"))


def dom_marker_executed(url: str, probe, *, dom_oracle_fn=None) -> bool | None:
    """Did the benign payload EXECUTE in the live page at `url`?

    `probe` is the opaque execution descriptor forwarded to the backend.
    `True`  — an execution side-effect was observed via CDP (the global holds the
              expected token, a console nonce landed, or a real dialog fired).
    `False` — the page loaded but NO execution side-effect was observed (reflected
              text alone is NOT execution and is never inspected here).
    `None`  — no backend / error (`dom_oracle_fn` missing or returned None):
              UNKNOWN, never a false confirm.
    Never raises."""
    if dom_oracle_fn is None:
        return None
    try:
        snap = dom_oracle_fn(url, probe)
    except Exception:
        return None
    if not isinstance(snap, dict):
        return None
    return _executed(snap)


def skip_reason(cand: dict, *, dom_oracle_fn) -> str | None:
    """Why xss_dom_check will not run for this candidate, or None if it will.
    Attributable, same reasoning as xss_probe.skip_reason — a silent skip reads
    the same whether no XSS candidate ever arrived, there is no browser backend,
    or injection-point extraction is broken (which is exactly how xss_probe and
    impact_validation stayed dark before they got this telemetry)."""
    # Injection-point extraction is shared with the server-body probe — a DOM-XSS
    # lead is injected at the same place (a query key or an unresolved path
    # template), just confirmed by live EXECUTION instead of the raw body.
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
    """Live-execution confirmation for a client-side / SPA XSS candidate.

    Mirrors `xss_probe.xss_check`, but confirms by OBSERVED EXECUTION in a real
    browser instead of server-body reflection — the only path that can confirm a
    client-rendered XSS the server-body oracle is blind to (the payload lands in
    the DOM after the HTML arrives, so a body missing the marker can still run it).
    Fires ONE benign, non-destructive execution-proof payload (an `onerror` that
    sets a unique `window` global to a unique token — no attack, no state change)
    and navigates a scope-gated browser to it, then reads the side-effect back.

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
        nonce = secrets.token_hex(8)
        token = secrets.token_hex(8)        # read-back sentinel; NOT in the probe
        gname = _exec_global(nonce)         # readback expr, so a source-echoing
        payload = _exec_payload(gname, token)  # evaluate can never false-confirm.
        probe_url = _probe_url(url, kind, key, payload)
        # Re-gate the fully-built probe URL (defense in depth — a crafted param
        # value must never smuggle the navigation off an in-scope host).
        if not scope_gate.allows(probe_url):
            return None
        probe = {"global": gname, "expect": token}
        verdict = dom_marker_executed(probe_url, probe, dom_oracle_fn=dom_oracle_fn)
        if verdict is None:
            return None   # backend UNKNOWN — never a confirmation
        return {"ran": True, "executed": bool(verdict),
                "marker": nonce, "probe_url": probe_url}
    except Exception:
        return None
