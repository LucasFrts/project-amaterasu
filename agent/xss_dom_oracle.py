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
