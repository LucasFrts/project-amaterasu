"""Derive a stable 'you are logged in' marker from the live authenticated page.

The old session_probe fell back to a raw "login" substring test, which false-STALEs
any SPA that ships that word in its authed shell. Capture-time derivation picks a
signal that is present while authenticated (a logout control, an account element).
An explicit operator override always wins over the derived candidate."""
from __future__ import annotations


def derive_marker_js() -> str:
    """JS expression -> list[str]: logout-control text first (strongest signal),
    then short account/username element text. Empty list when nothing matches."""
    return """(() => {
  const out = [];
  const short = (s) => (s || '').replace(/\\s+/g, ' ').trim();
  const logoutRe = /\\b(log ?out|sign ?out)\\b/i;
  for (const el of document.querySelectorAll('a, button, [role=button]')) {
    const t = short(el.textContent);
    if (t && t.length <= 40 && logoutRe.test(t)) out.push(t);
  }
  for (const el of document.querySelectorAll('[data-testid*=account], [data-testid*=username], [class*=account], [class*=username]')) {
    const t = short(el.textContent);
    if (t && t.length <= 80) out.push(t);
  }
  return Array.from(new Set(out));
})()"""


def pick_live_marker(candidates: list[str], *, override: str | None = None) -> str:
    """override (when truthy) wins outright; else the first non-empty candidate;
    else '' (session_probe then uses its legacy heuristic)."""
    if override:
        return override
    for c in candidates or []:
        if isinstance(c, str) and c.strip():
            return c.strip()
    return ""
