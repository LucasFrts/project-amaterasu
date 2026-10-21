"""Deterministic, zero-LLM browser probes for the fingerprint/triage stages
(SP-Lightpanda Phase 2). Same philosophy as the rest of the deterministic
pipeline (fingerprint.py, triage.py's rule-based signals): pure functions,
no agent persona, no LLM call, scope-gated by the caller, cheap.

Both probes open a browser session ONLY via the injected `backend_factory`
(default `browser_backend.get_browser_backend`) — never by constructing
`LightpandaBackend` directly, which would bypass the quota/fallback logic in
browser_backend.py. Every session is `close()`d when the probe/batch
finishes so `lightpanda_quota.record_seconds` actually fires.

Both probes fail safe: a backend/navigation error degrades to the documented
safe-default shape instead of raising, so a probe failure never crashes
recon/triage.
"""
from __future__ import annotations

from amaterasu.agent.browser_backend import get_browser_backend
from amaterasu.agent.targeturl import target_url

# Popular client-framework globals that, when present, both confirm the page
# is client-rendered AND name the framework. Kept small/testable on purpose —
# this is a cheap signal, not an exhaustive detector.
_FRAMEWORK_GLOBALS = (
    ("window.__NEXT_DATA__", "next.js"),
    ("window.__NUXT__", "nuxt"),
    ("window.__remixContext", "remix"),
)

# Generic SPA mount-point selectors. These confirm "client-rendered app" but
# don't name a specific framework.
_ROOT_SELECTORS = ("#root", "#app", "#__next", "#__nuxt")

# Below this many characters of rendered body text, a probed route is treated
# as "just the shell" (no distinct content), not genuinely JS-rendered.
_MIN_RENDERED_CHARS = 40

_SAFE_SPA_DEFAULT = {"is_spa": False, "title": "", "framework_hint": None}


def _detect_spa(backend) -> tuple[bool, str | None]:
    """Check the live page for SPA telltales. Returns (is_spa, framework_hint).
    Any evaluate() failure on one marker just skips that marker — it never
    aborts detection of the rest."""
    for expr, name in _FRAMEWORK_GLOBALS:
        try:
            if backend.evaluate(f"typeof {expr} !== 'undefined'"):
                return True, name
        except Exception:
            continue
    for sel in _ROOT_SELECTORS:
        try:
            if backend.evaluate(f"!!document.querySelector('{sel}')"):
                return True, None
        except Exception:
            continue
    return False, None


def _split_dom(dom: str) -> tuple[str, str]:
    """snapshot_dom() returns 'title\\n<body text>' (see LightpandaSession.dom_text).
    Split defensively — an empty/one-line snapshot yields an empty body."""
    lines = (dom or "").splitlines()
    title = lines[0].strip() if lines else ""
    body = "\n".join(lines[1:]).strip()
    return title, body


def spa_detector(host: str, backend_factory=get_browser_backend) -> dict:
    """One cheap browser round-trip to decide whether a thin/empty-200 host is
    really a client-rendered SPA, before anything escalates to the vision-LLM
    `amaterasu-explore` agent. Deterministic — no LLM call.

    Returns {"is_spa": bool, "title": str, "framework_hint": str | None}.
    Degrades to the all-false/empty default on ANY failure (backend open,
    navigation, or an unexpected error) — a probe failure must never crash
    recon/triage, and reads just like "not an SPA" for a thin host, which is
    the acceptable fail-safe here (the existing deterministic signals already
    feed triage's suspected-class merge; an under-confident signal there is
    cheap, not dangerous)."""
    try:
        backend = backend_factory()
    except Exception:
        return dict(_SAFE_SPA_DEFAULT)
    try:
        backend.navigate(target_url(host))
        title, _ = _split_dom(backend.snapshot_dom())
        is_spa, framework_hint = _detect_spa(backend)
        return {"is_spa": is_spa, "title": title, "framework_hint": framework_hint}
    except Exception:
        return dict(_SAFE_SPA_DEFAULT)
    finally:
        try:
            backend.close()
        except Exception:
            pass


def endpoint_liveness_batch(urls: list[str], backend_factory=get_browser_backend,
                            cap: int = 8) -> list[dict]:
    """For up to `cap` candidate endpoints (katana/gau output) whose plain-httpx
    status looked ambiguous (e.g. an SPA catch-all returning 200 for almost any
    path with a near-identical body), check with ONE shared browser session
    whether the route actually renders something distinct. Deterministic — no
    LLM call. The session is opened once and reused across every URL, then
    closed once at the end — never one open/close per URL.

    Returns one entry per URL actually probed (at most `cap`, even if more
    `urls` were passed in — silently capped, never an error):
    [{"url": str, "js_rendered": bool, "rendered_title": str}, ...]

    A single URL's navigation failure is skipped (safe-default entry for that
    URL; the rest of the batch continues). A failure to open the backend at
    all returns [] rather than raising."""
    targets = [u for u in (urls or []) if u][:cap]
    if not targets:
        return []
    try:
        backend = backend_factory()
    except Exception:
        return []

    out: list[dict] = []
    try:
        for url in targets:
            try:
                backend.navigate(url)
                title, body = _split_dom(backend.snapshot_dom())
                out.append({"url": url, "js_rendered": len(body) >= _MIN_RENDERED_CHARS,
                            "rendered_title": title})
            except Exception:
                out.append({"url": url, "js_rendered": False, "rendered_title": ""})
    finally:
        try:
            backend.close()
        except Exception:
            pass
    return out
