"""Slice 2: deterministic read-only race oracle for the validate gate.

impact_validation gives authz candidates a deterministic replay; this gives
race/anti-automation candidates the equivalent: fire a bounded READ burst at the
declared endpoint and report whether more concurrent requests succeeded than the
app should allow. Read-only by construction — `replay.burst(confirm=False)` routes
every shot through `replay()`, whose destructive gate refuses non-idempotent
methods, so this can never mutate (a mutating race stays human-run via h1-race per
ROE). Fully deterministic, fail-safe (never raises), egress-only transport. The
7-Q LLM gate still owns promote; a no-signal/null burst is grounds to reject."""
from __future__ import annotations

from amaterasu.agent import replay as replay_mod

# Phrases, not words (same discipline as impact_validation): the false-positive cost
# is real burst traffic, so match only labels that genuinely mean a concurrency race.
_RACE_PHRASES = (
    "race", "race-condition", "race condition",
    "anti-automation", "anti automation",
    "rate limit", "rate-limit", "rate limiting", "ratelimit",
)
_IDEMPOTENT = {"GET", "HEAD", "OPTIONS"}


def _is_race(vuln_class) -> bool:
    from amaterasu.agent.vuln_catalog import normalize_vuln_class
    t = normalize_vuln_class(str(vuln_class or "").strip().lower())
    return any(p in t for p in _RACE_PHRASES)


def skip_reason(cand: dict, *, send_fn) -> str | None:
    """Why race_check will not run, or None if it will. Attributable (same reason
    as impact_validation.skip_reason — a silent skip hides a broken matcher)."""
    if send_fn is None:
        return "no_transport"
    if not _is_race(cand.get("vuln_class")):
        return "not_race"
    if not str(cand.get("url") or cand.get("endpoint") or "").strip():
        return "no_url"
    method = str(cand.get("method") or "GET").strip().upper()
    if method not in _IDEMPOTENT:
        # a mutating race (POST/PUT/PATCH/DELETE) needs confirm=True and a human —
        # the read burst would have every shot refused by replay's destructive gate
        return "non_idempotent"
    return None


def _build_instance(cand: dict) -> dict | None:
    url = str(cand.get("url") or cand.get("endpoint") or "").strip()
    if not url:
        return None
    return {"method": "GET", "url": url, "headers": {}, "body": None}


def race_check(cand: dict, *, scope_gate, send_fn, executor=None) -> dict | None:
    """Fire one bounded read burst; return {"ran": True, "verdict": <burst dict>}
    or None when it could not run (skip/error) so the caller falls back to pure-LLM
    validate rather than injecting a misleading signal. Never raises."""
    try:
        if not _is_race(cand.get("vuln_class")):
            return None
        instance = _build_instance(cand)
        if instance is None:
            return None
        verdict = replay_mod.burst(
            instance, identity=None, scope_gate=scope_gate, send_fn=send_fn,
            executor=executor, confirm=False)
        if not isinstance(verdict, dict):
            return None
        return {"ran": True, "verdict": verdict}
    except Exception:
        return None
