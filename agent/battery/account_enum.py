"""Deterministic account/username-enumeration oracle + probe builder.

Account (username) enumeration = a STABLE, REPEATABLE *structural* difference
between the app's response to a KNOWN-VALID identifier and to a RANDOM-INVALID
one on an auth-adjacent endpoint (login / forgot-password / registration /
resend-verification). A difference that reliably discloses whether an account
exists is the finding.

This module is pure + offline (no LLM, no network). `executor.py` fires the two
benign requests per round through its normal send path; this module only JUDGES
the resulting responses and BUILDS the valid/invalid payload pairs.

FP-safety contract (the whole reason this is code, not an LLM):
  * Two benign requests per round — an identifier EXISTENCE probe only. No
    password spraying, no repeated auth attempts, so no account-lockout risk
    (ROE: no destructive actions, no DoS). The invalid identifier is shaped
    like the valid one (same email domain / bare-username form) so the ONLY
    app-relevant difference is existence, never request format.
  * The diff must REPEAT. A single valid/invalid pair is a lead (`weak`) at
    most; a verdict is `strong` only when >= 2 rounds show the SAME
    discriminator. A one-off / jitter difference (present in one round, gone or
    changed in the next) never confirms.
  * Identical responses across rounds (good constant-time design) -> NOT
    enumeration (`none`). An app that answers the same for valid and invalid
    is doing the right thing and must never be flagged.
  * Timing is explicitly OUT. We read status + body shape + a distinguishing
    marker only, never `elapsed_ms` — timing-based enumeration is too flaky to
    judge deterministically.
"""
from __future__ import annotations

import re

from amaterasu.agent.config import BODY_SIM_THRESHOLD
from amaterasu.agent.diff import body_similarity

# Jaccard cutoff below which two bodies count as "structurally different". Reuses
# the agent-wide notion of "body matches baseline" (config.BODY_SIM_THRESHOLD):
# a difference of a handful of tokens (an echoed identifier, a CSRF token, a
# timestamp) keeps similarity high and is NOT treated as a structural diff — the
# body differential must be substantial to count.
ENUM_SIM_DIFF_THRESHOLD = BODY_SIM_THRESHOLD

# Auth-adjacent endpoint discovery is GENERIC — path/param tokens, never a
# hardcoded host. Matched case-insensitively as substrings of the URL path.
AUTH_ADJACENT_PATH_TOKENS = (
    "login", "signin", "sign-in", "forgot", "reset-password", "reset_password",
    "password/reset", "register", "signup", "sign-up", "resend", "verify",
    "verification", "activate", "account/exists", "check-email", "check-username",
    "availability",
)
# Params that carry the identifier an enumeration probe toggles.
AUTH_ADJACENT_PARAM_TOKENS = (
    "email", "username", "user", "login", "account", "identifier", "phone", "e-mail",
)


def _body(resp) -> str:
    return (resp or {}).get("body") or ""


def _status(resp) -> int:
    try:
        return int((resp or {}).get("status", 0) or 0)
    except (TypeError, ValueError):
        return 0


def is_auth_adjacent_path(path: str) -> bool:
    p = (path or "").lower()
    return any(tok in p for tok in AUTH_ADJACENT_PATH_TOKENS)


def is_auth_adjacent_param(name: str) -> bool:
    n = (name or "").lower()
    return any(tok == n or tok in n for tok in AUTH_ADJACENT_PARAM_TOKENS)


def _pair_discriminator(valid, invalid, *, marker, threshold):
    """A hashable canonical description of the STRUCTURAL difference between the
    valid-identifier response and the invalid-identifier one, or None when they
    are indistinguishable. Preference order status > marker > body — the most
    unambiguous disclosure first. Two rounds must produce the SAME discriminator
    for a confirm, so the value is deliberately coarse and deterministic."""
    sv, si = _status(valid), _status(invalid)
    if sv != si:
        return ("status", sv, si)
    if marker:
        vm = marker in _body(valid)
        im = marker in _body(invalid)
        if vm != im:
            return ("marker", "valid" if vm else "invalid")
    sim = body_similarity(_body(valid), _body(invalid))
    if sim < threshold:
        # Direction-agnostic on purpose: what repeats is "the two bodies differ
        # structurally", which is enough to disclose existence.
        return ("body",)
    return None


def _verdict(hit, tier, evidence):
    return {"hit": hit, "tier": tier, "evidence": evidence}


def judge(responses, *, marker=None, threshold=ENUM_SIM_DIFF_THRESHOLD):
    """Judge enumeration from responses ordered as alternating (valid, invalid)
    pairs: [valid1, invalid1, valid2, invalid2, ...].

    Returns {hit, tier, evidence}. `strong` only on a repeatable (>= 2 rounds)
    identical discriminator; `weak` for a single round or a non-repeating diff;
    `none` for indistinguishable responses.
    """
    resps = [r for r in (responses or []) if isinstance(r, dict)]
    if len(resps) < 2:
        return _verdict(False, "none", {"why": "need at least one valid/invalid pair"})
    rounds = len(resps) // 2
    pairs = [(resps[2 * k], resps[2 * k + 1]) for k in range(rounds)]
    discs = [_pair_discriminator(v, i, marker=marker, threshold=threshold)
             for v, i in pairs]
    sims = [round(body_similarity(_body(v), _body(i)), 3) for v, i in pairs]
    ev = {
        "rounds": rounds,
        "discriminators": [list(d) if d is not None else None for d in discs],
        "body_sims": sims,
        "marker": marker,
    }
    # Indistinguishable in EVERY round -> constant-time / enumeration-safe.
    if all(d is None for d in discs):
        ev["why"] = "responses indistinguishable (valid==invalid) -> not enumerable"
        return _verdict(False, "none", ev)
    # Repeatable confirm: >= 2 rounds, every round shows a diff, and it is the
    # SAME discriminator each time. Anything less is a lead, never a confirm.
    if rounds >= 2 and all(d is not None for d in discs) and len(set(discs)) == 1:
        ev["repeatable"] = True
        ev["discriminator"] = list(discs[0])
        return _verdict(True, "strong", ev)
    ev["repeatable"] = False
    ev["why"] = ("single round (no re-test)" if rounds < 2
                 else "diff did not repeat consistently across rounds")
    return _verdict(True, "weak", ev)


_LOCAL_SAFE = re.compile(r"[^A-Za-z0-9._-]")


def random_invalid_identifier(valid_identifier: str, token: str) -> str:
    """A random-INVALID identifier shaped like `valid_identifier` so the only
    app-relevant difference is existence, not format. Emails keep the valid
    local-part's domain; bare usernames stay bare. `token` is a fresh
    per-round unguessable value so the invalid account is never a real one."""
    tok = _LOCAL_SAFE.sub("", str(token or "")) or "x"
    local = f"nonexistent-{tok}"
    vid = valid_identifier or ""
    if "@" in vid:
        domain = vid.split("@", 1)[1] or "example.com"
        return f"{local}@{domain}"
    return local


def build_probe_payloads(valid_identifier, *, tokens) -> list[str]:
    """Ordered (valid, invalid) payloads for len(tokens) rounds:
    [valid, invalid1, valid, invalid2, ...].

    GENERIC CONTRACT: `valid_identifier` MUST come from captured session /
    surface (a real account the operator controls or an identifier observed in
    scope) — this function never fabricates one. With no valid identifier there
    is nothing to contrast, so it returns [] (the executor then skips the
    scenario rather than inventing a 'valid' account).
    """
    if not valid_identifier:
        return []
    out: list[str] = []
    for tok in tokens or []:
        out.append(valid_identifier)
        out.append(random_invalid_identifier(valid_identifier, tok))
    return out
