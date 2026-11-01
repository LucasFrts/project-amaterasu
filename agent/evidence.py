"""Deterministic evidence gate: a hunt candidate is promoted only if it carries a
real, in-scope sent request. Otherwise it is demoted to a logged hypothesis — never
validated, never reported. Hybrid verification: self-reported request/response is
accepted (tagged `self`) unless a proof-check is wired and disagrees."""
from __future__ import annotations

import re
from typing import Callable, Optional
from urllib.parse import urlparse

_HOST_HDR = re.compile(r"^host:\s*(.+)$", re.I | re.M)
_REQ_LINE = re.compile(r"^[A-Z]+\s+(\S+)", re.M)


# A hunter sometimes emits its own negative conclusion as a candidate — one run
# promoted `unauthenticated_file_upload_dead_lead`, which then cost a validate turn
# (and a forced senior consult) to reject. Matched on the CLASS LABEL only: it is a
# short, machine-ish field, so a phrase there is a declaration, not prose. Phrases,
# never bare words — "auth-bypass" and "waf bypass" must keep promoting.
_DEAD_DECLARATIONS = (
    "dead_lead", "dead-lead", "dead lead",
    "not vulnerable", "no vulnerability", "not exploitable",
    "false positive", "no finding", "not a finding",
)


def declares_itself_dead(cand: dict) -> bool:
    """True when the candidate's own class label says it is not a finding."""
    label = str(cand.get("vuln_class") or "").strip().lower()
    return any(d in label for d in _DEAD_DECLARATIONS)


def has_probe_evidence(cand: dict) -> bool:
    return bool(str(cand.get("request", "")).strip()
                and str(cand.get("response", "")).strip())


# A 403/401 from the ACTUAL APP is valid surface_reached evidence (the app was
# reached and made a real access-control decision) — only an EDGE/WAF block page
# is not, because the request never got past the edge to the app at all. Phrase-
# matched (not a bare status code) so a legitimate app-level denial keeps counting.
# Observed in production (project_hollow_candidate_promotion memory, 2026-09-02):
# triage/hunt read a WAF's own 403 block page as "the endpoint exists".
#
# F3 fix (2026-10-31): a bare vendor/CDN NAME is not itself a block signal.
# Cloudflare auto-injects its own name into ordinary origin HTML (the
# cloudflareinsights.com analytics beacon, the cdn-cgi email-decode script),
# so matching "cloudflare" alone flagged the ORIGIN's real 403/404/5xx page —
# a genuine SQL-error disclosure or a genuine authz-denial page — as a WAF
# block and erased it. These are vendor-agnostic phrases that essentially
# never appear in ordinary application content, so they stay bare-matchable;
# a bare vendor NAME now requires a co-occurring block-specific phrase (see
# `_WAF_VENDOR_TOKENS`/`_WAF_VENDOR_COMBO_PHRASES` below).
_WAF_GENERIC_SIGNATURES = (
    "blocked by", "request blocked", "waf-block",
    # Cloudflare's own dedicated challenge/error interstitial — markup/copy
    # only a real challenge page emits, never ordinary origin HTML.
    "cf-error-details", "cf_chl_", "__cf_chl_", "cdn-cgi/challenge-platform",
    "attention required!", "checking your browser before accessing",
    # Sucuri's dedicated block page.
    "sorry, you have been blocked", "access denied - sucuri website firewall",
)

# A vendor/CDN brand name alone is never a block signal (see above) — only
# combined with a real block-specific phrase. "ray id" is included here
# (not in the generic list) because by itself it is a Cloudflare request-id
# that can legitimately appear on a live, non-blocked CF-fronted page too.
_WAF_VENDOR_TOKENS = (
    "cloudflare", "ray id", "akamai", "incapsula", "imperva", "aws waf",
    "awswaf", "barracuda", "bigip", "envoy waf", "azure front door",
    "distil", "perimeterx", "datadome",
)
_WAF_VENDOR_COMBO_PHRASES = (
    "blocked", "denied", "firewall", "security policy", "automated access",
    "bot detection", "captcha", "challenge",
)


def is_waf_block_response(text) -> bool:
    """True when a hunter-reported (or probed) response reads like a real
    edge/WAF block/challenge page — never ordinary application surface that
    merely mentions a CDN/WAF vendor's name in passing (its own analytics
    beacon, an email-obfuscation snippet, a "protected by X" footer credit)."""
    t = str(text or "").lower()
    if any(sig in t for sig in _WAF_GENERIC_SIGNATURES):
        return True
    return (any(v in t for v in _WAF_VENDOR_TOKENS)
            and any(p in t for p in _WAF_VENDOR_COMBO_PHRASES))


def request_host(cand: dict) -> Optional[str]:
    """Best-effort host of the candidate's claimed request: Host: header first,
    then an absolute-URL request line. None if neither is present."""
    req = str(cand.get("request", ""))
    m = _HOST_HDR.search(req)
    if m:
        return m.group(1).strip().split("@")[-1].split(":")[0] or None
    m = _REQ_LINE.search(req)
    if m and "//" in m.group(1):
        netloc = urlparse(m.group(1)).netloc
        return netloc.split("@")[-1].split(":")[0] or None
    return None


def gate(cand: dict, in_scope_host: Callable[[str], bool], *,
         proof_check: Optional[Callable[[dict], Optional[bool]]] = None) -> dict:
    """Classify a candidate. Fail-closed: no in-scope attached probe → hypothesis.
    When proof_check is supplied (impact-class), a provably-absent marker demotes;
    an indeterminate check falls back to accepting the self-report."""
    def out(verdict, source, reason):
        return {"verdict": verdict, "evidence_source": source, "reason": reason}

    if declares_itself_dead(cand):
        return out("hypothesis", "none", "self_declared_dead")
    if not has_probe_evidence(cand):
        return out("hypothesis", "none", "no_probe")
    host = request_host(cand)
    if not host or not in_scope_host(host):
        return out("hypothesis", "none", "out_of_scope_probe")
    ev_tool = str(cand.get("evidence_tool") or "").strip()
    def _src(default):   # arsenal provenance wins as a LABEL; verdict logic unchanged
        return f"arsenal:{ev_tool}" if ev_tool else default
    if proof_check is not None:
        try:
            verdict = proof_check(cand)
        except Exception:
            verdict = None      # check errored → don't fail the hunt
        if verdict is True:
            return out("candidate", _src("proof"), "")
        if verdict is False:
            return out("hypothesis", "self", "unverified_vs_proof")
        # None → indeterminate; accept self-report below
    return out("candidate", _src("self"), "")
