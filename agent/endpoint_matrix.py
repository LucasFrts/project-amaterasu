"""Shared endpoint → vuln-class matrix (design 2026-07-14).

Generalizes the old single-class `crawl.classify_endpoint` into ONE function that
returns the FULL set of (vuln_class, param, impact_tier, rank_boost) an endpoint's
(method, path, params) exposes. Both surface builders (crawl + js-catalog) and the
fingerprint-endpoint source route through it, so coverage is systematic instead of
one-class-per-endpoint. Deterministic + pure — the rules are DATA, so adding a class
is a one-line edit, not control-flow. Only classes that resolve to a real skill are
emitted; unknowns are dropped, never dispatched.
"""
from __future__ import annotations

import re
from urllib.parse import parse_qs, urlparse

from amaterasu.agent.config import (
    MATRIX_CLASSES_PER_ENDPOINT, MATRIX_CLASSES_PER_WRITE_ENDPOINT,
)
from amaterasu.agent.personas import skill_dir_for
from amaterasu.agent.vuln_catalog import normalize_vuln_class

_STATE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
# improper-input-validation probes a single bounded write (ROE minimal-write): only
# create/update verbs carry it. DELETE has no body to invalidate; bulk shapes would
# multiply writes. Both are excluded at CLASSIFY time so IIV never takes a cap slot it
# cannot probe (spec 2026-11-15-iiv-lead-gen-design, seam 2).
_IIV_METHODS = {"POST", "PUT", "PATCH"}
_BULK_TOKENS = ("bulk", "batch", "mass", "multi", "many")
# A camelCase boundary (bulkItems, batchCreate) carries no delimiter, so the
# whole-word bulk regex below would miss it; split it to a delimiter first.
_CAMEL_BOUND = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_IIV_CLASS = "improper-input-validation"
_STATIC_EXT = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
               ".woff", ".woff2", ".ttf", ".map", ".mp4", ".webp", ".avif")
_AUTH_TOKENS = ("login", "logout", "auth", "oauth", "sso", "saml", "token",
                "session", "password", "passwd", "reset", "mfa", "otp", "2fa")
_REDIRECT_PARAMS = {"redirect", "redirect_uri", "redirecturl", "url", "uri", "next",
                    "return", "returnurl", "callback", "continue", "dest",
                    "destination", "goto"}
_REFLECT_PARAMS = {"q", "query", "search", "term", "keyword", "s", "name",
                   "message", "comment", "title", "text"}
_FILE_PARAMS = {"file", "path", "doc", "template", "page", "include", "filename", "dir"}
# tier-1 strong shell signals; network-tool + noisy params go tier-2 to avoid phantom
# tier-1 RCE leads on benign host/ip/OAuth/promo-code endpoints (pre-flight decision
# 2026-07-14; narrowed 2026-07-14 final review).
_CMD_PARAMS = {"cmd", "exec", "command", "shell"}
# tier-2 command-ish params (network tools + noisy `run`/`code`) — kept out of
# tier-1 to avoid phantom RCE on OAuth/promo/verification-code endpoints.
_CMD_NET_PARAMS = {"ping", "host", "ip", "dns", "run", "code"}
_UPLOAD_PARAMS = {"file", "avatar", "attachment", "upload", "document", "image", "import", "profile_picture"}
_UPLOAD_PATHS = ("/upload", "/avatar", "/profile-picture", "/attachment", "/import")
_LLM_TOKENS = ("chat", "completion", "prompt", "/ai", "assistant", "llm", "summariz")
# hunt-source-leak crown-jewel artifacts (report_count 31):
_DISCLOSURE_PATHS = (".git", ".env", ".svn", ".ds_store", "package.json", "composer.lock",
                     "yarn.lock", ".htaccess", "web.config", ".gitlab-ci",
                     ".github/workflows", "dockerfile", "swagger.json", "openapi.json",
                     ".map", "asset-manifest.json", "jwks.json", "build-info")
# hunt-deserialization endpoint signals (Java remoting/JMX consoles):
_DESERIAL_PATHS = ("/remoting/", "/invoker/", "/jmx-console/", "/wls-wsat/")

# Port/version intel (Task 1.2, design §3.2): a small, illustrative ceiling table —
# `version < ceiling` is treated as a known-CVE-bearing build — NOT a full CVE
# database (that's `cve_match.py`'s job against fp["server"]["tech"]/versions
# already; this is the narrow endpoint-matrix-facing slice of the same data).
_VULNERABLE_VERSION_CEILING: dict[str, tuple[int, int, int]] = {
    "nginx": (1, 21, 0),
    "apache": (2, 4, 49),
    "openssl": (3, 0, 7),
}
_VERSION_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")


def _version_tuple(v: str) -> tuple[int, int, int] | None:
    m = _VERSION_RE.search(v or "")
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _host_tech_classes(host_tech: dict | None) -> list[tuple[str, str, int, int]]:
    """Tech-conditioned classes from the host's fingerprint
    (`fp["server"]["tech"]`/`versions`, threaded in by the caller) — additive on
    top of the per-endpoint URL-shape rules in `_raw_classes`. Starter rule: a
    known-CVE-bearing nginx/apache/openssl build bumps `supply-chain` to tier-1
    on every endpoint of that host (an outdated server component is a
    host-level risk, not tied to one path)."""
    if not host_tech:
        return []
    versions = host_tech.get("versions") or {}
    for tech, ceiling in _VULNERABLE_VERSION_CEILING.items():
        v = _version_tuple(versions.get(tech, ""))
        if v is not None and v < ceiling:
            return [("supply-chain", "", 1, 3)]
    return []

# Every vuln_class _raw_classes can emit (excluding the "generic" floor). The
# reachability test reads this; keep it in sync when adding an endpoint rule.
EMITTED_CLASSES = frozenset({
    "lfi", "ssti", "ssrf", "open-redirect", "idor", "xss", "sqli", "rce",
    "command-injection", "file-upload", "nosqli", "csrf", "business-logic",
    "auth-bypass", "xxe", "deserialization", "prompt-injection",
    "info-disclosure", "supply-chain", "account-takeover", "race-condition",
    "improper-input-validation",
})

_SENSITIVE = re.compile(
    r"age-verif|email|phone|kyc|document|payout|billing|card|balance|wallet|"
    r"payment|address|password|2fa|token|session|verif|private|messag|"
    r"conversation|transaction|order|withdraw|admin|role|permission|impersonat|"
    r"refund|invoice|ssn|tax|bank|payin", re.I)


def is_sensitive(path: str) -> bool:
    """True if the path looks security-relevant (PII / money / auth / messaging)."""
    return bool(_SENSITIVE.search(path or ""))


def _is_id_param(name: str) -> bool:
    n = name or ""
    nl = n.lower()
    return (nl in ("id", "uid", "uuid", "ref", "oid", "pid", "gid", "account",
                   "order", "invoice", "file", "doc", "object", "key")
            or nl.endswith("_id")
            or n.endswith("Id"))   # camelCase userId/productId, NOT valid/paid


def _has_auth_token(lpath: str) -> bool:
    """A path 'contains an auth token' only when the token is a whole word bounded by
    /._- or string ends — so /rest/user/login and /oauth/authorize match, but
    /api/authors and /api/lessons do NOT."""
    return any(re.search(rf"(^|[/._-]){tok}([/._-]|$)", lpath) for tok in _AUTH_TOKENS)


def _is_static(lpath: str, resource: str) -> bool:
    return (lpath.endswith(_STATIC_EXT)
            or (resource or "").lower() in ("script", "stylesheet", "image", "font", "media"))


def url_to_endpoint(url: str, method: str = "GET") -> dict:
    """Full/relative URL string -> normalized endpoint {method, path, params, url}.
    Query keys become params so the matrix can attack them (recon/gau/katana URLs)."""
    pr = urlparse(url or "")
    # keep_blank_values: a param present with an empty value (`?q=`, the common
    # recon/gau/katana shape for a reflective sink whose value is unknown) is still
    # an injectable param. Dropping it collapsed the endpoint to param-less and
    # starved the matrix (and scanner_drive) of its xss/sqli lead.
    return {"method": (method or "GET").upper(), "path": pr.path or "/",
            "params": sorted(parse_qs(pr.query, keep_blank_values=True).keys()),
            "url": url}


def _is_bulk_path(lpath: str) -> bool:
    """Bulk/batch shape: a whole-word bulk token in the path (/items/bulk,
    /orders/batch, /users/bulk-create) — NOT substrings such as /multimedia."""
    return any(re.search(rf"(^|[/._-]){tok}([/._-]|$)", lpath) for tok in _BULK_TOKENS)


def _is_write_with_body(n: dict, ep: dict) -> bool:
    """POST/PUT/PATCH, non-bulk, with a body to mutate. Surface builders (crawl,
    js-catalog, fingerprint) carry no body schema, so — exactly like the sqli/nosqli
    "body" rules — the write verb implies the body slot; an endpoint that DECLARES
    `body_params` (list) as empty has no body and is not eligible."""
    if n["method"] not in _IIV_METHODS or _is_bulk_path(
            _CAMEL_BOUND.sub("-", n["path"]).lower()):
        return False
    declared = ep.get("body_params")
    return declared is None or bool(declared)


def _norm(ep: dict) -> dict:
    path = ep.get("path") or ""
    return {"path": path, "lpath": path.lower(),
            "method": (ep.get("method") or "GET").upper(),
            "params": [str(p) for p in (ep.get("params") or []) if str(p)],
            "sensitive": bool(ep.get("sensitive")) or is_sensitive(path),
            "resource": ep.get("resource") or ""}


def _raw_classes(ep: dict) -> list[tuple[str, str, int, int]]:
    """All (class, param, tier, rank) an endpoint exposes — before skill-filter/cap."""
    n = _norm(ep)
    if _is_static(n["lpath"], n["resource"]):
        return [("generic", "", 4, 0)]
    out: list[tuple[str, str, int, int]] = []
    state = n["method"] in _STATE_METHODS
    sens = n["sensitive"]
    lpath = n["lpath"]

    for p in n["params"]:                        # per-param (injection) rules
        lp = p.lower()
        if lp in _FILE_PARAMS:
            out += [("lfi", p, 2, 2), ("ssti", p, 2, 2)]
        if lp in _REDIRECT_PARAMS:
            out += [("ssrf", p, 2, 2), ("open-redirect", p, 2, 1)]
        if _is_id_param(p):
            out += [("idor", p, 2, 2)]
        inj_tier = 1 if (sens or lp in _REFLECT_PARAMS) else 2   # design §3
        out += [("xss", p, inj_tier, 1), ("sqli", p, inj_tier, 1)]
        if lp in _CMD_PARAMS:
            out += [("rce", p, 1, 3), ("command-injection", p, 1, 3)]
        if lp in _CMD_NET_PARAMS:
            out += [("rce", p, 2, 1), ("command-injection", p, 2, 1)]
        if lp in _UPLOAD_PARAMS:
            out += [("file-upload", p, 1, 2), ("rce", p, 2, 1)]

    if state:                                    # body-accepting (POST/PUT/PATCH/DELETE)
        out += [("sqli", "body", 2, 1), ("nosqli", "body", 2, 1), ("csrf", "", 2, 1)]
    if "{id}" in lpath:                          # id in path
        out += [("idor", "", 2, 2)]
    if state and sens:                           # money/PII mutation
        # rank kept at 1 (not 2) so it doesn't outrank the classic sqli/nosqli(body)
        # leads under the per-endpoint cap (Spec-2 additive principle: new class,
        # no classic displaced).
        out += [("business-logic", "", 1, 3),
                # race-condition IS wired here (reachability guard green), but at
                # tier-2/rank-1 it is structurally dropped by MATRIX_CLASSES_PER_ENDPOINT
                # on dense money endpoints (csrf/deserialization/nosqli fill the tier-2
                # slots). Surfacing it in production needs money-endpoint cap/rerank
                # calibration — a Spec-3 follow-up. See progress ledger.
                ("race-condition", "", 2, 1)]
    if _has_auth_token(lpath):                      # auth surface
        out += [("auth-bypass", "", 1, 3), ("sqli", "", 1, 2)]
        if any(t in lpath for t in ("reset", "password", "email", "recover", "forgot")):
            out += [("account-takeover", "", 1, 2)]
    if lpath.endswith(".xml") or "xml" in n["resource"].lower():
        out += [("xxe", "body", 2, 1)]
    if _is_write_with_body(n, ep):               # invalid-input probe slot (additive)
        out += [(_IIV_CLASS, "body", 2, 1)]
    if state:                                    # body -> deserialization (KB: RCE/auth-bypass)
        out += [("deserialization", "body", 2, 1)]
    if any(tok in lpath for tok in _LLM_TOKENS):  # LLM/AI endpoint (hunt-llm-ai)
        out += [("prompt-injection", "", 1, 3), ("ssrf", "", 2, 1)]
    if any(tok in lpath for tok in _UPLOAD_PATHS):
        out += [("file-upload", "", 1, 2), ("rce", "", 2, 1)]
    if any(tok in lpath for tok in _DISCLOSURE_PATHS):
        out += [("info-disclosure", "", 2, 2), ("supply-chain", "", 2, 1)]
    if any(tok in lpath for tok in _DESERIAL_PATHS):  # Java remoting/JMX (hunt-deserialization)
        out += [("deserialization", "", 1, 3), ("rce", "", 1, 2)]
    return [(normalize_vuln_class(cls), sub, tier, rank) for (cls, sub, tier, rank) in out]


def endpoint_vuln_classes(
        ep: dict, host_tech: dict | None = None) -> list[tuple[str, str, int, int]]:
    """The capped, skill-filtered, deduped, best-first list of (class, param, tier,
    rank) for one endpoint. Never empty — an endpoint matching no rule (or only
    unknown classes) falls back to a single generic lead (back-compat).

    `host_tech` (optional, default None): the host's `fp["server"]["tech"]`/
    `versions` (nmap/wappalyzer-sourced). When omitted, behavior is byte-identical
    to before this parameter existed. When present, tech-conditioned classes
    (`_host_tech_classes`) are appended ADDITIVELY on top of the URL-shape
    classes — never removing one `_raw_classes` already produced."""
    best: dict[tuple[str, str], tuple[str, str, int, int]] = {}
    for cls, param, tier, rank in _raw_classes(ep) + _host_tech_classes(host_tech):
        if cls != "generic" and not skill_dir_for(cls):
            continue
        k = (cls, param)
        cur = best.get(k)
        if cur is None or (tier, -rank) < (cur[2], -cur[3]):
            best[k] = (cls, param, tier, rank)
    items = sorted(best.values(), key=lambda t: (t[2], -t[3], t[0], t[1]))
    if not items:
        return [("generic", "", 3, 0)]   # back-compat floor: no rule matched
    # Write-with-body endpoints get ONE extra slot reserved for IIV: the classic classes
    # are capped at MATRIX_CLASSES_PER_ENDPOINT exactly as before (nothing displaced) and
    # IIV is appended on top, so it can never be the class the slice drops.
    iiv = [t for t in items if t[0] == _IIV_CLASS]
    if iiv:
        rest = [t for t in items if t[0] != _IIV_CLASS][:MATRIX_CLASSES_PER_ENDPOINT]
        kept = sorted(rest + iiv[:1], key=lambda t: (t[2], -t[3], t[0], t[1]))
        return kept[:MATRIX_CLASSES_PER_WRITE_ENDPOINT]
    return items[:MATRIX_CLASSES_PER_ENDPOINT]
