"""Deterministic finding dedup gate.

A single underlying vulnerability was being promoted to `confirmed` several times
under sibling class labels for the SAME endpoint, each counting as a separate false
positive. This collapses a new candidate whose (class-family, endpoint-path) signature
already appears among the confirmed findings. Pure, generic — no target coupling.
"""
from __future__ import annotations

import re

from amaterasu.agent.vuln_catalog import normalize_vuln_class

# Sibling classes that describe the same underlying issue when they land on the same
# endpoint. A class not listed here forms its own single-member family, so only an
# exact same-class + same-endpoint pair dedups (csrf, xss, business-logic, …).
_FAMILY: dict[str, str] = {
    "sqli": "injection", "nosqli": "injection", "command-injection": "injection",
    "rce": "injection", "ssti": "injection", "xxe": "injection",
    "deserialization": "injection", "ssrf": "injection",
    "auth-bypass": "access", "idor": "access", "account-takeover": "access",
    "mfa-bypass": "access",
    "info-disclosure": "disclosure", "security-misconfig": "disclosure",
    "lfi": "disclosure", "path-traversal": "disclosure", "cors": "disclosure",
    "host-header": "disclosure",
    # file / directory exposure siblings — a dir listing and the files read out of
    # it are the same underlying disclosure (see the exposure-cluster rule below).
    "directory-listing": "disclosure", "sensitive-data-exposure": "disclosure",
}

_METHOD_PATH = re.compile(r"\b[A-Z]{3,7}\s+(?:https?://[^/\s]+)?(/[^\s?]*)")


# Long-form spellings a hunter writes instead of the canonical token. Ordered
# longest-first at match time so "nosql injection" never matches as "sql injection".
_PHRASE_TO_CLASS: dict[str, str] = {
    "nosql injection": "nosqli", "nosql-injection": "nosqli",
    "sql injection": "sqli", "sql-injection": "sqli",
    "cross-site scripting": "xss", "cross site scripting": "xss",
    "cross-site request forgery": "csrf",
    "server-side request forgery": "ssrf",
    "server-side template injection": "ssti",
    "command injection": "command-injection",
    "remote code execution": "rce",
    "path traversal": "path-traversal", "directory traversal": "path-traversal",
    "local file inclusion": "lfi",
    "insecure direct object reference": "idor",
    "broken access control": "auth-bypass",
    "account takeover": "account-takeover",
    "open redirect": "open-redirect",
    "race condition": "race-condition",
}

# A label's qualifier — "(union, statement-level)", "→ admin account takeover",
# ": reflected" — describes the instance, not the class.
_QUALIFIER = re.compile(r"\s*[(\[:]|\s*(?:->|→|—|--)\s*")


def family_of(vc: str) -> str:
    """The sibling-family a vuln class belongs to ("sqli"/"xxe"/"ssrf" → "injection",
    "idor"/"account-takeover" → "access"). Canonicalizes the free-text label first,
    then folds it to its family; an unfamilied class is returned as its own canonical
    token. Generic — the single source of truth for 'are these the same kind of bug'
    used by both the dedup gate and the eval oracle's category↔member matching."""
    return _FAMILY.get(canonical_finding_class(vc), canonical_finding_class(vc))


def _canonical_hyphen_head(raw: str) -> str | None:
    """The LONGEST canonical class that forms a hyphen-aligned PREFIX of `raw`
    ("auth-bypass-sqli" -> "auth-bypass", "sqli-blind" -> "sqli"), or None. Head-only
    (never a suffix) so a trailing token can never force a merge ("not-sqli",
    "stored-xss" return None here and fall through to the regular scans)."""
    from amaterasu.agent import vuln_catalog
    segs = [s for s in raw.split("-") if s]
    for i in range(len(segs) - 1, 0, -1):          # longest proper prefix first
        head = normalize_vuln_class("-".join(segs[:i]))
        if head in vuln_catalog.CANONICAL_CLASSES:
            return head
    return None


def canonical_finding_class(vc: str) -> str:
    """Canonical class for a finding, read out of a FREE-TEXT label.

    Hunters label the same bug differently every lap ("sqli", "sql injection
    (authentication bypass → admin account takeover)"). Keying dedup on the raw
    label let one SQL injection promote five times in a single measured run, each
    variant forming its own family. An unrecognized label still passes through
    unchanged: guessing would silently merge genuinely distinct findings, and
    over-merging is the worse error."""
    from amaterasu.agent import vuln_catalog
    raw = str(vc or "").replace("_", "-").strip().lower()
    t = normalize_vuln_class(raw)
    if t in vuln_catalog.CANONICAL_CLASSES:
        return t
    head_raw = _QUALIFIER.split(raw, 1)[0].strip()
    head = normalize_vuln_class(head_raw)
    if head in vuln_catalog.CANONICAL_CLASSES:
        return head
    # Hyphen-compound label like "auth-bypass-sqli" (an auth bypass POWERED BY sqli):
    # the LEADING canonical class is the finding's real class, so the compound folds
    # to its head ("auth-bypass"). Head-only (never a trailing token) so "not-sqli" /
    # "stored-xss" are never force-merged on a suffix. Only attempted on a single
    # hyphen-token (no spaces/slashes) so free-text labels fall through to the scans.
    if "-" in head_raw and " " not in head_raw and "/" not in head_raw:
        hhead = _canonical_hyphen_head(head_raw)
        if hhead:
            return hhead
    # The HEAD decides before the rest of the label does: in "sql injection
    # (authentication bypass -> admin account takeover)" the qualifier names two
    # other classes, and scanning the whole string first returns the impact
    # ("account takeover") rather than the vulnerability.
    for scope in (head_raw, raw):
        for phrase in sorted(_PHRASE_TO_CLASS, key=len, reverse=True):
            if phrase in scope:
                return _PHRASE_TO_CLASS[phrase]
    # Bare canonical token inside a sentence ("IDOR on /api/basket/{id}"), matched
    # on word boundaries so "cors" can't hit inside "recording".
    for scope in (head_raw, raw):
        for cls in sorted(vuln_catalog.CANONICAL_CLASSES, key=len, reverse=True):
            if re.search(rf"(?<![a-z0-9-]){re.escape(cls)}(?![a-z0-9-])", scope):
                return cls
    if t.endswith("s") and t[:-1] in vuln_catalog.CANONICAL_CLASSES:
        t = normalize_vuln_class(t[:-1])
    return t


def finding_endpoint(cand: dict) -> str:
    """Method-path of the finding's PoC request (query dropped, trailing slash trimmed).
    Falls back to the candidate url. '' when nothing parseable."""
    text = str(cand.get("poc") or "") + " " + str(cand.get("url") or "")
    m = _METHOD_PATH.search(text)
    path = m.group(1) if m else ""
    if not path:                                   # url without a request line
        u = str(cand.get("url") or "")
        path = ("/" + u.split("//", 1)[-1].split("/", 1)[1]) if "//" in u and "/" in u.split("//", 1)[-1] else ""
        path = path.split("?")[0]
    path = path.split("?")[0]
    return path[:-1] if len(path) > 1 and path.endswith("/") else path


def finding_signature(cand: dict) -> tuple[str, str]:
    cls = canonical_finding_class(cand.get("vuln_class", ""))
    family = _FAMILY.get(cls, cls)
    return (family, finding_endpoint(cand))


def is_duplicate_finding(cand: dict, confirmed: list[dict]) -> bool:
    """True when `cand` shares a (family, endpoint) signature with an already-confirmed
    finding — a duplicate promotion. A signature with an empty endpoint never dedups
    (too coarse to be sure), so a finding with no parseable endpoint always promotes."""
    sig = finding_signature(cand)
    if not sig[1]:
        return False
    return any(finding_signature(c) == sig for c in confirmed or [])


# A small, generic, regex-detected marker for a known bypass/exploitation technique.
# Each pattern is independent — a candidate matches at most one (first match wins);
# unmatched -> None (never participates in primitive-matching, see primitive_signature).
_BYPASS_SIGNATURES: list[tuple[str, "re.Pattern"]] = [
    ("poison-null-byte", re.compile(r"%00|%2500|\x00")),
    ("path-traversal",   re.compile(r"\.\.(?:%2f|%252f|/|\\)")),
    ("sql-quote-break",  re.compile(r"'\s*(or|and)\s*'?1'?\s*=\s*'?1|union\s+select", re.I)),
    ("ssti-delimiter",   re.compile(r"\{\{.*?\}\}|\$\{.*?\}")),
    ("xxe-entity",       re.compile(r"<!entity", re.I)),
    ("crlf-injection",   re.compile(r"\r\n|%0d%0a", re.I)),
]


def detect_bypass_signature(cand: dict) -> str | None:
    """Name of the known bypass technique present in this candidate's PoC/request
    text, or None if none of the catalog matches. Deliberately conservative: a
    candidate with no recognized marker never participates in primitive-matching
    (see primitive_signature) — unknown-technique candidates fall back to the
    existing exact-endpoint gate only, never silently merged."""
    text = (str(cand.get("poc") or "") + " " + str(cand.get("request") or "") + " "
            + str(cand.get("url") or ""))
    for name, pat in _BYPASS_SIGNATURES:
        if pat.search(text):
            return name
    return None


def _parent_path(path: str) -> str:
    """Endpoint path with its last segment dropped. '/ftp/x.bak' -> '/ftp';
    '/ftp' (no second segment) -> '' (so a bare directory listing deliberately does
    NOT share a parent with '/ftp/<file>' — trades a small amount of recall for zero
    extra over-merge risk)."""
    if "/" not in path.strip("/"):
        return ""
    return path.rstrip("/").rsplit("/", 1)[0]


# Synthetic primitive marker for a plain (no-bypass-technique) disclosure read that
# clusters only by the directory it lives under. Distinct from every real bypass
# marker in _BYPASS_SIGNATURES, so a technique-bearing read (e.g. a %2500 null-byte
# bypass) keeps its own signature and never joins this plain-exposure cluster.
_EXPOSURE_CLUSTER_MARKER = "dir-exposure"


def _exposure_cluster_dir(cand: dict, endpoint: str) -> str:
    """The directory a disclosure-family finding clusters under. A directory-listing's
    own path IS that directory ('/ftp'); any other exposure clusters under its PARENT
    ('/ftp/x.kdbx' -> '/ftp'). '' (no cluster) for a bare top-level file or a listing
    at '/' — trading a little recall for zero cross-directory over-merge."""
    if canonical_finding_class(cand.get("vuln_class", "")) == "directory-listing":
        return endpoint if endpoint.strip("/") else ""
    return _parent_path(endpoint)


def primitive_signature(cand: dict) -> tuple[str, str, str] | None:
    """(family, technique_marker, directory), or None when this candidate does not
    participate in primitive-matching (callers must treat None as never-equal, never a
    wildcard). Two sources of a signature:

    1. A real bypass TECHNIQUE in the PoC (null-byte, path-traversal, union, ...) —
       keyed on (family, that marker, parent-dir). This is what keeps a distinct
       technique (e.g. a %2500 null-byte read) in its OWN cluster.
    2. A plain disclosure-family exposure with NO bypass technique — keyed on
       (family, "dir-exposure", directory): one exposed directory plus the files read
       out of it collapse to a single finding (the dir listing is the anchor, the
       files are evidence). Only the disclosure family clusters this way; injection/
       auth/etc. still need an explicit technique marker to match."""
    family = family_of(cand.get("vuln_class", ""))
    endpoint = finding_endpoint(cand)
    sig = detect_bypass_signature(cand)
    if sig:
        parent = _parent_path(endpoint)
        if not parent:
            return None
        return (family, sig, parent)
    if family == "disclosure":
        cdir = _exposure_cluster_dir(cand, endpoint)
        if cdir:
            return (family, _EXPOSURE_CLUSTER_MARKER, cdir)
    return None


def find_primitive_match(cand: dict, confirmed: list[dict]) -> dict | None:
    """The first already-confirmed finding sharing cand's primitive_signature, or None."""
    sig = primitive_signature(cand)
    if sig is None:
        return None
    for f in confirmed or []:
        if primitive_signature(f) == sig:
            return f
    return None


def count_primitive_fanouts(sig: tuple, confirmed: list[dict]) -> int:
    """How many already-confirmed findings are fan-out echoes of this exact
    primitive signature (excludes the canonical itself)."""
    return sum(1 for f in confirmed or []
               if f.get("_primitive_fanout") and primitive_signature(f) == sig)


# Threshold for "this isn't an empty/stub body" in probe_alive, below. A bare 204/304,
# a framework's empty res.send() on a dead-but-routed path, or a short JSON error
# stub ("{}", "null", "Not Found") all land under ~10 bytes in this codebase's own
# fixtures (/ftp/package.json.bak, /rest/admin/application-configuration — see
# test_finding_gate.py). 32 bytes clears all of those while still passing through
# any real exploit-read response (file contents, a directory listing, a JSON object
# with actual fields) with room to spare. Not meant to catch a same-shape catch-all
# page — see spec.md's "Not fully closed by this patch" note.
_PROBE_MIN_BODY_BYTES = 32


def _probe_response_alive(rec: dict, method: str) -> bool:
    """2xx/3xx AND a non-trivially-sized body, per spec.md §3/§4 ("did this exact
    resource come back looking alive"). A HEAD response has no body by HTTP semantics
    even for a genuinely alive resource, so for HEAD the Content-Length response
    header stands in for the body-size check instead of the (always-empty) body
    string; a HEAD response with no/unparseable Content-Length fails closed (toward
    the unchanged real-validate path, same fail-direction rule as every other branch
    in probe_alive)."""
    if not rec or rec.get("refused"):
        return False
    status = int(rec.get("status", 0) or 0)
    if not (200 <= status < 400):
        return False
    if method == "HEAD":
        headers = rec.get("headers") or {}
        cl = next((v for k, v in headers.items() if k.lower() == "content-length"), None)
        try:
            return cl is not None and int(cl) >= _PROBE_MIN_BODY_BYTES
        except (TypeError, ValueError):
            return False
    body = rec.get("body") or ""
    return len(body) >= _PROBE_MIN_BODY_BYTES


def probe_alive(cand: dict, *, scope_gate, send_fn) -> bool:
    """Cheap deterministic re-probe of cand's OWN PoC request — not a judgment call,
    just 'did this exact resource come back looking alive'. A primitive-technique match
    says nothing about whether THIS specific resource exists; this stops a dead/404
    instance from being promoted on the strength of a sibling's confirmed verdict.
    send_fn is the replay_send_fn threaded into _validate_candidate. Any missing send_fn,
    non-idempotent method, or send error returns False (fail toward the unchanged
    real-validate path, not toward a free promotion)."""
    from amaterasu.agent import replay as replay_mod
    url = str(cand.get("url") or cand.get("endpoint") or "").strip()
    if not url or send_fn is None:
        return False
    method = str(cand.get("method") or "GET").strip().upper()
    if method not in ("GET", "HEAD"):
        # a non-idempotent PoC can't be safely re-probed read-only; fall through
        return False
    instance = {"method": method, "url": url, "headers": {}, "body": None}
    try:
        rec = replay_mod.replay(instance, identity=None, scope_gate=scope_gate,
                                send_fn=send_fn, confirm=False)
        return _probe_response_alive(rec, method)
    except Exception:
        return False
