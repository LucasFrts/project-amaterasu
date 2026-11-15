"""Deterministic oracle engine — judges a response in pure code, no LLM.

Each oracle `type` returns an `OracleResult(hit, tier, otype, evidence)`. Tiers:
`strong` (unambiguous — becomes EVIDENCE + a candidate), `weak` (ambiguous —
becomes a warm lead for the hunt), `none`. Calibration follows the spec §5.7
research: reflection needs a baseline pre-existence check + executable context;
`time` needs ≥2 confirmations over a baseline; ssti (`diff` + confirm) needs a
second arithmetic confirm; `oob` is strong only on a real callback.
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from typing import Protocol
from urllib.parse import unquote

from .. import evidence
from .schema import OracleSpec


@dataclass
class OracleResult:
    hit: bool
    tier: str  # strong | weak | none
    otype: str
    evidence: dict = field(default_factory=dict)


class OOBCollaborator(Protocol):
    """Out-of-band callback sink (self-hosted interactsh / canary host)."""

    def new_token(self) -> tuple[str, str]:  # (token, callback_host)
        ...

    def polled(self, token: str) -> bool:
        ...


class NullCollaborator:
    """Default: no OOB infra. ssrf/oob stays a weak signal, never EVIDENCE."""

    def new_token(self) -> tuple[str, str]:
        return ("", "")

    def polled(self, token: str) -> bool:
        return False


_FORGE_VOCAB = {
    "reflect": "reflection",
    "timing": "time",
    "error": "sql-error",
    "callback": "oob",
}

# DB error signatures (MySQL/Postgres/MSSQL/Oracle/SQLite), case-insensitive.
_SQL_ERRORS = re.compile(
    r"(you have an error in your sql syntax"
    r"|warning:\s*mysql"
    r"|unclosed quotation mark after the character string"
    r"|quoted string not properly terminated"
    r"|pg_query\(\)|postgresql.*error|psql:.*error"
    r"|ora-\d{5}"
    r"|sqlite3?::|sqlite_error|sqlite3.OperationalError"
    r"|odbc.*sql server|microsoft ole db provider for sql server"
    r"|sql syntax.*near|syntax error at or near)",
    re.IGNORECASE,
)

# Breakout-qualifying chars: a tag-breakout claim is only ever anchored to a
# context-changing char (open/close a tag), never a quote or slash — those
# are the two most common BENIGN reflection contexts there are (an HTML
# attribute value, a URL path segment) and both legitimately contain `"`/
# `'`/`/` as part of the page's own markup, not as evidence of an injected
# breakout. See T2 / R3.
_DANGEROUS = ("<", ">")

# Soft-404 / generic-block TITLE-OR-HEADING signatures, case-insensitive. A dead
# archive URL (web-archive corpus is mostly these) returns 200 with a
# human-readable "not found" page that still echoes whatever marker we
# injected in the request path/query. This is anchored to <title>/<h1> text
# only (via `_heading_text` below), never a bare whole-body substring search —
# "404" or "not found" is common, legitimate copy on a live page (a JSON
# `{"id": 404}`, a "your session has not found a match" message), and an
# unanchored search over the whole body silently erases those real hits.
# Soft-404 pages announce themselves in the page title/heading, which is why
# the brief's own fixtures all wrap the signature in <title>/<h1>.
#
# Deliberately does NOT match "access denied" (T1 / R2): an authorization-
# error page is live application surface, not a dead URL — it is a common,
# real XSS surface (an authz-error page very often echoes the resource the
# user asked for), and conflating it with a soft-404 silently erased that
# whole class of finding.
_SOFT_404 = re.compile(
    r"(page\s+not\s+found|not\s+found|\b404\b)",
    re.IGNORECASE,
)

# Minimal boilerplate threshold (chars, tags stripped) for a blocked/error status
# whose body is otherwise empty — e.g. a bare "403 Forbidden" page with no real
# application content and no recognizable WAF/soft-404 signature text. Below
# this, treat it the same as a signature match (brief step 3's "status in
# {401,403,405,429} or >=500 AND no application content beyond a block/error
# signature" clause). A genuine app-level error disclosure (e.g. an SQL error
# message) is comfortably longer than this and still reaches its oracle.
_MIN_APP_CONTENT_CHARS = 30


def _heading_text(body: str) -> str:
    """Text inside <title>/<h1> tags only, concatenated — the title/heading
    anchor a soft-404 signature must land in. Narrower than a whole-body
    search on purpose: a live page can legitimately contain "404" or "not
    found" in ordinary copy without being a dead/error page."""
    out = []
    for pat in (r"<title\b[^>]*>(.*?)</title>", r"<h1\b[^>]*>(.*?)</h1>"):
        out.extend(m.group(1) for m in re.finditer(pat, body, re.IGNORECASE | re.DOTALL))
    return " ".join(out)


def response_is_judgeable(resp: dict | None) -> tuple[bool, str]:
    """True + "" when `resp` is real application surface an oracle may score on;
    False + a reason when it is a dead/blocked response (404/410 WITH a
    corroborating dead-page signal, a WAF/edge block page, a soft-404
    title/heading signature, or a near-empty blocked-status page) whose body,
    if it echoes our marker, is doing so by accident — never a real
    reflection/signature/error finding.

    404/410 is NOT refused on status alone (T1 / R1): a 404 for a resource
    can carry a real, live app body (an SPA client router, an API error page
    that still echoes the request) — the status code says nothing about
    whether the browser executes a script in that body. The same
    corroborating-signal bar as the 401/403/405/429/5xx branch applies: a
    WAF/edge block page, a near-empty boilerplate body, or a soft-404
    title/heading. Absent all three, a 404/410 is judged, not refused.

    Both the WAF-block check and the soft-404 check are status-gated (not
    applied to an arbitrary status) so a genuinely live 200 response is never
    refused just because the word "404"/"not found" appears in ordinary copy,
    or because `is_waf_block_response`'s substring list (e.g. "cloudflare",
    "blocked by") happens to appear in real page branding/footer text. The
    accepted trade: a true soft-404/WAF page outside these status ranges gets
    judged instead of refused — a false positive the 7-Q gate still has to
    kill, which is strictly cheaper than silently dropping a real finding.
    """
    if not resp:
        return True, ""
    try:
        status = int(resp.get("status") or 0)
    except (TypeError, ValueError):
        status = 0
    body = resp.get("body") or ""
    if status in (404, 410):
        if evidence.is_waf_block_response(body):
            return False, "404-waf-block"
        stripped = re.sub(r"<[^>]+>", "", body).strip()
        if len(stripped) < _MIN_APP_CONTENT_CHARS:
            return False, "404-empty"
        if _SOFT_404.search(_heading_text(body)):
            return False, "404-soft"
        return True, ""
    if status in (401, 403, 405, 429) or status >= 500:
        if evidence.is_waf_block_response(body):
            return False, "waf-block"
        stripped = re.sub(r"<[^>]+>", "", body).strip()
        if len(stripped) < _MIN_APP_CONTENT_CHARS:
            return False, "blocked-status"
    elif 200 <= status < 300:
        # "Soft" 404 means the status itself claims success — that's the
        # whole point of the term — so this check only makes sense gated to
        # a successful-looking status, anchored to the title/heading.
        if _SOFT_404.search(_heading_text(body)):
            return False, "soft-404"
    return True, ""


def normalize_type(forge_type: str) -> str:
    """Map forge oracle vocab onto battery vocab; pass battery vocab through."""
    return _FORGE_VOCAB.get(forge_type, forge_type)


def header_from(resp: dict, name: str) -> str | None:
    name = name.lower()
    for k, v in (resp.get("headers") or {}).items():
        if str(k).lower() == name:
            return v
    return None


def _body(resp: dict | None) -> str:
    return (resp or {}).get("body") or ""


# --- per-type oracles -------------------------------------------------------


def _script_spans(body: str) -> list[tuple[int, int]]:
    spans = []
    for m in re.finditer(r"<script\b[^>]*>(.*?)</script>", body, re.IGNORECASE | re.DOTALL):
        spans.append((m.start(1), m.end(1)))
    return spans


def _executable_context(body: str, marker: str | None) -> bool:
    """True when `marker`'s (first) occurrence in `body` lands inside a
    <script> element — proof regardless of HTTP status, since the browser
    executes a script in a 404/410/"access denied" body exactly as it would
    in a 200. Shared by `_reflection` and `evaluate`'s not-judgeable gate
    (T1 / R1, R2): the gate must check this BEFORE refusing on status, not
    after."""
    if not marker or marker not in body:
        return False
    idx = body.index(marker)
    return any(s <= idx < e for (s, e) in _script_spans(body))


def _decode(s: str, *, max_rounds: int = 3) -> str:
    """Best-effort, bounded URL+HTML decode. `payload_mutate` expands encoding
    variants of a payload, and a server that decodes-then-reflects turns a
    dangerous char invisible to a raw-string scan (R4) — decode first so the
    breakout check sees what the browser will actually see. Bounded (not a
    while-True) so a pathological payload can't spin; most payloads need 0-1
    rounds, two independent encoding layers need 2."""
    out = s or ""
    for _ in range(max_rounds):
        nxt = html.unescape(unquote(out))
        if nxt == out:
            break
        out = nxt
    return out


def _positional_breakout(payload: str, marker: str, body: str, idx: int) -> list[str]:
    """Claim a tag-breakout only when the (decoded) PAYLOAD's CONTIGUOUS
    neighborhood around the marker reproduces byte-for-byte in the response
    at the marker's actual position, AND that neighborhood contains an
    unescaped `<` (F1b / T2 follow-up).

    Two defects in the prior ±2-isolated-offset check (T2/R3/R4):
    (a) a fixed radius=2 window only ever captured `>` for two of the three
    shipped XSS payloads (`reflect-unique-marker`'s own `<` sits at offset
    -3, `attr-breakout`'s at -2 so it scraped by) — a filter that encodes
    `<` but passes `>` through (a common hand-rolled or WAF shape) then
    satisfied the OLD check on a lone, inert `>` in a text node. (b)
    checking isolated offsets independently (not a contiguous run) let the
    page's OWN markup char at the same offset satisfy the check without the
    payload's neighborhood actually reproducing.

    Fix: widen the window to the payload's own nearest `<` on either side
    of the marker (so the window is exactly as large as it needs to be,
    not a magic constant), require the WHOLE window to match verbatim, and
    require `<` — never a bare `>` — to be among the survived chars.
    """
    if not payload:
        return []
    p_idx = payload.find(marker)
    if p_idx < 0:
        return []
    span = len(marker)
    left_lt = payload.rfind("<", 0, p_idx)
    right_lt = payload.find("<", p_idx + span)
    left = (p_idx - left_lt) if left_lt >= 0 else 2
    right = (right_lt - (p_idx + span) + 1) if right_lt >= 0 else 2
    left, right = max(left, 2), max(right, 2)
    p_start = max(0, p_idx - left)
    p_end = min(len(payload), p_idx + span + right)
    payload_window = payload[p_start:p_end]
    rel_left = p_idx - p_start
    rel_right = p_end - (p_idx + span)
    b_start, b_end = idx - rel_left, idx + span + rel_right
    if b_start < 0 or b_end > len(body):
        return []
    if body[b_start:b_end] != payload_window:
        return []
    survived = sorted(set(c for c in payload_window if c in _DANGEROUS))
    if "<" not in survived:
        return []
    return survived


def _in_unclosed_js_string(text: str, idx: int) -> str | None:
    """Naive single/double-quoted JS string-literal state scanner
    (backslash-escape aware; no comment/regex/template-literal handling —
    adequate to tell "idx is still trapped inside an open quoted string
    literal" from "every quote before idx already paired off, so idx sits
    in bare script code"). Returns the still-open quote char, or None.

    This is what F1a's fix is built on: a marker landing inside a <script>
    element is NOT by itself proof of a breakout — only a marker that has
    escaped out of its surrounding string literal (quote state None at
    idx: either never quoted, or a quote the payload itself closed) is."""
    quote: str | None = None
    i, n = 0, min(idx, len(text))
    while i < n:
        c = text[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in ("'", '"'):
            quote = c
        i += 1
    return quote


def _reflection(spec: OracleSpec, baseline, responses, marker, payload: str = "") -> OracleResult:
    if not marker:
        return OracleResult(False, "none", "reflection", {"why": "no marker"})
    if marker in _body(baseline):
        return OracleResult(False, "none", "reflection", {"why": "marker pre-exists in baseline"})
    body = _body(responses[0] if responses else None)
    if marker not in body:
        return OracleResult(False, "none", "reflection", {"why": "marker not reflected"})

    # strong if EITHER: (a) the marker lands in a <script> element AND is not
    # still trapped inside an open quoted JS string literal at that point
    # (F1a — merely landing inside ANY <script>, including a non-executable
    # JSON-LD block, used to be unconditionally strong with no check that a
    # surrounding quote was ever actually broken out of); or (b) a breakout
    # char the INJECTED PAYLOAD itself placed next to the marker survives,
    # contiguous and unencoded, at that exact position (F1b —
    # `_positional_breakout`). Proximity/set-membership alone is not enough —
    # real page markup around a harmless reflection (an attribute value, a
    # URL path segment, an HTML-encoded breakout) also puts '<'/'>' near the
    # marker without being an injected breakout.
    executable = _executable_context(body, marker)
    idx = body.index(marker)
    decoded_payload = _decode(payload or "")
    survived = _positional_breakout(decoded_payload, marker, body, idx)
    breakout = bool(survived)
    exec_proof = False
    if executable:
        span = next(((s, e) for (s, e) in _script_spans(body) if s <= idx < e), None)
        quote_state = _in_unclosed_js_string(body[span[0]:span[1]], idx - span[0]) if span else None
        exec_proof = quote_state is None
    if exec_proof or breakout:
        return OracleResult(True, "strong", "reflection",
                            {"context": "executable" if exec_proof else "tag-breakout",
                             "survived_chars": survived})
    if executable:
        return OracleResult(True, "weak", "reflection",
                            {"context": "executable", "survived_chars": survived,
                             "why": "reflection-still-trapped-in-quoted-js-string"})
    return OracleResult(True, "weak", "reflection", {"context": "inert", "survived_chars": survived})


def _sql_error(spec, baseline, responses, marker) -> OracleResult:
    for r in responses:
        m = _SQL_ERRORS.search(_body(r))
        if m:
            return OracleResult(True, "strong", "sql-error", {"match": m.group(0)[:80]})
    return OracleResult(False, "none", "sql-error", {})


def _time(spec, baseline, responses, marker) -> OracleResult:
    try:
        threshold = float(spec.expect)
    except (TypeError, ValueError):
        threshold = 5000.0
    base_ms = float((baseline or {}).get("elapsed_ms", 0) or 0)
    over = 0
    for r in responses:
        ms = float(r.get("elapsed_ms", 0) or 0)
        if ms >= threshold and (base_ms == 0 or ms >= base_ms + threshold * 0.8):
            over += 1
    # R4(d): a reviewer judging a time-based finding needs to know whether
    # the slow responses were ordinary 200s or e.g. a 500 timeout/edge
    # block, without re-reading the raw `responses` list by hand -- the
    # delay alone doesn't say which.
    def _status_or_none(r):
        try:
            return int(r.get("status"))
        except (TypeError, ValueError):
            return None
    statuses = [_status_or_none(r) for r in responses]
    if over >= 2:
        return OracleResult(True, "strong", "time",
                            {"over_threshold": over, "threshold_ms": threshold, "statuses": statuses})
    if over == 1:
        return OracleResult(True, "weak", "time",
                            {"over_threshold": 1, "threshold_ms": threshold, "statuses": statuses})
    return OracleResult(False, "none", "time", {"statuses": statuses})


def _diff(spec, baseline, responses, marker) -> OracleResult:
    if not spec.expect or not responses:
        return OracleResult(False, "none", "diff", {})
    # boolean oracle: TRUE-payload (responses[0]) vs FALSE-payload (responses[1])
    # response-length differential — length is a cleaner signal than page text.
    if spec.expect == "len-differs":
        if len(responses) < 2:
            return OracleResult(False, "weak", "diff", {"why": "need true+false responses"})
        la, lb = len(_body(responses[0])), len(_body(responses[1]))
        bigger, smaller = max(la, lb), min(la, lb)
        if bigger == 0:
            return OracleResult(False, "none", "diff", {"why": "empty responses"})
        ratio = (bigger - smaller) / bigger
        if ratio >= 0.3:
            return OracleResult(True, "strong", "diff",
                                {"mode": "bool-len", "true_len": la, "false_len": lb, "ratio": round(ratio, 3)})
        return OracleResult(False, "none", "diff",
                            {"mode": "bool-len", "ratio": round(ratio, 3)})
    primary = _body(responses[0])
    if spec.expect not in primary:
        return OracleResult(False, "none", "diff", {"why": "primary expect absent"})
    if spec.expect in _body(baseline):
        return OracleResult(False, "none", "diff", {"why": "expect pre-exists in baseline"})
    # each confirm.expect must appear in its own follow-up response
    for i, c in enumerate(spec.confirm):
        want = c.get("expect")
        resp = responses[i + 1] if i + 1 < len(responses) else None
        if not want or resp is None or want not in _body(resp):
            return OracleResult(True, "weak", "diff", {"primary": spec.expect, "confirm_failed": want})
    return OracleResult(True, "strong", "diff", {"primary": spec.expect,
                                                 "confirms": [c.get("expect") for c in spec.confirm]})


def _signature(spec, baseline, responses, marker) -> OracleResult:
    want = spec.expect or ""
    for r in responses:
        if want and want in _body(r) and int(r.get("status", 0)) < 400:
            return OracleResult(True, "strong", "signature", {"match": want})
    return OracleResult(False, "none", "signature", {})


def _header(spec, baseline, responses, marker) -> OracleResult:
    resp = responses[0] if responses else {}
    rule = spec.expect or ""
    if rule == "acao-reflects+acac-true":
        acao = (header_from(resp, "access-control-allow-origin") or "").strip()
        acac = (header_from(resp, "access-control-allow-credentials") or "").strip().lower()
        if marker and acao == marker and acac == "true":
            return OracleResult(True, "strong", "header",
                                {"acao": acao, "acac": acac})
        return OracleResult(False, "none", "header", {"acao": acao, "acac": acac})
    if rule == "location-to-marker":
        loc = header_from(resp, "location") or ""
        # Require the marker's HOST in the Location — a bare "//" (legit
        # protocol-relative redirect to another host) is NOT our open-redirect.
        from urllib.parse import urlparse
        mhost = urlparse(marker or "").netloc or (marker or "")
        if mhost and mhost in loc:
            return OracleResult(True, "strong", "header", {"location": loc, "marker_host": mhost})
        return OracleResult(False, "none", "header", {"location": loc})
    if rule == "host-reflected":
        if marker and marker in _body(resp):
            return OracleResult(True, "strong", "header", {"why": "injected host reflected"})
        return OracleResult(False, "none", "header", {})
    return OracleResult(False, "none", "header", {"why": f"unknown header rule {rule!r}"})


def _oob(spec, baseline, responses, marker, collaborator) -> OracleResult:
    if collaborator is not None and marker and collaborator.polled(marker):
        return OracleResult(True, "strong", "oob", {"token": marker})
    # no callback infra / no hit yet -> a signal, never EVIDENCE
    return OracleResult(False, "weak", "oob", {"note": "no OOB callback; differential only"})


def _status_int(resp) -> int:
    try:
        return int((resp or {}).get("status") or 0)
    except (TypeError, ValueError):
        return 0


def _invalid_accepted(spec, baseline, responses, marker) -> OracleResult:
    """Improper input validation: a deliberately-invalid value is accepted.

    `baseline` is the VALID write's own response (Wave-1 review resolution,
    option b: the executor sends a real, sanctioned second write to form
    this contrast, since `agent/corpus.py`'s RequestRecord carries no
    recorded valid-response status at all); `responses[0]` is the
    invalid-primary write (no confirm-GET is sent in Wave-1: the weak-only
    oracle would ignore it).

    WEAK-ONLY in Wave-1 (spec "## Adjudication" item B): this oracle can
    NEVER return `strong`. A substring-`marker`-in-body persistence check was
    proven (three review lenses) to mint false `strong` on mass-assignment /
    common-value markers and on 2xx validation-rejections that merely reflect
    the input. Baseline 2xx AND primary 2xx is therefore only a warm lead
    routed to the hunter, never 7-Q-gate EVIDENCE. The deterministic `strong`
    persistence proof (record-targeting confirm-GET + structural field==value
    match + baseline-absence + marker contract) is deferred to the merged
    Task 3 -- spec "## Adjudication" item C. `marker` is intentionally unused
    here. `baseline is None` (no contrast at all) is reported distinctly from
    `baseline present but non-2xx`.
    """
    if baseline is None:
        return OracleResult(False, "none", "invalid-accepted", {"why": "no-baseline-contrast"})
    b = _status_int(baseline)
    p = _status_int(responses[0] if responses else None)
    ev = {"baseline_status": b, "primary_status": p}
    if not (200 <= b < 300):
        return OracleResult(False, "none", "invalid-accepted", {**ev, "why": "baseline-not-2xx"})
    if not (200 <= p < 300):
        return OracleResult(False, "none", "invalid-accepted", {**ev, "why": "primary-rejected"})
    return OracleResult(True, "weak", "invalid-accepted",
                        {**ev, "why": "accepted-status-only-strong-deferred-to-t3"})


_DISPATCH = {
    # "reflection" is NOT here — evaluate() intercepts and dispatches it to
    # _reflection directly (it needs the `payload` kwarg this table can't carry).
    "sql-error": _sql_error,
    "time": _time,
    "diff": _diff,
    "signature": _signature,
    "header": _header,
    "invalid-accepted": _invalid_accepted,
}


def evaluate(spec: OracleSpec, *, baseline: dict | None, responses: list[dict],
             marker: str | None, payload: str = "",
             collaborator: OOBCollaborator | None = None) -> OracleResult:
    """Judge `responses` against `spec`. Pure; `responses` are send_fn-shape dicts.

    `payload` is the string actually injected for the primary send (the
    caller's responsibility to pass the post-mutation value, not a template
    default). Only `reflection` consumes it, to anchor a tag-breakout claim
    to a dangerous char the payload itself contained; every other oracle
    ignores it, and omitting it keeps a reflection verdict capped at
    weak/inert unless the executable-context branch fires.
    """
    otype = normalize_type(spec.type)
    # time is exempt from the not-judgeable gate: a blocked/404/WAF response
    # still carries real latency, so a timing signal is meaningful even when
    # the body itself is dead-end boilerplate we'd otherwise refuse to score.
    # oob is exempt too: the proof lives in the collaborator callback, not the
    # in-band response — a blind SSRF to a metadata URL very often comes back
    # 403/404/500 in-band even when the OOB side-channel fired clean.
    if otype == "oob":
        return _oob(spec, baseline, responses, marker, collaborator)
    if otype == "reflection":
        # F2 (A1/A2/A3): the gate's old exemption covered ONLY the executable
        # branch, so a genuine, PROVEN breakout (a surviving tag-breakout, or
        # an executable-context escape — see `_reflection`'s own proof logic,
        # fixed under F1) on a 404/410 page, a 200 "not found"/"access
        # denied" heading, or a sparse boilerplate-stripped body was refused
        # before `_reflection` ever got a chance to say so — not even a WEAK
        # lead. Fix: compute the reflection verdict FIRST, and bypass the
        # not-judgeable gate for ANY `strong` result (both branches), not
        # just the executable one. A `strong` reflection is proof regardless
        # of status/boilerplate: the browser renders this EXACT body.
        result = _reflection(spec, baseline, responses, marker, payload=payload)
        if result.tier == "strong":
            return result
        if responses:
            judgeable, reason = response_is_judgeable(responses[0])
            if not judgeable:
                return OracleResult(False, "none", "reflection", {"why": f"not-judgeable:{reason}"})
        return result
    # Only responses[0] (the primary send) is gated, and only once: every
    # single-response oracle (_sql_error/_signature/_header) reads
    # responses[0] exclusively, and _diff reads secondaries itself to compute
    # its differential — a dead CONFIRM send (e.g. a false-branch 404 that is
    # itself the positive boolean-SQLi/SSTI differential) must not discard a
    # live primary finding or get gated out of its own differential. `time`
    # stays exempt here too: a blocked/404/WAF response still carries real
    # latency, so a timing signal is meaningful even when the body itself is
    # dead-end boilerplate the gate would otherwise refuse to score.
    if otype != "time" and responses:
        judgeable, reason = response_is_judgeable(responses[0])
        if not judgeable:
            return OracleResult(False, "none", otype, {"why": f"not-judgeable:{reason}"})
    fn = _DISPATCH.get(otype)
    if fn is None:
        return OracleResult(False, "none", otype, {"why": f"unknown oracle type {otype!r}"})
    return fn(spec, baseline, responses, marker)
