"""Liveness + param-removed baseline pass (request-corpus-pipeline plan, Task 4).

Archive-sourced URLs (gau/katana/waybackurls) are mostly dead, and dead/error
pages often echo the injected param back regardless of whether a real
vulnerability is present — the predecessor branch's oracle gate already
catches that at judging time, but probing every dead URL anyway would waste
the whole budget before bucketing (Task 3) or ranking (Task 5) ever run.

This pass runs BEFORE bucketing: for each (deduped, in-scope) record it sends
one liveness probe and, only when that probe is live AND the record actually
carries query params, one second request with every query param stripped
(the "baseline"). A record with no query params has nothing a baseline could
differ on (`param_echo` is structurally False there), so no baseline is sent
for it — probing it twice would just double the request volume for no signal.

The probe leg never replays the record's own archived param VALUE. It
substitutes a fixed, harmless, non-payload-shaped marker for every query
param instead (`_PROBE_MARKER`) — liveness only needs the endpoint to answer,
and an archived value can itself be another hunter's payload (an absolute
redirect/SSRF target, a script tag, ...) left behind in gau/wayback output;
replaying it here would fire that payload outside the battery's oracle/gate
and outside this stage's own scope-of-intent. The archived value stays on the
record as metadata for the battery, which judges real payloads under its own
oracle. `param_echo` then reuses the same marker-reflection pattern as
`agent/battery/oracle.py`'s `_reflection`: true only when the marker is
present in the probe response and ABSENT from the baseline response — an
error page that already contains the marker's literal text in both (vanishly
unlikely, since the marker is a long non-dictionary token) is not a signal.

Pure w.r.t. network: `send_fn` and `scope_gate` are both injected (the same
`send_fn(method, url, headers, body) -> {status, headers, body}` seam
`agent/replay.py` uses — including its `{"status": 0, "refused": "..."}`
transport/egress-refusal shape, which this module reads explicitly rather
than folding into "dead"), and `pacer` is `agent/pacer.py`'s `Pacer` (Task 2)
or None. Every send always uses GET — this stage asks "is this endpoint
alive", never replays the record's own (possibly non-idempotent) method, so
it needs no `confirm` gate and never performs a write. Because of that, an
anonymous GET's 404 is NOT trusted as "dead" for a record whose real method
is non-GET, or whose capture was observed authed: many apps 404 an
anti-enumeration response to the wrong verb or an anonymous caller on a route
that is very much alive for its real method/session (`agent/evidence.py`'s
own 403-is-surface reasoning is the same shape of trust call).

Fail-closed, never raises: an out-of-scope or unparseable record is refused
and never sent; a record whose probe itself errors (timeout, connection
refused, or any exception out of an injected `scope_gate`/`pacer` seam) is
caught per-record and marked dead/refused, not re-raised. A refused or failed
record still yields exactly one row — a batch of N records always returns N
(deduped, capped) rows, never fewer because one of them blew up.
"""
from __future__ import annotations

from collections import defaultdict, deque
from typing import Callable
from urllib.parse import urlencode, urlparse

from .corpus import RequestRecord, merge
from .evidence import is_waf_block_response
from .param_patterns import classify as _classify_param

# Per-host probe budget. Lives here (not agent/config.py) because Task 3 owns
# that file this wave; a later wiring task may re-export it from config.py.
PROBE_CAP_PER_HOST: int = 300

# Statuses that mean "this URL is not worth a second (baseline) request" for a
# record probed on its real verb/auth level — a clean dead end, a rate limit,
# or a bad-request response. 5xx is handled separately (any 500-599). A 403
# WAF/edge block is detected via content (see is_waf_block_response below),
# not status, because a plain app-level 403 is real reached surface.
_DEAD_STATUSES_BASE = frozenset({400, 404, 410, 429})

# Harmless, non-payload-shaped marker substituted for every query param value
# on the liveness probe (never the record's archived value — see module
# docstring). Long and alnum-only so it never collides with real page text and
# never reads as an attack to a WAF/log.
_PROBE_MARKER = "zzCorpusLivenessMk7f3q"


def is_probe_worthy(r: RequestRecord) -> bool:
    """False for a record whose URL isn't even a well-formed http(s) URL — a
    record this malformed can't be sent OR scope-checked meaningfully, so it
    is refused before either, never coerced into a probe."""
    try:
        parsed = urlparse(r.url)
    except ValueError:
        return False
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


def _host_of(url: str) -> str:
    """Normalized destination key: lowercased host, userinfo and a trailing
    dot stripped, the scheme-default port dropped — so `Example.com`,
    `user@example.com`, `example.com:443` and `example.com.` all collapse to
    one key. Used both as the per-host cap bucket and the pacer key, so
    authority variants a real gau/katana/waybackurls dump routinely emits
    can't multiply either the cap or the per-host rate ceiling."""
    try:
        parsed = urlparse(url)
    except ValueError:
        return ""
    netloc = parsed.netloc
    if not netloc:
        return ""
    if "@" in netloc:
        netloc = netloc.rsplit("@", 1)[-1]
    host, _, port = netloc.rpartition(":") if ":" in netloc else (netloc, "", "")
    host = host.lower().rstrip(".") or host.lower()
    default_port = {"http": "80", "https": "443"}.get(parsed.scheme)
    if port and port != default_port:
        return f"{host}:{port}"
    return host


def _probe_url(record: RequestRecord, *, drop_query: bool = False) -> str:
    if drop_query or not record.query_params:
        return record.url
    marker_params = {str(name): _PROBE_MARKER for name in record.query_params}
    return f"{record.url}?{urlencode(marker_params)}"


def _safe_send(send_fn: Callable, url: str) -> dict:
    """GET `url` through `send_fn`. A transport exception (timeout, refused
    connection, DNS failure) degrades to an explicit `refused` marker rather
    than propagating OR silently folding into a "dead" response — a
    slow/unreachable host must not abort the whole batch, but it also must
    not be misread as a confirmed-dead target (see `probe_corpus`)."""
    try:
        resp = dict(send_fn("GET", url, {}, None) or {})
    except Exception as exc:
        return {"status": None, "headers": {}, "body": None,
                "refused": f"transport-error:{type(exc).__name__}"}
    resp.setdefault("refused", None)
    return resp


def _status_int(status) -> int | None:
    if isinstance(status, int) and not isinstance(status, bool):
        return status
    return None


def _dead_statuses_for(record: RequestRecord) -> frozenset:
    dead = _DEAD_STATUSES_BASE
    if record.method != "GET" or record.auth_level == "authed":
        # An anonymous GET's 404 proves nothing about a non-GET or
        # authed-only route (anti-enumeration 404, method-not-registered
        # 404) — treat it as inconclusive, not dead.
        dead = dead - {404}
    return dead


def _is_dead_status(status: int, record: RequestRecord) -> bool:
    if status in _dead_statuses_for(record):
        return True
    return 500 <= status < 600


def _echoes(value, baseline_value) -> bool:
    """True only when the marker this probe substituted for every query-param
    value shows up in `value` and NOT in `baseline_value` — the same
    marker-reflection + baseline-pre-existence pattern `agent/battery/
    oracle.py`'s `_reflection` uses, which structurally can't fire on an
    incidental short-name/short-value substring match the way a bare
    `name in body` test can."""
    if not isinstance(value, str) or _PROBE_MARKER not in value:
        return False
    if isinstance(baseline_value, str) and _PROBE_MARKER in baseline_value:
        return False
    return True


def _header_value(headers: dict | None, name: str) -> str | None:
    for key, value in (headers or {}).items():
        if str(key).lower() == name:
            return value
    return None


def _header_echo(headers: dict | None, baseline_headers: dict | None) -> bool:
    """Same marker-reflection test as `_echoes`, over the `Location` header
    instead of the body (finding #12 of the 2026-10-24 Task 5 round-1
    review): a blind open-redirect that 302s with the marker placed straight
    into `Location` — never touching the body — used to score
    `param_echo=False` identically to an endpoint that never reflected the
    marker at all, so corpus_rank's ranking could never tell the two apart."""
    return _echoes(_header_value(headers, "location"), _header_value(baseline_headers, "location"))


def _param_echo(record: RequestRecord, probe_body, baseline_body, *,
                 probe_headers: dict | None = None,
                 baseline_headers: dict | None = None) -> bool:
    """True when the probe marker reflects back either in the response body
    or in the `Location` header, and does not in the matching baseline
    response — body-only reflection used to be the sole signal, which
    systematically missed header-only reflection (blind open-redirect,
    SSRF-via-redirect) in favor of any endpoint that merely echoed text back
    (finding #12)."""
    if not record.query_params:
        return False
    return _echoes(probe_body, baseline_body) or _header_echo(probe_headers, baseline_headers)


def _order_for_cap(recs: list[RequestRecord]) -> list[RequestRecord]:
    """Order a host's deduped records before the per-host cap truncates them.
    A record whose query-param name matches a known vuln-class pattern
    (`param_patterns.classify` — free, no-network) sorts first, GLOBALLY,
    ahead of every unmatched record — a cap placed after this ordering keeps
    the interesting record regardless of how many unremarkable records from
    other paths precede it in harvest order. The unmatched remainder is then
    round-robined by path, so one path's volume of unremarkable records still
    can't fill the whole cap on its own ahead of a different path's (also
    unmatched) records. This is a priority ordering, never a filter (spec sec
    1.5) — every record is still present in the output, just reordered."""
    matched: list[RequestRecord] = []
    unmatched_by_path: dict[str, deque] = defaultdict(deque)
    for r in recs:
        try:
            is_matched = any(_classify_param(n, url=r.url) for n in r.query_params)
        except Exception:
            is_matched = False
        if is_matched:
            matched.append(r)
            continue
        try:
            path = urlparse(r.url).path
        except ValueError:
            path = r.url
        unmatched_by_path[path].append(r)

    queues = list(unmatched_by_path.values())
    rest: list[RequestRecord] = []
    while any(queues):
        for q in queues:
            if q:
                rest.append(q.popleft())
    return matched + rest


def _probe_one(record: RequestRecord, *, send_fn, scope_gate, pacer) -> dict:
    row = {
        "record": record, "live": False, "status": None, "len": None,
        "baseline_status": None, "baseline_len": None, "param_echo": False,
        "refused": None,
        # `sent`/`baseline_sent`: set True at the ONE place each leg's real
        # wire send is attempted, never inferred afterward from a `refused`
        # string. A consumer (orchestrator telemetry) that classified
        # `refused in {"malformed-url", "out-of-scope"}` to guess "was this
        # sent" drifted the moment a new pre-send refusal string was added
        # here, and a `probe-error:*` raised by a pre-send seam (pacer.
        # acquire, scope_gate.allows, in `probe_corpus`'s own except) was
        # miscounted as sent traffic -- fix-round findings 2/6. These two
        # booleans make that classification unnecessary.
        "sent": False, "baseline_sent": False,
    }
    if not is_probe_worthy(record):
        row["refused"] = "malformed-url"
        return row
    if not scope_gate.allows(record.url):
        row["refused"] = "out-of-scope"
        return row

    host = _host_of(record.url)
    probe_url = _probe_url(record)
    if pacer is not None:
        pacer.acquire(host)
    row["sent"] = True
    resp = _safe_send(send_fn, probe_url)
    refused = resp.get("refused")
    status = resp.get("status")
    body = resp.get("body")
    row["len"] = len(body) if isinstance(body, str) else None

    if refused:
        # Either send_fn raised (folded into `refused` by _safe_send above),
        # or the sender itself reports a transport/egress refusal in its
        # return value (agent/replay.py's `{"status": 0, "refused": "..."}`
        # shape, e.g. "egress-leak" or "send-error:..."). Either way this is
        # NOT a response that came back from the target — never phantom-live,
        # never a second (baseline) request.
        row["refused"] = str(refused)
        return row
    if status is None or status == 0:
        # No `refused` string, but no usable response either (a custom
        # send_fn that returns status 0/None without explaining why).
        row["refused"] = "no-response"
        return row
    if is_waf_block_response(body):
        row["status"] = _status_int(status)
        row["refused"] = "waf-block"
        return row

    status_int = _status_int(status)
    row["status"] = status_int
    if status_int is None or _is_dead_status(status_int, record):
        return row  # dead (or unparseable status) -> no second probe

    row["live"] = True
    if not record.query_params:
        return row  # nothing a baseline could differ on -> skip it entirely

    baseline_url = _probe_url(record, drop_query=True)
    if pacer is not None:
        pacer.acquire(host)
    row["baseline_sent"] = True
    baseline_resp = _safe_send(send_fn, baseline_url)
    baseline_refused = baseline_resp.get("refused")
    baseline_body = baseline_resp.get("body")
    row["baseline_status"] = _status_int(baseline_resp.get("status"))
    row["baseline_len"] = len(baseline_body) if isinstance(baseline_body, str) else None
    if not baseline_refused:
        row["param_echo"] = _param_echo(record, body, baseline_body,
                                         probe_headers=resp.get("headers"),
                                         baseline_headers=baseline_resp.get("headers"))
    return row


def probe_corpus(records, *, send_fn, scope_gate, pacer=None, cap=None,
                   stats: dict | None = None) -> list[dict]:
    """Dedup `records` by shape (`corpus.merge`), probe each once for
    liveness, and — only for a live record that carries query params — once
    more with its query params stripped (the baseline). Truncates per
    destination host at `cap` (default `PROBE_CAP_PER_HOST`) AFTER dedup and
    AFTER a cheap value-aware reordering (`_order_for_cap`), so the cap bounds
    real probe volume on the records most worth probing, not an arbitrary
    harvest-order prefix. Every send is routed through `pacer.acquire` (by
    normalized host) when a pacer is given.

    `stats`, when given, is filled in place with `cap_dropped` — the count of
    records the per-host cap truncated, counted HERE where the truncation
    happens rather than subtracted by a caller from `deduped - probed -
    not_sent` (fix-round findings 4/8: that subtraction is not attributable,
    because this function's own internal `merge()` can also collapse records,
    and the two causes are otherwise indistinguishable from outside).

    Never raises: a record whose own processing throws (a scope_gate or pacer
    seam that raises, not just send_fn) is caught per-record and still yields
    exactly one row, so one bad record can never cost the rows already
    computed for every record before it. Such a row's `sent`/`baseline_sent`
    are left False — the exception is from a pre-send seam (scope_gate/pacer),
    never from a send itself (`_safe_send` already folds a transport
    exception into a `refused` row, not a raise), so counting it as sent
    traffic would be wrong (fix-round finding 2)."""
    cap = PROBE_CAP_PER_HOST if cap is None else cap
    deduped = merge(records or [])

    by_host: dict[str, list[RequestRecord]] = {}
    for r in deduped:
        by_host.setdefault(_host_of(r.url), []).append(r)

    rows: list[dict] = []
    for recs in by_host.values():
        try:
            ordered = _order_for_cap(recs)
        except Exception:
            ordered = recs
        if stats is not None:
            stats["cap_dropped"] = stats.get("cap_dropped", 0) + max(0, len(ordered) - cap)
        for r in ordered[:cap]:
            try:
                rows.append(_probe_one(r, send_fn=send_fn, scope_gate=scope_gate, pacer=pacer))
            except Exception as exc:
                rows.append({
                    "record": r, "live": False, "status": None, "len": None,
                    "baseline_status": None, "baseline_len": None,
                    "param_echo": False, "refused": f"probe-error:{type(exc).__name__}",
                    "sent": False, "baseline_sent": False,
                })
    return rows
