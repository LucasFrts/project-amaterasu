"""Liveness + param-removed baseline pass (request-corpus-pipeline plan, Task 4).

Archive-sourced URLs (gau/katana/waybackurls) are mostly dead, and dead/error
pages often echo an injected param back regardless of whether a real
vulnerability is present — the predecessor branch's oracle gate already
catches that at judging time, but probing every dead URL anyway would waste
the whole budget before bucketing (Task 3) or ranking (Task 5) ever run.

This pass runs BEFORE bucketing: for each (deduped, in-scope) record it sends
one liveness probe and, only when that probe is live, one second request with
every query param stripped (the "baseline"). `param_echo` is the cheap
pre-signal Task 5's ranker uses: true only when the probe response echoes a
param name/value that the baseline response does NOT — an error page that
echoes the param either way is not a signal, it's just how the page always
reads.

Pure w.r.t. network: `send_fn` and `scope_gate` are both injected (the same
`send_fn(method, url, headers, body) -> {status, headers, body}` seam
`agent/replay.py` uses), and `pacer` is `agent/pacer.py`'s `Pacer` (Task 2) or
None. Every send always uses GET — this stage asks "is this endpoint alive",
never replays the record's own (possibly non-idempotent) method, so it needs
no `confirm` gate and never performs a write.

Fail-closed, never raises: an out-of-scope or unparseable record is refused
and never sent; a record whose probe itself errors (timeout, connection
refused) is marked dead, not re-raised. A refused or failed record still
yields exactly one row — a batch of N records always returns N (deduped,
capped) rows, never fewer because one of them blew up.
"""
from __future__ import annotations

from typing import Callable
from urllib.parse import urlparse

from .corpus import RequestRecord, merge

# Per-host probe budget. Lives here (not agent/config.py) because Task 3 owns
# that file this wave; a later wiring task may re-export it from config.py.
PROBE_CAP_PER_HOST: int = 300

# Statuses that mean "this URL is not worth a second (baseline) request" —
# a connection failure (status None, see _safe_send) folds into the same
# dead bucket as a hard 404.
_DEAD_STATUSES = {404}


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
    try:
        return urlparse(url).netloc
    except ValueError:
        return ""


def _query_string(query_params: dict) -> str:
    from urllib.parse import urlencode
    return urlencode(query_params) if query_params else ""


def _probe_url(record: RequestRecord, *, drop_query: bool = False) -> str:
    if drop_query or not record.query_params:
        return record.url
    return f"{record.url}?{_query_string(record.query_params)}"


def _safe_send(send_fn: Callable, url: str) -> dict:
    """GET `url` through `send_fn`; a transport exception (timeout, refused
    connection, DNS failure) degrades to a dead-looking response rather than
    propagating — a slow/unreachable host must not abort the whole batch."""
    try:
        return dict(send_fn("GET", url, {}, None) or {})
    except Exception:
        return {"status": None, "headers": {}, "body": None}


def _body_echoes(body, name: str, value: str) -> bool:
    if not isinstance(body, str) or not body:
        return False
    return bool(name and name in body) or bool(value and value in body)


def _param_echo(record: RequestRecord, probe_body, baseline_body) -> bool:
    for name, value in record.query_params.items():
        if _body_echoes(probe_body, name, value) and not _body_echoes(baseline_body, name, value):
            return True
    return False


def _probe_one(record: RequestRecord, *, send_fn, scope_gate, pacer) -> dict:
    row = {
        "record": record, "live": False, "status": None, "len": None,
        "baseline_status": None, "baseline_len": None, "param_echo": False,
        "refused": None,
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
    resp = _safe_send(send_fn, probe_url)
    status = resp.get("status")
    body = resp.get("body")
    row["status"] = status
    row["len"] = len(body) if isinstance(body, str) else None
    row["live"] = status is not None and status not in _DEAD_STATUSES
    if not row["live"]:
        return row  # dead -> no second (baseline) probe, per the review focus

    baseline_url = _probe_url(record, drop_query=True)
    if pacer is not None:
        pacer.acquire(host)
    baseline_resp = _safe_send(send_fn, baseline_url)
    baseline_body = baseline_resp.get("body")
    row["baseline_status"] = baseline_resp.get("status")
    row["baseline_len"] = len(baseline_body) if isinstance(baseline_body, str) else None
    row["param_echo"] = _param_echo(record, body, baseline_body)
    return row


def probe_corpus(records, *, send_fn, scope_gate, pacer=None, cap=None) -> list[dict]:
    """Dedup `records` by shape (`corpus.merge`), probe each once for
    liveness, and — only for a live record — once more with its query
    params stripped (the baseline). Truncates per destination host at `cap`
    (default `PROBE_CAP_PER_HOST`) AFTER dedup, so the cap bounds real probe
    volume, not corpus noise. Every send is routed through `pacer.acquire`
    (by host) when a pacer is given."""
    cap = PROBE_CAP_PER_HOST if cap is None else cap
    deduped = merge(records or [])

    by_host: dict[str, list[RequestRecord]] = {}
    for r in deduped:
        by_host.setdefault(_host_of(r.url), []).append(r)

    rows: list[dict] = []
    for recs in by_host.values():
        for r in recs[:cap]:
            rows.append(_probe_one(r, send_fn=send_fn, scope_gate=scope_gate, pacer=pacer))
    return rows
