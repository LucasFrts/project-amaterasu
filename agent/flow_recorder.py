"""Ordered flow capture (S1 design, 2026-09-08).

A business-logic flaw lives in a SEQUENCE — cart, coupon, checkout — not in an
endpoint. `crawl.harvest_endpoints`/`observe_once` dedup by endpoint key and drop
order and values, which answers "which endpoints exist"; this module answers "what
happened, in what order, with what values".

Pure and deterministic: no LLM, no network, no clock. The backend (a CDP traffic
source) is injected, so the whole module is testable without a browser.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path

from amaterasu.agent.crawl import (_redact_query_creds, _strip_identity_headers,
                                   to_endpoint)
from amaterasu.agent.endpoint_matrix import is_sensitive

_STATE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_AUTH_TOKENS = ("/login", "/signin", "/session", "/logout", "/oauth", "/token",
                "/register", "/signup", "/password", "/mfa", "/2fa")


def flow_dir(apex_dir, name: str) -> Path:
    return Path(apex_dir) / "flows" / str(name)


def capture_ordered(backend, *, in_scope_fn, since=None, extra_strip=None) -> list[dict]:
    """Drain the backend's network events IN ORDER, with NO dedup and values kept.

    Credentials are scrubbed from headers and query strings; genuine object ids and
    request/response bodies are KEPT, because they are the flow's substance.
    An out-of-scope step is TAGGED `in_scope=False`, never dropped — the ledger must
    be complete to be auditable, and the hunt filters at its own boundary.
    Fail-open per step: a detail lookup that raises yields an empty header/body for
    that step rather than losing it.
    """
    steps: list[dict] = []
    for seq, row in enumerate(backend.observe_network(since=since) or []):
        url = str((row or {}).get("url", "") or "")
        if not url:
            continue
        try:
            detail = backend.get_request(row.get("reqid")) or {}
        except Exception:
            detail = {}
        steps.append({
            "seq": seq,
            "ts": row.get("ts") or seq,
            "method": str(row.get("method", "GET") or "GET").upper(),
            "url": _redact_query_creds(url),
            "headers": _strip_identity_headers(detail.get("headers") or {}, extra_strip),
            "body": detail.get("body"),
            "resp_status": int(row.get("status", 0) or 0),
            "resp_body": str(detail.get("resp_body", "") or ""),
            "in_scope": bool(in_scope_fn(url)),
            "source": "cdp",
        })
    return steps


def _step_type(method: str, path: str) -> str:
    lp = (path or "").lower()
    if any(tok in lp for tok in _AUTH_TOKENS):
        return "auth"
    if method in _STATE_METHODS:
        return "state-change" if not is_sensitive(lp) else "sensitive"
    if any(seg.isdigit() or len(seg) >= 16 for seg in lp.strip("/").split("/") if seg):
        return "read-object"
    if is_sensitive(lp):
        return "sensitive"
    return "read"


def label_flow(steps: list[dict]) -> list[dict]:
    """Deterministic step_type per step. Never an LLM. An operator-set label wins and
    is never auto-overwritten (carried from the 2026-07-13 recorder spec)."""
    out: list[dict] = []
    for s in steps or []:
        rec = dict(s)
        ep = to_endpoint(rec) or {}
        path = ep.get("path") or ""
        if not rec.get("operator_set"):
            rec["step_type"] = _step_type(str(rec.get("method", "GET")).upper(), path)
        rec["sensitive"] = bool(is_sensitive(path))
        out.append(rec)
    return out


def _write_body(bodies: Path, seq: int, kind: str, text: str) -> str:
    """Body files are keyed by SEQ plus a content hash — deliberately NOT by
    endpoint_key like crawl.persist_instances, whose key makes two calls to the same
    endpoint overwrite each other. In an ordered flow that collision is the normal
    case (POST /cart three times), so seq is what keeps the steps distinct."""
    h = hashlib.sha256((text or "").encode("utf-8", "replace")).hexdigest()[:16]
    p = bodies / f"{seq:04d}-{kind}-{h}.txt"
    p.write_text(text or "", encoding="utf-8")
    return str(p)


def persist_flow(apex_dir, name: str, steps: list[dict], *, meta: dict) -> Path:
    """Write flows/<name>/{flow.json,steps.jsonl,bodies/}. Bodies are offloaded and
    replaced by refs so the jsonl stays small and the bodies stay addressable."""
    d = flow_dir(apex_dir, name)
    bodies = d / "bodies"
    bodies.mkdir(parents=True, exist_ok=True)
    labeled = label_flow(steps)
    lines: list[str] = []
    for s in labeled:
        rec = dict(s)
        seq = int(rec.get("seq", 0))
        rec["body_ref"] = _write_body(bodies, seq, "req", rec.pop("body", "") or "")
        rec["resp_body_ref"] = _write_body(bodies, seq, "resp",
                                           rec.pop("resp_body", "") or "")
        lines.append(json.dumps(rec))
    (d / "steps.jsonl").write_text("\n".join(lines) + ("\n" if lines else ""),
                                   encoding="utf-8")
    manifest = {
        "name": str(name),
        "created": int(time.time()),
        "steps_recorded": len(labeled),
        **dict(meta or {}),
        "steps": [{k: v for k, v in json.loads(ln).items()
                   if k in ("seq", "method", "url", "step_type", "sensitive",
                            "in_scope", "label", "operator_set", "body_ref",
                            "resp_body_ref", "resp_status")}
                  for ln in lines],
    }
    (d / "flow.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return d


def load_flow(apex_dir, name: str) -> dict | None:
    """Inverse of persist_flow, with bodies re-inlined. None when absent."""
    d = flow_dir(apex_dir, name)
    p = d / "steps.jsonl"
    if not p.exists():
        return None
    manifest = {}
    mp = d / "flow.json"
    if mp.exists():
        try:
            manifest = json.loads(mp.read_text(encoding="utf-8"))
        except ValueError:
            manifest = {}
    steps: list[dict] = []
    for line in p.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        for ref_key, out_key in (("body_ref", "body"), ("resp_body_ref", "resp_body")):
            ref = rec.get(ref_key)
            try:
                rec[out_key] = Path(ref).read_text(encoding="utf-8") if ref else ""
            except OSError:
                rec[out_key] = ""
        steps.append(rec)
    out = dict(manifest)
    out["steps"] = steps
    out.setdefault("name", str(name))
    out["meta"] = {k: v for k, v in manifest.items() if k != "steps"}
    return out
