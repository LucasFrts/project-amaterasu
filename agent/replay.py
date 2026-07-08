"""SP3 §4.3 deterministic replay engine: reconstruct a captured object-scoped
request (slice 1), inject a chosen identity's headers, enforce the scope +
destructive gates, and send it through an injected egress transport. Pure logic +
an injected send_fn seam — no network here (egress is the send_fn's job, wired in
slice 4)."""
from __future__ import annotations

from amaterasu.agent import session as session_mod
from amaterasu.agent.config import NON_IDEMPOTENT_METHODS


def _inject_identity(headers: dict, identity) -> dict:
    """Neutral captured headers + the chosen identity's headers (Cookie + auth
    headers via session.header_args). identity None = unauth (nothing added)."""
    out = dict(headers or {})
    if identity:
        for line in session_mod.header_args(identity):
            key, _, val = line.partition(":")
            out[key.strip()] = val.strip()
    return out


def replay(instance: dict, *, identity, scope_gate, send_fn,
           confirm: bool = False) -> dict:
    """Replay one captured request as `identity` (an AuthContext dict, or None for
    unauth). Gates: the URL and any reconstructed Host: header must be in scope;
    a non-idempotent method needs confirm=True. Returns the send_fn response record,
    or {"refused": <reason>, ...} when a gate blocks it. send_fn(method, url,
    headers, body) -> {status, headers, body} is the injected egress transport."""
    method = str(instance.get("method", "GET")).upper()
    url = str(instance.get("url", "") or "")
    if not scope_gate.allows(url):
        return {"refused": "out-of-scope", "url": url}
    if method in NON_IDEMPOTENT_METHODS and not confirm:
        return {"refused": "destructive-needs-confirm", "method": method}
    headers = _inject_identity(instance.get("headers"), identity)
    host_hdr = next((v for k, v in headers.items() if k.lower() == "host"), None)
    if host_hdr and not scope_gate.allows(host_hdr):
        return {"refused": "out-of-scope-host-header", "host": host_hdr}
    return dict(send_fn(method, url, headers, instance.get("body")) or {})


def replay_matrix(instance: dict, *, owner_identity, other_identity, scope_gate,
                  send_fn, confirm: bool = False) -> dict:
    """3-way replay of one instance (SP3 §4.3): own (owner_identity), cross
    (other_identity), unauth (None). A None identity slot yields None for that key;
    unauth always runs. Feed the result to diff.classify with the owner baseline."""
    def _r(idc):
        return replay(instance, identity=idc, scope_gate=scope_gate,
                      send_fn=send_fn, confirm=confirm)
    return {
        "own": _r(owner_identity) if owner_identity else None,
        "cross": _r(other_identity) if other_identity else None,
        "unauth": _r(None),
    }
