"""Deterministic IDOR/BOLA authz-lead detection.

The battery does NOT re-implement authorization replay — that is
`impact_validation` / `auth_hunt`. It supplies the missing *surface*: the
id-bearing endpoints that are authz candidates, shaped for
`impact_validation.impact_check`. This is the piece whose absence left
broken-access-control at 0/9 in the 2026-10-17 eval (no lead ever covered it).
"""

from __future__ import annotations

import re

from amaterasu.agent.endpoint_matrix import endpoint_vuln_classes

_ID_PARAMS = {"id", "uid", "user_id", "userid", "account_id", "account", "order",
              "order_id", "invoice", "doc", "document", "pid", "oid", "uuid",
              "gid", "ref", "customer", "profile"}
_NUM_SEG = re.compile(r"/\d{2,}(?:/|$)")
_UUID_SEG = re.compile(r"/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-", re.I)
_AUTHZ_MATRIX = {"idor", "broken-access-control", "bola"}


def detect(endpoints: list[dict], *, host_tech: dict | None = None) -> list[dict]:
    """Return authz candidate dicts (shaped for impact_check) for id-bearing endpoints."""
    out: list[dict] = []
    seen: set[tuple] = set()
    for ep in endpoints or []:
        url = ep.get("url")
        path = ep.get("path") or ""
        params = [str(p).lower() for p in (ep.get("params") or [])]
        id_param = next((p for p in params if p in _ID_PARAMS), None)
        pathy = bool(_NUM_SEG.search(path) or _UUID_SEG.search(path))
        try:
            mcls = {c for (c, _p, _t, _r) in endpoint_vuln_classes(ep, host_tech or {})}
        except Exception:
            mcls = set()
        if not (id_param or pathy or (mcls & _AUTHZ_MATRIX)):
            continue
        target = url or path
        key = (target, id_param or "")
        if key in seen:
            continue
        seen.add(key)
        out.append({"vuln_class": "idor", "url": target, "seed_url": target,
                    "endpoint": ep, "param": id_param or ""})
    return out
