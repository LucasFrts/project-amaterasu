"""NXDOMAIN-reachable internal-vhost recon probe (the "Dennys" recon tip).

Recon surface-expansion. An in-scope hostname that does NOT resolve in public
DNS (NXDOMAIN) can still be a live INTERNAL vhost served behind the target's
edge IP — the public DNS record was simply never published, but the edge is
configured to route that `Host:` to an internal backend. This module finds
those: for each in-scope, non-resolving hostname it sends a GET to the target's
edge IP with `Host:` set to that hostname and compares the response to the
edge's default/baseline "no such vhost" response. A MATERIALLY DIFFERENT,
REPEATABLE response means a reachable internal vhost → seed it into the hunt
surface (same shape the js/openapi miners emit, tagged `source=nxdomain-probe`)
so the validation chain (spec → auth → read/write → SSRF) can work it.

Design (matches CLAUDE.md): deterministic + pure. The two integration seams —
DNS resolution (`resolver_fn`) and the HTTP request to the edge (`http_fn`) —
are injected, so tests never touch the network. Scope is enforced fail-closed:
only in-scope hostnames are ever probed (no `allow_fn` → nothing is a
candidate). Read-only (a single GET, bounded `repeat` re-check); never a flood.
Every failure path degrades to a no-op (no edge IP / no candidate / baseline
unreachable → `[]`), never raised.

FP-safety (why a surfaced vhost is real, not noise):
  1. A baseline default response must be obtained first; no baseline → no-op.
  2. Only hostnames that are BOTH in scope AND non-resolving are probed — a
     hostname that already resolves is a normal public host handled by recon,
     never treated as an "internal" vhost here.
  3. "Material" means a different HTTP status OR a body whose similarity to the
     baseline is below `similarity_threshold` — an identical-to-default page is
     never surfaced.
  4. The diff must be REPEATABLE: the host is probed twice and both responses
     must differ from the baseline AND be stable relative to each other, which
     kills a randomly-rotating / flapping default page from surfacing.
"""
from __future__ import annotations

import os
import secrets
from collections.abc import Callable, Iterable
from difflib import SequenceMatcher

from amaterasu.agent import js_api_miner as _jm

# A response that is at least as different as this (0..1, lower = more similar)
# from the baseline body counts as "material" when the status code matches.
DEFAULT_SIMILARITY_THRESHOLD = 0.90

Response = dict  # {"status": int, "body": str}


# ── response comparison ───────────────────────────────────────────────────────

def body_similarity(a: str, b: str) -> float:
    """Ratio in [0,1] of how similar two response bodies are (1.0 == identical)."""
    return SequenceMatcher(None, a or "", b or "").ratio()


def _status(resp: Response) -> int | None:
    try:
        return int(resp.get("status"))
    except (AttributeError, TypeError, ValueError):
        return None


def _body(resp: Response) -> str:
    try:
        return resp.get("body") or ""
    except AttributeError:
        return ""


def materially_differs(baseline: Response, resp: Response, *,
                       threshold: float = DEFAULT_SIMILARITY_THRESHOLD) -> bool:
    """A response is materially different from the edge baseline when its status
    code differs, or its body is less than `threshold` similar to the baseline's."""
    if _status(resp) != _status(baseline):
        return True
    return body_similarity(_body(resp), _body(baseline)) < threshold


def _stable(a: Response, b: Response, *,
            threshold: float = DEFAULT_SIMILARITY_THRESHOLD) -> bool:
    """Two responses from the same vhost are stable (not flapping) when they share
    a status code and their bodies are at least `threshold` similar."""
    return _status(a) == _status(b) and body_similarity(_body(a), _body(b)) >= threshold


# ── candidate selection ───────────────────────────────────────────────────────

def candidate_hosts(in_patterns: Iterable[str], *,
                    allow_fn: Callable[[str], bool] | None,
                    resolver_fn: Callable[[str], bool]) -> list[str]:
    """In-scope, concrete, NON-resolving (NXDOMAIN) hostnames from the scope
    patterns, de-duped in first-seen order. Wildcard zones (`*.x`), path/source
    entries (`a/b`) and anything else are skipped. Fail-closed: `allow_fn` is the
    scope gate (`ScopeGate.allows`) — without it, nothing is a candidate."""
    if allow_fn is None:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for pat in in_patterns or []:
        h = (pat or "").strip().lower()
        if not h or "/" in h or "*" in h or "." not in h or ":" in h:
            continue
        if h in seen:
            continue
        seen.add(h)
        try:
            if not allow_fn(h):           # out of scope -> never probe
                continue
            if resolver_fn(h):            # already resolves -> normal public host
                continue
        except Exception:
            continue                      # any seam error -> fail-closed, skip
        out.append(h)
    return out


# ── probe ─────────────────────────────────────────────────────────────────────

def _baseline_host(apex: str | None) -> str:
    """A sentinel `Host:` guaranteed not to be a served vhost, used to read the
    edge's default "no such vhost" response. A random label under the in-scope
    apex when we have one (stays inside the engagement's own namespace); otherwise
    a `.invalid` sentinel (RFC 2606 reserved — never routable, leaks nothing)."""
    token = secrets.token_hex(6)
    if apex:
        return f"nx-baseline-{token}.{apex.strip().lower()}"
    return f"nx-baseline-{token}.invalid"


def _vhost_surface(host: str, edge_ip: str, *, scheme: str,
                   baseline_status: int | None) -> list[dict]:
    """Seed the discovered internal vhost's root as hunt surface, reusing the
    miners' exact converter + shape, then relabel source/case and stamp the edge
    IP it was reached through (so the validation chain can reproduce the probe)."""
    base_url = f"{scheme}://{host}"
    catalog = [{"method": "GET", "path": "/", "params": [],
                "sensitive": True, "resource": "/"}]
    items = _jm.catalog_to_surface(catalog, host, base_url=base_url)
    for it in items:
        it["source"] = "nxdomain-probe"
        it["case"] = "internal-vhost"
        seed = dict(it.get("seed") or {})
        seed.update({"nxdomain_vhost": True, "edge_ip": edge_ip,
                     "base_url": base_url, "baseline_status": baseline_status})
        it["seed"] = seed
    return items


def probe_internal_vhosts(hosts: Iterable[str], edge_ip: str | None, *,
                          http_fn: Callable[[str, str], Response],
                          apex: str | None = None,
                          scheme: str = "https",
                          similarity_threshold: float = DEFAULT_SIMILARITY_THRESHOLD,
                          repeat: bool = True) -> list[dict]:
    """Probe each candidate `host` as a `Host:` header against `edge_ip` and return
    hunt-surface items for every host that looks like a live internal vhost
    (materially + repeatably different from the edge baseline).

    `http_fn(edge_ip, host_header) -> {"status", "body"}` is the only network seam.
    Degrades to `[]` on no edge IP, no candidates, or a baseline that won't fetch.
    Callers pass only in-scope, non-resolving hosts (see `candidate_hosts` /
    `seed_surface`); this function does not re-gate scope itself.
    """
    hosts = [h for h in (hosts or []) if h]
    if not edge_ip or not hosts:
        return []

    # 1. baseline: the edge's default "no such vhost" response. No baseline -> no-op.
    try:
        baseline = http_fn(edge_ip, _baseline_host(apex))
    except Exception:
        return []
    if not isinstance(baseline, dict) or _status(baseline) is None:
        return []

    out: list[dict] = []
    for host in hosts:
        try:
            resp1 = http_fn(edge_ip, host)
        except Exception:
            continue
        if not materially_differs(baseline, resp1, threshold=similarity_threshold):
            continue                      # identical to default -> not a vhost
        if repeat:
            try:
                resp2 = http_fn(edge_ip, host)
            except Exception:
                continue
            # both must differ from baseline AND be stable vs each other
            if not materially_differs(baseline, resp2, threshold=similarity_threshold):
                continue                  # flapping / rotating default -> skip
            if not _stable(resp1, resp2, threshold=similarity_threshold):
                continue
        out.extend(_vhost_surface(host, edge_ip, scheme=scheme,
                                  baseline_status=_status(baseline)))
    return out


def seed_surface(in_patterns: Iterable[str], edge_ip: str | None, *,
                 http_fn: Callable[[str, str], Response],
                 allow_fn: Callable[[str], bool] | None,
                 resolver_fn: Callable[[str], bool],
                 apex: str | None = None,
                 scheme: str = "https",
                 similarity_threshold: float = DEFAULT_SIMILARITY_THRESHOLD,
                 repeat: bool = True) -> list[dict]:
    """Convenience entry: scope patterns → in-scope NXDOMAIN candidates → probe →
    hunt surface. Scope-gated + fail-closed end to end. Returns `[]` when there is
    no candidate, no edge IP, or no reachable internal vhost."""
    cands = candidate_hosts(in_patterns, allow_fn=allow_fn, resolver_fn=resolver_fn)
    return probe_internal_vhosts(
        cands, edge_ip, http_fn=http_fn, apex=apex, scheme=scheme,
        similarity_threshold=similarity_threshold, repeat=repeat)


# ── network seams (not used by tests) ──────────────────────────────────────────

def default_resolves(host: str) -> bool:  # pragma: no cover - network seam
    """True iff `host` resolves in public DNS; False on NXDOMAIN. The real
    `resolver_fn`. Any resolver error is treated as "does not resolve" so a
    genuinely-NXDOMAIN host stays a candidate."""
    import socket
    try:
        socket.getaddrinfo(host, None)
        return True
    except socket.gaierror:
        return False
    except Exception:
        return False


_PROXY = os.environ.get("AMATERASU_BROWSER_PROXY", "http://127.0.0.1:8888")
_UA = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36",
}


def edge_get(edge_ip: str, host_header: str, *, scheme: str = "https",
             timeout: int = 20) -> Response:  # pragma: no cover - network seam
    """GET `scheme://<edge_ip>/` with `Host:` overridden to `host_header`, over the
    egress proxy. The real `http_fn`. Read-only. TLS verification is disabled
    because the cert will not match the edge IP — this is a recon probe, not an
    authenticated session."""
    import ssl
    import urllib.request

    op = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": _PROXY, "https": _PROXY}),
        urllib.request.HTTPSHandler(context=ssl._create_unverified_context()),
    )
    req = urllib.request.Request(f"{scheme}://{edge_ip}/",
                                 headers={**_UA, "Host": host_header})
    try:
        r = op.open(req, timeout=timeout)  # noqa: S310
        return {"status": r.getcode(), "body": r.read().decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:    # a 4xx/5xx is still a real edge response
        return {"status": e.code, "body": (e.read() or b"").decode("utf-8", "replace")}
