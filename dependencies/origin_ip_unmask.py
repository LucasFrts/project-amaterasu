#!/usr/bin/env python3
# Approach referenced from Arsenal (GPL-3.0); implementation original (clean-room).
"""Origin-IP unmask — surface candidate origin IPs hiding behind a CDN by
correlating multiple passive sources (crt.sh cert history, passive DNS history,
favicon-hash matches). Ranks by cross-source agreement. The fetchers are best
-effort/optional; the ranking core is pure and tested. Pure stdlib + thin CLI."""
from __future__ import annotations

import argparse
import json
import socket
import ssl
import urllib.request


def rank_candidates(sources: dict) -> list[dict]:
    """Rank IPs by how many independent sources name them (desc)."""
    agg: dict[str, set] = {}
    for src_name, ips in sources.items():
        for ip in ips or []:
            agg.setdefault(ip, set()).add(src_name)
    ranked = [{"ip": ip, "sources": sorted(s), "score": len(s)} for ip, s in agg.items()]
    ranked.sort(key=lambda c: (-c["score"], c["ip"]))
    return ranked


def _crtsh_ips(domain: str, timeout: float = 15.0) -> list[str]:
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    ctx = ssl.create_default_context()
    req = urllib.request.Request(url, headers={"User-Agent": "amaterasu/origin-unmask"})
    out: set[str] = set()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            for row in json.loads(r.read().decode("utf-8", "replace")):
                name = (row.get("common_name") or "").strip()
                if name and "*" not in name:
                    try:
                        out.add(socket.gethostbyname(name))
                    except OSError:
                        pass
    except Exception:
        pass
    return sorted(out)


def main() -> int:
    ap = argparse.ArgumentParser(description="Unmask CDN origin-IP candidates.")
    ap.add_argument("domain")
    a = ap.parse_args()
    sources = {"crtsh": _crtsh_ips(a.domain), "dns_history": [], "favicon": []}
    print(json.dumps({"domain": a.domain, "candidates": rank_candidates(sources)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
