"""Recon: A3-runner subdomain discovery, scope-filtered. (JS-mining is an A4b hook.)"""
from __future__ import annotations


def discover(apex_host: str, gate, *, runner_fn) -> list[str]:
    """runner_fn(tool, target) -> object with .stdout. Returns in-scope subdomains."""
    res = runner_fn("subfinder", apex_host)
    out = []
    for line in (getattr(res, "stdout", "") or "").splitlines():
        host = line.strip()
        if host and gate.allows("https://" + host) and host not in out:
            out.append(host)
    return out
