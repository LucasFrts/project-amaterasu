"""Recon: subdomain discovery for fixed-list + wildcard-zone programs, scope-filtered.

Handles three scope shapes in one pass:
  - explicit hosts ("app.snapchat.com")          -> seeded directly (known assets)
  - wildcard zones ("*.sc-core.net")             -> apex enumerated, subs strict-filtered
  - the apex passed on the CLI                    -> enumerated

(JS-mining / URL discovery is an A4b hook layered on top of these hosts.)
"""
from __future__ import annotations


def _enum_plan(apex_host: str, in_patterns: list[str]) -> tuple[list[str], list[str]]:
    """Return (explicit_hosts, enum_apexes) derived from the scope patterns."""
    explicit, apexes = [], {apex_host}
    for pat in in_patterns:
        p = pat.strip().lower()
        if not p or "/" in p:                       # skip paths / source-code entries
            continue
        if p.startswith("*."):
            apexes.add(p[2:])                        # enumerate the wildcard zone apex
        elif "*" not in p:
            explicit.append(p)                       # a concrete in-scope host
    return explicit, sorted(apexes)


def discover(apex_host: str, gate, *, runner_fn, log=None) -> list[str]:
    """runner_fn(tool, target) -> object with .stdout. Returns in-scope hosts.

    The runner is expected to permit the wildcard-zone apexes as enumeration
    targets; every discovered host is still gated by `gate` (strict hunt scope)
    before being returned, so a zone apex never leaks into the hunt surface.
    """
    say = log or (lambda *_: None)
    in_patterns = list(getattr(gate, "in_patterns", []) or [])
    explicit, enum_apexes = _enum_plan(apex_host, in_patterns)

    out, seen = [], set()
    def add(host: str) -> None:
        h = host.strip().lower()
        if h and h not in seen and gate.allows("https://" + h):
            seen.add(h)
            out.append(h)

    # 1. seed explicit in-scope hosts (known assets — no enumeration needed)
    for h in explicit:
        add(h)
    say(f"recon: seeded {len(out)} explicit in-scope host(s)")

    # 2. enumerate the apex + each wildcard zone
    for ap in enum_apexes:
        res = runner_fn("subfinder", ap)
        ran = getattr(res, "ran", True)
        stdout = getattr(res, "stdout", "") or ""
        if not ran:
            say(f"recon: subfinder {ap}: SKIPPED ({getattr(res, 'stderr', '')[:80]})")
            continue
        before = len(out)
        for line in stdout.splitlines():
            add(line)
        say(f"recon: subfinder {ap}: +{len(out) - before} in-scope host(s)")

    if not out:
        say("recon: WARNING — 0 in-scope hosts discovered. Check scope patterns, "
            "tool availability (arsenal container), and network egress.")
    return out
