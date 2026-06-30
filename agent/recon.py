"""Recon: subdomain discovery for fixed-list + wildcard-zone programs, scope-filtered.

Handles three scope shapes in one pass:
  - explicit hosts ("app.snapchat.com")          -> seeded directly (known assets), tier=core
  - wildcard zones ("*.sc-core.net")             -> apex enumerated, subs strict-filtered, tier=internal
  - the apex passed on the CLI                    -> enumerated, tier=core (it's the primary target)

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


def discover(apex_host: str, gate, *, runner_fn, log=None,
             known_hosts=None) -> list[tuple[str, str]]:
    """runner_fn(tool, target) -> object with .stdout. Returns [(host, tier), ...].

    tier is "core" for explicit scope-file hosts and for hosts found by enumerating
    apex_host itself; "internal" for hosts found by enumerating any other wildcard
    zone (e.g. *.sc-core.net corp infra). The runner is expected to permit the
    wildcard-zone apexes as enumeration targets; every discovered host is still
    gated by `gate` (strict hunt scope) before being returned, so a zone apex never
    leaks into the hunt surface.

    `known_hosts` (hosts discovered in a prior run) makes enumeration idempotent on
    resume: a zone that already has a known host is not re-enumerated, so a crash
    mid-recon doesn't re-run subfinder across every apex on the next start.
    """
    say = log or (lambda *_: None)
    known = {h.strip().lower() for h in (known_hosts or set()) if h}
    in_patterns = list(getattr(gate, "in_patterns", []) or [])
    explicit, enum_apexes = _enum_plan(apex_host, in_patterns)

    def _zone_done(ap: str) -> bool:
        return any(h == ap or h.endswith("." + ap) for h in known)

    out, seen = [], set()
    def add(host: str, tier: str) -> None:
        h = host.strip().lower()
        if h and h not in seen and gate.allows("https://" + h):
            seen.add(h)
            out.append((h, tier))

    # 1. seed explicit in-scope hosts (known assets — no enumeration needed)
    for h in explicit:
        add(h, "core")
    say(f"recon: seeded {len(out)} explicit in-scope host(s)")

    # 2. enumerate the apex + each wildcard zone (skip zones already enumerated)
    for ap in enum_apexes:
        tier = "core" if ap == apex_host else "internal"
        if _zone_done(ap):
            say(f"recon: subfinder {ap}: SKIPPED (already enumerated this run)")
            continue
        res = runner_fn("subfinder", ap)
        ran = getattr(res, "ran", True)
        stdout = getattr(res, "stdout", "") or ""
        if not ran:
            say(f"recon: subfinder {ap}: SKIPPED ({getattr(res, 'stderr', '')[:80]})")
            continue
        before = len(out)
        for line in stdout.splitlines():
            add(line, tier)
        say(f"recon: subfinder {ap}: +{len(out) - before} in-scope host(s) (tier={tier})")

    if not out:
        say("recon: WARNING — 0 in-scope hosts discovered. Check scope patterns, "
            "tool availability (arsenal container), and network egress.")
    return out
