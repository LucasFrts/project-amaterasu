"""Dispatch the host-enumeration stages a ReconTheory suggested (Part 3B-ii).
Deliberately separate from agent/recon.py -- that module is the deterministic
apex-enumeration pass; this is the LLM-suggested follow-up pass, run from the
triage phase. Reuses recon._valid_host so a bogus/policy-prose "host" can
never slip through here either."""
from __future__ import annotations

from amaterasu.agent.recon import _valid_host

HOST_ENUM_TOOLS = frozenset({"amass", "assetfinder", "findomain", "shuffledns", "dnsx"})


def dispatch_host_enum_stages(stages: list[dict], *, gate, runner_fn) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for stage in stages or []:
        tool = (stage or {}).get("tool")
        if tool not in HOST_ENUM_TOOLS:
            continue
        target = stage.get("host")
        if not target:
            continue
        # The theory's `host` is an LLM-chosen enumeration TARGET -- unlike
        # recon.discover(), whose targets come deterministically from the
        # scope file. Must be fail-closed gated BEFORE dispatch, not just its
        # results after, or a theory naming an out-of-scope zone would run a
        # real tool against it.
        if not _valid_host(target.strip().lower()) or not gate.allows("https://" + target):
            continue
        try:
            res = runner_fn(tool, target)
        except Exception:
            continue
        stdout = getattr(res, "stdout", "") or ""
        for line in stdout.splitlines():
            h = line.strip().lower()
            if not h or h in seen or not _valid_host(h):
                continue
            if not gate.allows("https://" + h):
                continue
            seen.add(h)
            out.append((h, "core"))
    return out
