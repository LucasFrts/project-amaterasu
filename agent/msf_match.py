"""Deterministic CVE-id -> known-msf-module matcher, safe/unsafe classified
from msf's own module metadata. Pure code except the single runner_fn call
in lookup(): no LLM, no judgment call. (spec:
2026-08-29-groupC-msf-cve-chaining-design.md)
"""
from __future__ import annotations

import re

_ROW_RE = re.compile(
    r"^\s*\d+\s+(?P<path>\S+/\S+)\s+(?:\S+\s+)?"
    r"(?P<rank>manual|low|average|normal|good|great|excellent)\s+"
    r"(?P<check>Yes|No)\b",
    re.MULTILINE | re.IGNORECASE,
)

_DOS_MARKERS = ("/dos/",)

# Kept in sync with _format_cve_leads's default cap in orchestrator.py — only
# candidates that will actually be rendered into a prompt are worth an
# msfconsole spawn.
_ANNOTATE_CAP = 8

_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")


def parse_msf_search(stdout: str) -> list[dict]:
    """Parse `msfconsole search cve:...` table output into module rows.
    Empty/no-match input -> []. Never raises on malformed input."""
    if not stdout:
        return []
    rows: list[dict] = []
    for m in _ROW_RE.finditer(stdout):
        path = m.group("path")
        module_type = path.split("/", 1)[0]
        rows.append({
            "module_path": path,
            "module_type": module_type,
            "rank": m.group("rank").lower(),
            "check_supported": m.group("check") == "Yes",
        })
    return rows


def classify(candidate: dict) -> str:
    """'safe-verify' or 'unsafe' — pure function of the candidate's own
    metadata. A dos-category module is always unsafe regardless of Check."""
    path = candidate.get("module_path", "")
    if any(marker in path for marker in _DOS_MARKERS):
        return "unsafe"
    if candidate.get("module_type") == "auxiliary":
        return "safe-verify"
    if candidate.get("check_supported"):
        return "safe-verify"
    return "unsafe"


def lookup(cve_id: str, runner_fn) -> list[dict]:
    """CVE id -> classified msf module candidates via msf-search. Fail-soft:
    any runner exception or missing/empty stdout yields []. cve_id is
    validated against the standard CVE-id shape BEFORE it's handed to
    runner_fn: msfconsole's -x argument treats ';' as a command separator, so
    an unvalidated cve_id (e.g. a poisoned/malformed corpus entry) could
    inject arbitrary msfconsole commands. An empty/falsy cve_id is likewise
    rejected without spawning anything."""
    if not _CVE_ID_RE.fullmatch(cve_id or ""):
        return []
    try:
        result = runner_fn("msf-search", cve_id)
        stdout = getattr(result, "stdout", "") or ""
    except Exception:
        return []
    out = []
    for row in parse_msf_search(stdout):
        out.append({**row, "cve_id": cve_id, "classification": classify(row)})
    return out


def _format_note(candidates: list[dict]) -> str:
    if not candidates:
        return ""
    ordered = sorted(candidates, key=lambda c: c["classification"] != "safe-verify")
    parts = []
    for c in ordered:
        if c["classification"] == "safe-verify":
            parts.append(f"msf: {c['module_path']} (rank {c['rank']}) — "
                        f"safe to verify (check-only)")
        else:
            parts.append(f"msf: {c['module_path']} (rank {c['rank']}) — "
                        f"NOT executed, no safe verification path, manual "
                        f"authorized testing only")
    return "; ".join(parts)


def annotate(cves: list[dict], runner_fn) -> list[dict]:
    """New list of cve dicts (as from cve_match.match_cves), each augmented
    with a 'msf_note' string ('' when no candidates or lookup fails soft).
    Never mutates the input list/dicts.

    Only the first _ANNOTATE_CAP entries are actually looked up via msfconsole
    -- callers (triage's cve_leads, cve_analyst's candidate list) only ever
    render/consume that many, and each lookup() is a container exec, so
    looking up the whole (possibly long, uncapped) list would add unbounded
    time to the triage hot path for zero benefit. Entries beyond the cap get
    msf_note: "". lookup() results are memoized by cve_id for the lifetime of
    this call so a CVE id repeated in `cves` only triggers one runner_fn call.
    """
    cache: dict[str, list[dict]] = {}

    def _cached_lookup(cve_id: str) -> list[dict]:
        if cve_id not in cache:
            cache[cve_id] = lookup(cve_id, runner_fn)
        return cache[cve_id]

    out = []
    for i, cve in enumerate(cves):
        if i < _ANNOTATE_CAP:
            candidates = _cached_lookup(cve.get("cve_id", ""))
            note = _format_note(candidates)
        else:
            note = ""
        out.append({**cve, "msf_note": note})
    return out
