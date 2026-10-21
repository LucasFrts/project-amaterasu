"""Guardrail for the `EXPOSED` allowlist's safety invariant (see CLAUDE.md's
Safety section): `agent/mcp/arsenal_mcp_server.py`'s `EXPOSED` dict is the REAL
gate on what the autonomous hunt loop can fire, not `arsenal/tools.yaml`'s own
`requires_confirmation` flag. A tool that performs a real write or a flood/fuzz
against the live target must stay catalog-only (human-run via
`arsenal/runner.py run <tool> --confirm`), even when its catalog entry says
`requires_confirmation: false` — conflating the two would open a writes/DoS
hole the ROE forbids.

A 2026-10-21 audit (grep + read, not a guess) found zero EXISTING drift between
EXPOSED and the catalog — this file exists so a FUTURE addition to EXPOSED gets
checked automatically instead of relying on a reviewer remembering the rule."""
from __future__ import annotations

import yaml

from amaterasu.agent.config import _PKG
from amaterasu.agent.mcp.arsenal_mcp_server import EXPOSED

# The exact set CLAUDE.md documents as deliberately human-run-only — a real
# write (file-upload, multipart) or a flood/fuzz (concurrent-burst race,
# high-volume fuzzing) or full arbitrary-exploit execution (msfconsole). Each
# one's catalog `requires_confirmation` is False (or, for msfconsole, True but
# still a full free-form exploit surface) — that catalog flag answers "does the
# runner need --confirm", not "is this safe to let an autonomous agent fire
# unsupervised". Keeping this list here, explicit and reviewed, means any PR
# that adds one of these to EXPOSED has to touch this test and justify it.
HUMAN_RUN_ONLY_TOOLS = frozenset({
    "h1-race", "fuxploider", "multipart-mutator", "zero-day-fuzzer", "msfconsole",
})

# Catalog language that flags a tool as unsafe for unsupervised autonomous use
# (CLAUDE.md: "writes", "state change", "flood", or "DoS" language). This is a
# secondary, best-effort textual check over tools NOT already covered by the
# explicit set above — it complements, not replaces, HUMAN_RUN_ONLY_TOOLS.
_DANGER_KEYWORDS = ("writes ", "write files", "state change", "flood",
                    "irreversible")

# EXPOSED's full key set as of the 2026-10-21 audit — manually reviewed clean
# (see the audit: every one is either non-aggressive/read-mostly, or aggressive
# but constrained by a railed arg-policy allowlist, e.g. sqlmap/msf-check). A
# literal snapshot, NOT `frozenset(EXPOSED)` — that would make the heuristic
# below vacuous for a brand-new addition, which is exactly the case it must
# catch. Several of these legitimately describe the DANGER THE TOOL DETECTS
# (e.g. sspp-probe's "a path to DoS" describes prototype pollution, not a
# destructive action BY the tool) and would otherwise false-positive the
# keyword check; a genuinely new tool gets the heuristic applied fresh instead
# of inheriting this exemption.
_REVIEWED_SAFE_EXPOSED_TOOLS = frozenset({
    "nuclei", "dalfox", "xsstrike", "byp4xx", "jwt_tool", "interactsh-client",
    "response-differ", "sspp-probe", "cspt-finder", "h1-idor-scanner",
    "h1-oauth-tester", "origin-ip-unmask", "ffuf", "katana", "arjun",
    "linkfinder", "sqlmap", "msf-check",
})


def _load_catalog() -> dict[str, dict]:
    data = yaml.safe_load((_PKG / "arsenal" / "tools.yaml").read_text())
    return {t["name"]: t for t in data["tools"]}


def _flag_danger(exposed_names, catalog: dict[str, dict],
                 reviewed_safe=_REVIEWED_SAFE_EXPOSED_TOOLS) -> list[str]:
    """Pure core of the heuristic — extracted so it can be unit-tested against
    a synthetic case, not just the real (currently-clean) EXPOSED table."""
    flagged = []
    for name in set(exposed_names) - set(reviewed_safe):
        entry = catalog.get(name)
        if not entry:
            continue
        text = f"{entry.get('what_for', '')} {entry.get('avoid_when', '')}".lower()
        if any(kw in text for kw in _DANGER_KEYWORDS):
            flagged.append(name)
    return flagged


def test_human_run_only_tools_are_never_exposed():
    """The named human-only set must never appear in EXPOSED, however safe its
    catalog entry looks today — adding one here is a deliberate ROE exception,
    not a routine wiring fix, and must change THIS test, not just the server."""
    overlap = HUMAN_RUN_ONLY_TOOLS & set(EXPOSED)
    assert not overlap, (
        f"{sorted(overlap)} must stay catalog-only (human-run via "
        f"`arsenal/runner.py run <tool> --confirm`) per CLAUDE.md's Safety "
        f"section — found in agent/mcp/arsenal_mcp_server.py:EXPOSED.")


def test_human_run_only_tools_still_exist_in_the_catalog():
    """If one of these is ever renamed/removed in tools.yaml, this test should
    fail loudly rather than the exclusion check above silently checking nothing."""
    catalog = _load_catalog()
    missing = HUMAN_RUN_ONLY_TOOLS - set(catalog)
    assert not missing, (
        f"{sorted(missing)} no longer exist in arsenal/tools.yaml — update "
        f"HUMAN_RUN_ONLY_TOOLS (and CLAUDE.md's Safety section) to match.")


def test_new_exposed_tools_carry_no_unreviewed_danger_language():
    """Best-effort textual lint, applied ONLY to EXPOSED tools outside the
    already-reviewed snapshot: a brand-new tool whose own catalog `what_for`/
    `avoid_when` text uses the same danger language CLAUDE.md calls out should
    not be auto-exposed without a human re-reading this invariant. Tools in
    `_REVIEWED_SAFE_EXPOSED_TOOLS` are skipped — several of them legitimately
    describe the vulnerability they DETECT (e.g. sspp-probe's "a path to DoS"
    is prototype pollution's impact, not the tool's own behavior), which would
    otherwise false-positive this heuristic on already-audited tools."""
    catalog = _load_catalog()
    flagged = _flag_danger(EXPOSED, catalog)
    assert not flagged, (
        f"newly-EXPOSED tool(s) {flagged} use danger language "
        f"({_DANGER_KEYWORDS}) in their own catalog entry — re-check against "
        f"CLAUDE.md's Safety section (writes/state-change/flood/DoS) before "
        f"trusting them unsupervised. If reviewed and genuinely safe, add the "
        f"name to _REVIEWED_SAFE_EXPOSED_TOOLS with a one-line justification.")


def test_heuristic_would_catch_fuxploider_if_re_exposed():
    """Self-check (not a real-world assertion): proves `_flag_danger` actually
    catches a genuinely dangerous tool, using the real `fuxploider` catalog
    entry ("it writes test files server-side") as the fixture, simulating the
    one failure mode this whole file exists to prevent — someone re-adding a
    human-only tool to EXPOSED. Without this, the heuristic test above could
    be vacuously green just because nothing dangerous happens to be exposed
    today, with no evidence the check itself still works."""
    catalog = _load_catalog()
    assert "fuxploider" in catalog, "fixture tool missing from tools.yaml"
    simulated_exposed = set(EXPOSED) | {"fuxploider"}
    flagged = _flag_danger(simulated_exposed, catalog)
    assert "fuxploider" in flagged
