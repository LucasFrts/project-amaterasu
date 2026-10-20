"""Technique KB — structured, machine-readable hunt knowledge keyed by
`(vuln_class, tech_signature)`.

Each entry carries injection-point patterns, mutation-expandable base payloads,
and a typed success *oracle* (how to recognize the exploit fired). Consumed BOTH
deterministically (`payload_forge` seed floor, hunt-prompt TECHNIQUE block,
tool recommend-set) AND by RAG. Generic only — never keyed to a target/challenge.

Design: NEVER raises into the pipeline. A malformed entry is skipped (logged via
an optional `elog`), a missing corpus yields `[]`, and every public function
degrades to its pre-KB behavior on an empty KB.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import yaml

from amaterasu.agent.tool_playbook import _fp_blob
from amaterasu.agent.vuln_catalog import _canonical_set, normalize_vuln_class

# The closed success-oracle taxonomy (the generic "recognize victory" layer).
ORACLE_TYPES = frozenset({
    "body-reflection", "dom-render", "status-delta", "auth-state-change",
    "timing-blind", "oob-interaction", "error-leak", "data-exfil-match",
    "content-diff",
})

# KB oracle type -> payload_forge._ORACLE_TYPES ({reflect,timing,callback,error,diff}).
# Anything not explicitly mapped collapses to the weakest forge oracle ("diff").
_SHIM = {
    "body-reflection": "reflect",
    "timing-blind": "timing",
    "oob-interaction": "callback",
    "error-leak": "error",
}

_DEFAULT_ROOT = Path(__file__).resolve().parent.parent / "knowledge-base" / "technique-kb"


def shim_oracle_type(kb_type: str) -> str:
    """Map a KB oracle type onto forge's accepted oracle vocabulary."""
    return _SHIM.get(str(kb_type or "").strip().lower(), "diff")


def _valid_entry(e: object) -> bool:
    if not isinstance(e, dict):
        return False
    vc = normalize_vuln_class(str(e.get("vuln_class") or ""))
    if vc not in _canonical_set():
        return False
    oracle = e.get("oracle")
    if not isinstance(oracle, dict) or str(oracle.get("type", "")).strip() not in ORACLE_TYPES:
        return False
    payloads = e.get("payloads")
    if not isinstance(payloads, list) or not payloads:
        return False
    if not all(isinstance(p, str) and p.strip() for p in payloads):
        return False
    return True


def _load_root(root: Path, *, elog=None) -> list[dict]:
    out: list[dict] = []
    if not root.is_dir():
        return out
    for path in sorted(root.glob("**/*.yml")):
        try:
            doc = yaml.safe_load(path.read_text())
        except Exception:
            if elog is not None:
                elog.subsystem("technique_kb_malformed", path=str(path), reason="yaml")
            continue
        if _valid_entry(doc):
            out.append(doc)
        elif elog is not None:
            elog.subsystem("technique_kb_malformed", path=str(path), reason="schema")
    return out


@lru_cache(maxsize=4)
def _load_cached(root_str: str) -> tuple[dict, ...]:
    return tuple(_load_root(Path(root_str)))


def load(root: Path | None = None, *, elog=None) -> list[dict]:
    """All schema-valid KB entries under `root` (default: the committed corpus).
    Invalid entries are skipped. Never raises."""
    if root is not None or elog is not None:
        return _load_root(Path(root) if root is not None else _DEFAULT_ROOT, elog=elog)
    return [dict(e) for e in _load_cached(str(_DEFAULT_ROOT))]


_LEAD_FIELDS = ("url", "path", "param", "title", "note", "endpoint")


def _lead_blob(lead: dict | None) -> str:
    """Lowercased join of a lead's addressable fields — surface tokens match here."""
    if not isinstance(lead, dict):
        return ""
    return " ".join(str(lead.get(f, "")) for f in _LEAD_FIELDS).lower()


def coerce_vuln_class(vc: str) -> str:
    """Freeform / editorialized class -> a single canonical token.

    `normalize_vuln_class` only collapses known aliases and otherwise passes an
    unknown token through verbatim, so an editorialized lead like
    'sqli (union-based)' never equals a canonical token. This coerces it: normalize
    first, and if the result is still non-canonical, return the earliest canonical
    token that appears as a word in the string ('' if none)."""
    norm = normalize_vuln_class(str(vc or ""))
    canon = _canonical_set()
    if norm in canon:
        return norm
    toks = [t for t in norm.replace("(", " ").replace(")", " ").replace("/", " ").split() if t]
    for t in toks:
        if t in canon:
            return t
    return ""


def _sig_matches(entry: dict, fp_blob: str, lead_blob: str) -> int:
    """Count matched tech_signature signals. An entry with an empty signature is
    class-generic and matches any surface (score 0)."""
    sig = entry.get("tech_signature") or {}
    backend = [str(t).lower() for t in (sig.get("backend") or [])]
    surface = [str(t).lower() for t in (sig.get("surface") or [])]
    if not backend and not surface:
        return 0  # generic — always eligible
    b = sum(1 for t in backend if t and t in fp_blob)
    s = sum(1 for t in surface if t and t in lead_blob)
    return (b + s) if (b or s) else -1  # -1 => a specific sig that matched nothing


def lookup(vuln_class: str, fingerprint: dict, *, lead: dict | None = None,
           limit: int = 6, kb: list[dict] | None = None) -> list[dict]:
    """KB entries for this lead's class, ranked (impact-class first, then match
    strength). Non-matching specific signatures are dropped. Never raises."""
    try:
        vc = coerce_vuln_class(vuln_class)
        if not vc:
            return []
        entries = kb if kb is not None else load()
        fp_blob = _fp_blob(fingerprint) if isinstance(fingerprint, dict) else ""
        lead_blob = _lead_blob(lead)
        scored: list[tuple[bool, int, dict]] = []
        for e in entries:
            if coerce_vuln_class(str(e.get("vuln_class") or "")) != vc:
                continue
            score = _sig_matches(e, fp_blob, lead_blob)
            if score < 0:
                continue  # specific signature that matched nothing
            scored.append((bool(e.get("impact_class")), score, e))
        scored.sort(key=lambda t: (not t[0], -t[1]))
        return [e for _, _, e in scored[:limit]]
    except Exception:
        return []


def render_technique_block(techs: list[dict]) -> str:
    """The TECHNIQUE prompt block for a lead — injection point + payloads + the
    success oracle. Empty list -> ''. Never raises."""
    if not techs:
        return ""
    try:
        lines = ["\n# TECHNIQUE KB (grounded techniques for this lead's class):"]
        for t in techs:
            lines.append(f"## {t.get('title', t.get('id', '?'))}  [{t.get('vuln_class')}]")
            pts = t.get("injection_points") or []
            for ip in pts:
                if isinstance(ip, dict):
                    lines.append(f"- inject in {ip.get('in', '?')} (field: {ip.get('field', '*')})")
            pl = [p for p in (t.get("payloads") or []) if isinstance(p, str)][:4]
            if pl:
                lines.append("- payloads: " + " | ".join(pl))
            orc = t.get("oracle") or {}
            lines.append(f"- SUCCESS ORACLE ({orc.get('type', '?')}): {orc.get('signal', '')}")
        return "\n".join(lines)
    except Exception:
        return ""


def seed_payloads(vuln_class: str, fingerprint: dict, *,
                  lead: dict | None = None) -> list[dict]:
    """Deterministic forge-shaped scenarios for a KB-covered class.

    Each scenario satisfies payload_forge.validate_scenarios (string `payload`
    + `oracle.expect` + `oracle.type` in forge's vocabulary) AND carries the full
    typed KB oracle under `kb_oracle` for the prompt block + 7-Q gate. Unknown
    class -> []. Never raises."""
    try:
        out: list[dict] = []
        for t in lookup(vuln_class, fingerprint, lead=lead):
            orc = t.get("oracle") or {}
            ip = (t.get("injection_points") or [{}])[0]
            inj = f"{ip.get('in', '?')}:{ip.get('field', '*')}" if isinstance(ip, dict) else "*"
            for p in t.get("payloads") or []:
                if not (isinstance(p, str) and p.strip()):
                    continue
                out.append({
                    "payload": p,
                    "injection_point": inj,
                    "oracle": {"type": shim_oracle_type(orc.get("type", "")),
                               "expect": str(orc.get("signal", "")).strip() or "observable effect"},
                    "kb_oracle": dict(orc),
                    "mutations": list(t.get("mutations") or []),
                    "source": "technique-kb",
                })
        return out
    except Exception:
        return []


# EXPOSED-tool allowlist (names reachable from the hunt loop). Resolved live from
# the MCP server; the fallback mirrors it for environments where that module can't
# import (it only governs which EXPOSED tools get recommended, never what can run).
_EXPOSED_FALLBACK = frozenset({
    "arjun", "byp4xx", "cspt-finder", "dalfox", "ffuf", "h1-idor-scanner",
    "h1-oauth-tester", "interactsh-client", "jwt_tool", "katana", "linkfinder",
    "msf-check", "nuclei", "origin-ip-unmask", "response-differ", "sqlmap",
    "sspp-probe", "xsstrike",
})


@lru_cache(maxsize=1)
def _exposed_tools() -> frozenset:
    try:
        from amaterasu.agent.mcp import arsenal_mcp_server as a
        return frozenset(a.EXPOSED)
    except Exception:
        return _EXPOSED_FALLBACK


def recommend_tools(vuln_class: str) -> list[str]:
    """Tools to recommend auto-running for a lead's class: the class's
    `VULN_CLASS_TOOLS` entry ∩ the EXPOSED allowlist. Human-run-only and
    unreachable tools (fuxploider/multipart-mutator/h1-race/x8/wpscan/chrome)
    are excluded by construction (absent from EXPOSED). Blank/unknown -> []."""
    try:
        from amaterasu.agent.tool_playbook import VULN_CLASS_TOOLS
        vc = coerce_vuln_class(vuln_class)
        if not vc:
            return []
        exposed = _exposed_tools()
        return [t for t in VULN_CLASS_TOOLS.get(vc, []) if t in exposed]
    except Exception:
        return []
