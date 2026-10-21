"""Deterministic tool-selection + parameter heuristics. Pure code: no LLM, no
network. Tables ported from hexstrike-ai (MIT) — IntelligentDecisionEngine /
ParameterOptimizer — restricted to amaterasu's shipped tools and capped at
stealth/normal profiles (no aggressive/DoS flags). (spec: 2026-06-28-cve-lead-
intelligence-design.md §3)
"""
from __future__ import annotations

import re
import yaml
from functools import lru_cache
from pathlib import Path

# --- ported hexstrike tables (MIT), amaterasu-restricted -----------------

TOOL_EFFECTIVENESS: dict[str, dict[str, float]] = {
    "web": {"nuclei": 0.95, "wpscan": 0.95, "dalfox": 0.93, "jaeles": 0.92,
            "ffuf": 0.90, "sqlmap": 0.90, "arjun": 0.90, "katana": 0.88,
            "httpx": 0.85, "gobuster": 0.90, "gau": 0.82, "byp4xx": 0.80},
    "api": {"arjun": 0.95, "x8": 0.92, "httpx": 0.90, "nuclei": 0.90,
            "katana": 0.85, "ffuf": 0.85, "jaeles": 0.88, "jwt_tool": 0.85},
    "network": {"nmap": 0.95, "naabu": 0.92, "amass": 0.70},
}

# Only stealth/normal. Each value is a flat list of argv tokens (the extra_args).
PARAM_PROFILES: dict[str, dict[str, list[str]]] = {
    "nmap":     {"stealth": ["-sS", "-T2", "--max-retries", "1", "--host-timeout", "300s"],
                 "normal":  ["-sS", "-sV", "-T4", "--max-retries", "2"]},
    "gobuster": {"stealth": ["-t", "5", "--delay", "1s"],
                 "normal":  ["-t", "20"]},
    "ffuf":     {"stealth": ["-t", "10", "-p", "1"],
                 "normal":  ["-t", "40"]},
    "sqlmap":   {"stealth": ["--level", "1", "--risk", "1", "--threads", "1", "--delay", "1", "--batch"],
                 "normal":  ["--level", "2", "--risk", "2", "--threads", "5", "--batch"]},
    "nuclei":   {"stealth": ["-severity", "critical,high", "-c", "10"],
                 "normal":  ["-severity", "critical,high,medium", "-c", "25"]},
}

# tech token -> {tool: extra arg tokens}. Ported from _apply_technology_optimizations.
TECH_PARAM_OVERRIDES: dict[str, dict[str, list[str]]] = {
    "php":       {"gobuster": ["-x", "php,php3,php4,php5,phtml,html"], "sqlmap": ["--dbms=mysql"]},
    "dotnet":    {"gobuster": ["-x", "aspx,asp,html,txt"], "sqlmap": ["--dbms=mssql"]},
    "wordpress": {"gobuster": ["-x", "php,html,txt,xml"], "nuclei": ["-tags", "wordpress"],
                  "wpscan": ["--enumerate", "ap,at,cb,dbe"]},
    "apache":    {"gobuster": ["-x", "php,html,txt,xml,conf"], "nuclei": ["-tags", "apache"]},
    "nginx":     {"gobuster": ["-x", "php,html,txt,json,conf"], "nuclei": ["-tags", "nginx"]},
}

WAF_TOKENS = {"cloudflare", "akamai", "incapsula", "sucuri", "imperva",
              "awswaf", "barracuda", "f5", "bigip"}

# vuln_class -> preferred tools (biased up in recommend_tools). Shipped tools only;
# absent ones (wpscan, x8) are filtered at runtime by the catalog intersection.
VULN_CLASS_TOOLS: dict[str, list[str]] = {
    "sqli": ["sqlmap"], "xss": ["dalfox", "xsstrike", "chrome"],
    "dom-xss": ["dalfox", "chrome"], "wordpress": ["wpscan"],
    "idor": ["arjun", "x8"], "ssrf": ["nuclei"], "lfi": ["ffuf"],
    "rce": ["nuclei"], "open-redirect": ["nuclei"], "graphql": ["nuclei"],
    "auth-bypass": ["byp4xx", "jwt_tool"], "ato": ["jwt_tool"],
    "info-disclosure": ["katana", "linkfinder"],
    # human-run only (no MCP exposure — see arsenal_mcp_server.py's EXPOSED
    # comment + CLAUDE.md Safety section): these surface as a playbook
    # suggestion in the hunt prompt, never as something the agent itself can
    # dispatch. Each playbook's INVOKE section says so explicitly.
    "file-upload": ["fuxploider", "multipart-mutator"],
    "race-condition": ["h1-race"],
}

# Tokens that must NEVER appear in a profile/override (DoS / over-aggressive).
_BANNED_FLAGS = ["-T5", "--min-rate", "risk=3", "risk=4", "--level=5"]

# Table tools that amaterasu does NOT ship (intentional forward-refs); the
# drift-guard test (Task 2) allows these to be absent from tools.yaml.
# "chrome" is MCP-based (mcp__chrome__*), never a tools.yaml CLI entry.
_KNOWN_ABSENT = {"gobuster", "wpscan", "x8", "jaeles", "chrome"}

_API_HINTS = ("/api", "/graphql", "/rest", "/v1", "/v2", "grpc", "swagger", "openapi")


def _fp_blob(fp: dict) -> str:
    """All fingerprint string tokens, lowercased, joined — for substring checks."""
    if not isinstance(fp, dict):
        return ""
    server = fp.get("server", {}) or {}
    parts = [str(server.get("webserver", ""))]
    parts += [str(t) for t in (server.get("tech") or [])]
    parts += [str(k) for k in (server.get("versions") or {})]
    parts += [str(e) for e in ((fp.get("js", {}) or {}).get("endpoints") or [])]
    parts += [str(f.get("name", "")) for f in ((fp.get("client", {}) or {}).get("frameworks") or [])]
    return " ".join(parts).lower()


def target_type(fp: dict) -> str:
    """'api' if the fingerprint shows API surface, else 'web' (amaterasu is
    web-first; 'network' is reserved for non-HTTP and never auto-derived here)."""
    endpoints = " ".join(str(e) for e in ((fp.get("js", {}) or {}).get("endpoints") or [])).lower() if isinstance(fp, dict) else ""
    if any(h in endpoints for h in _API_HINTS):
        return "api"
    return "web"


def detect_profile(fp: dict) -> str:
    """'stealth' when a WAF/CDN token is present, else 'normal'."""
    blob = _fp_blob(fp)
    return "stealth" if any(w in blob for w in WAF_TOKENS) else "normal"


def _detected_techs(fp: dict) -> list[str]:
    blob = _fp_blob(fp)
    return [t for t in TECH_PARAM_OVERRIDES if t in blob]


def optimize_params(tool: str, fp: dict, profile: str | None = None) -> list[str]:
    """Flat extra_args for a tool: base profile flags + tech overrides. WAF in the
    fingerprint forces stealth regardless of `profile`. Unknown tool -> []. Never raises."""
    if detect_profile(fp) == "stealth":
        profile = "stealth"
    profile = profile or "normal"
    args = list(PARAM_PROFILES.get(tool, {}).get(profile, []))
    for tech in _detected_techs(fp):
        args += TECH_PARAM_OVERRIDES.get(tech, {}).get(tool, [])
    return args


_PKG = Path(__file__).resolve().parent.parent          # amaterasu/
TOOLS_YAML = _PKG / "arsenal" / "tools.yaml"


@lru_cache(maxsize=8)
def _load_catalog(path_str: str) -> frozenset:
    """Tool names from arsenal/tools.yaml. Missing/corrupt -> empty (fail-soft)."""
    try:
        raw = yaml.safe_load(Path(path_str).read_text(encoding="utf-8"))
    except (OSError, ValueError, yaml.YAMLError):
        return frozenset()
    tools = (raw or {}).get("tools") or [] if isinstance(raw, dict) else []
    return frozenset(str(t.get("name", "")) for t in tools if isinstance(t, dict) and t.get("name"))


def biased_tools(vuln_class=None) -> set:
    """Class-preferred tools for `vuln_class`, tolerant of editorialized freeform
    strings (coerce to canonical first, then the raw key as a fallback for the
    few VULN_CLASS_TOOLS keys that aren't canonical classes, e.g. dom-xss/ato)."""
    from amaterasu.agent.vuln_catalog import coerce_vuln_class
    raw = (vuln_class or "").strip().lower()
    if not raw:
        return set()
    return set(VULN_CLASS_TOOLS.get(coerce_vuln_class(raw),
                                    VULN_CLASS_TOOLS.get(raw, [])))


def recommend_tools(fp: dict, vuln_class=None, *, tools_path=TOOLS_YAML) -> list[dict]:
    """Ranked, catalog-filtered tool recommendations for a fingerprint. Empty fp or
    missing catalog -> []. vuln_class biases its preferred tools to the front."""
    if not fp:
        return []
    catalog = _load_catalog(str(tools_path))
    if not catalog:
        return []
    tt = target_type(fp)
    profile = detect_profile(fp)
    biased = biased_tools(vuln_class)
    out: list[dict] = []
    for tool, score in TOOL_EFFECTIVENESS.get(tt, {}).items():
        if tool not in catalog:
            continue
        eff = score + (1.0 if tool in biased else 0.0)   # bias preferred class tools up
        out.append({"tool": tool, "score": round(eff, 3), "profile": profile,
                    "params": optimize_params(tool, fp, profile)})
    out.sort(key=lambda r: r["score"], reverse=True)
    return out


def format_playbook(recs: list[dict]) -> str:
    """One compact line per rec. [] -> ''."""
    return "\n".join(
        f"{r['tool']} ({r['score']}, {r['profile']}): {' '.join(r['params'])}".rstrip()
        for r in recs)


# --- per-tool playbooks (static files, mined offline) --------------------

REQUIRED_SECTIONS = ("WHEN", "INVOKE", "READ", "CONFIRM", "PITFALLS", "SOURCES")
IN_SCOPE_TOOLS = frozenset({
    "dalfox", "xsstrike", "sqlmap", "jwt_tool", "byp4xx", "arjun",
    "ffuf", "katana", "linkfinder", "nuclei", "chrome",
    # human-run only — see the VULN_CLASS_TOOLS comment above.
    "fuxploider", "multipart-mutator", "h1-race"})
CLIENT_SIDE_CLASSES = frozenset({"xss", "dom-xss", "csrf"})
# section render priority when trimming to char_budget (keep the actionable head)
_SECTION_PRIORITY = ("WHEN", "INVOKE", "CONFIRM", "READ", "PITFALLS", "SOURCES")

_PLAYBOOK_DIR = Path(__file__).resolve().parent / "playbooks"


@lru_cache(maxsize=32)
def load_tool_playbook(tool: str) -> str:
    """Body of agent/playbooks/<tool>.md (YAML frontmatter stripped). Missing/corrupt
    -> '' (fail-soft, never raises)."""
    try:
        raw = (_PLAYBOOK_DIR / f"{tool}.md").read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return ""
    if raw.startswith("---"):
        parts = raw.split("---", 2)
        if len(parts) == 3:
            return parts[2].strip()
    return raw.strip()


def playbook_sections(tool: str) -> dict:
    """Parse '## SECTION' blocks of a tool playbook into {SECTION: text}. {} if none."""
    body = load_tool_playbook(tool)
    if not body:
        return {}
    out: dict[str, str] = {}
    cur = None
    buf: list[str] = []
    for line in body.splitlines():
        m = re.match(r"^##\s+([A-Z][A-Z ]+?)\s*$", line)
        if m:
            if cur:
                out[cur] = "\n".join(buf).strip()
            cur = m.group(1).strip()
            buf = []
        elif cur:
            buf.append(line)
    if cur:
        out[cur] = "\n".join(buf).strip()
    return out


def playbooks_for(vuln_class, fp: dict | None = None) -> list[str]:
    """Ordered tool names whose playbook serves this class. CLI tools filtered by the
    shipped catalog; chrome added for client-side classes (it is not a CLI tool)."""
    cls = (vuln_class or "").strip().lower()
    if not cls:
        return []
    catalog = _load_catalog(str(TOOLS_YAML))
    out: list[str] = []
    for t in VULN_CLASS_TOOLS.get(cls, []):
        if t == "chrome" or t in catalog:
            if t in IN_SCOPE_TOOLS and t not in out and load_tool_playbook(t):
                out.append(t)
    if cls in CLIENT_SIDE_CLASSES and "chrome" not in out and load_tool_playbook("chrome"):
        out.append("chrome")
    return out


def render_playbooks(vuln_class, fp: dict | None = None, *, char_budget: int = 2400) -> str:
    """Concatenated per-tool playbook blocks for a class. WHEN and INVOKE are always
    included (the actionable head); READ/CONFIRM/PITFALLS/SOURCES are trimmed to keep
    total optional-section length within char_budget. '' when no class / no matching
    tool / no content."""
    tools = playbooks_for(vuln_class, fp)
    if not tools:
        return ""
    # Client-side classes: the in-browser execution recipe (chrome) is the decisive
    # confirmer, so render it first — otherwise the CLI scanners' sections consume the
    # char_budget and the chrome CONFIRM (observed-execution bar) is trimmed away.
    cls = (vuln_class or "").strip().lower()
    if cls in CLIENT_SIDE_CLASSES and "chrome" in tools:
        tools = ["chrome"] + [t for t in tools if t != "chrome"]
    blocks: list[str] = []
    used = 0
    for tool in tools:
        secs = playbook_sections(tool)
        if not secs:
            continue
        lines = [f"## {tool}"]
        for sec in _SECTION_PRIORITY:
            text = secs.get(sec)
            if not text:
                continue
            chunk = f"### {sec}\n{text}"
            if used + len(chunk) > char_budget and sec not in ("WHEN", "INVOKE"):
                continue          # over budget: keep only the actionable head
            lines.append(chunk)
            used += len(chunk)
        blocks.append("\n".join(lines))
    return "\n\n".join(blocks).strip()


def playbook_classes() -> set[str]:
    """Vuln classes that resolve to at least one existing in-scope playbook file.
    Includes client-side-only classes (e.g. csrf) that have no VULN_CLASS_TOOLS
    entry but resolve via the CLIENT_SIDE_CLASSES special-case in playbooks_for."""
    return {cls for cls in (set(VULN_CLASS_TOOLS) | CLIENT_SIDE_CLASSES) if playbooks_for(cls)}
