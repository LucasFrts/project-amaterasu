"""Deterministic tool-selection + parameter heuristics. Pure code: no LLM, no
network. Tables ported from hexstrike-ai (MIT) — IntelligentDecisionEngine /
ParameterOptimizer — restricted to amaterasu's shipped tools and capped at
stealth/normal profiles (no aggressive/DoS flags). (spec: 2026-06-28-cve-lead-
intelligence-design.md §3)
"""
from __future__ import annotations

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
    "sqli": ["sqlmap"], "xss": ["dalfox"], "wordpress": ["wpscan"],
    "idor": ["arjun", "x8"], "ssrf": ["nuclei"], "lfi": ["ffuf"],
    "rce": ["nuclei"], "open-redirect": ["nuclei"], "graphql": ["nuclei"],
}

# Tokens that must NEVER appear in a profile/override (DoS / over-aggressive).
_BANNED_FLAGS = ["-T5", "--min-rate", "risk=3", "risk=4", "--level=5"]

# Table tools that amaterasu does NOT ship (intentional forward-refs); the
# drift-guard test (Task 2) allows these to be absent from tools.yaml.
_KNOWN_ABSENT = {"gobuster", "wpscan", "x8", "jaeles", "nmap"}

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
    biased = set(VULN_CLASS_TOOLS.get((vuln_class or "").strip().lower(), []))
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
