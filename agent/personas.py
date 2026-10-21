"""Inject specialized agent personas + the matching A2 skill into agent prompts.

Without this the orchestrator dispatched a generic `claude -p` with only a one-word
role label — wasting the role personas (agent/roles/*.md) and the 60 hunting skills
(arsenal/skills/*/SKILL.md). build_context() assembles persona + skill so each agent
gets its specialized instructions and domain technique.
"""
from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from amaterasu.agent import config as _config
from amaterasu.agent.config import (ROLES_DIR, SKILL_BUDGET_CHARS,
                                     SKILL_BUDGET_CHARS_DEDICATED, SKILLS_DIR,
                                     dedicated_skill_budget)
from amaterasu.agent.vuln_catalog import coerce_vuln_class, normalize_vuln_class

# S2 agent-cards: tight hand-authored per-class cores that REPLACE the fat inline
# skill inject when thin-skills is on; depth stays in the KB, pulled via rag_search
# (the card carries the pointer). Off by default — the context-cut trades against
# the proven section-aware deep-inject and is validated by eval before default-on.
CARDS_DIR = Path(ROLES_DIR).parent / "cards"


def _thin_skills_on() -> bool:
    return os.getenv("AMATERASU_THIN_SKILLS") == "1"


@lru_cache(maxsize=None)
def load_card(vuln_class) -> str:
    if not vuln_class:
        return ""
    name = normalize_vuln_class(str(vuln_class).strip().lower())
    p = CARDS_DIR / f"{name}.md"
    return p.read_text(encoding="utf-8") if p.exists() else ""

# vuln_class -> skill dir for the non-obvious cases. The "<class>-hunting" and
# bare "<class>" forms are tried automatically, so only aliases live here.
# Class-collapsing aliases (e.g. broken-access-control -> auth-bypass) live
# ONLY in vuln_catalog._CANON_ALIASES — skill_dir_for() normalizes the class
# first, so they don't need to be duplicated here. This table holds only
# class -> skill-dir-name mappings where the skill directory itself is named
# differently from the (already-canonical) class token.
_SKILL_ALIASES = {
    "rce": "rce-injection", "command-injection": "command-injection",
    "lfi": "lfi-path-traversal", "path-traversal": "lfi-path-traversal",
    "cors": "cors-misconfig", "ldap": "ldap-injection",
    "host-header": "host-header-injection", "race": "race-condition",
    "web-cache": "web-cache-poisoning", "cache-poisoning": "web-cache-poisoning",
    "graphql": "graphql-security", "oauth": "oauth-saml-sso",
    "saml": "oauth-saml-sso", "sso": "oauth-saml-sso", "mfa": "mfa-bypass",
    # Spec 2 — classes whose skill dir name differs from the class token:
    "prompt-injection": "ai-llm-hunting",
    "supply-chain": "supply-chain-recon",
    "info-disclosure": "recon-leak-hunting",
    "security-misconfig": "web-vuln-reference",
    "deserialization": "deserialization",
    "file-upload": "file-upload",
    "jwt": "jwt-attack",
    "laravel": "hunt-laravel", "nodejs": "hunt-nodejs",
    "nextjs": "hunt-nextjs", "springboot": "hunt-springboot",
}
# Roles whose skill is fixed (always inlined).
_ROLE_SKILL = {"validate": "finding-validation", "report": "report-writing",
               "recon": "web-recon-pipeline", "senior": "methodology-mindset",
               "recon_strategist": "recon-playbook",
               "payload_smith": "payloads-waf-bypass",
               "verifier": "finding-validation",
               # S1 roster: non-breaking persona aliases for the explorer (breadth)
               # and coordinator (lead) lanes. Reachable + dispatchable without
               # renaming the existing recon/triage/strategist/senior roles.
               "explorer": "web-recon-pipeline",
               "coordinator": "methodology-mindset"}
# Hunt with no known vuln_class (root surface): name these for the agent to pull
# via rag_search after it recons and picks a class.
_HUNT_DEFAULTS = ["methodology-mindset", "attack-surface-ranking"]

# Skills that are rag-only references, NOT auto-injected by a class/role. These are
# methodology/catalog docs (pulled via rag_search on demand) and vuln skills with no
# cheap deterministic emit rule yet (wired in a later slice). A skill here is exempt
# from the reachability guarantee; everything else must be emittable by a rule.
_REFERENCE_ONLY = frozenset({
    "methodology-mindset", "google-dorks-catalog", "sector-intel-reference",
    "platform-knowledge", "evidence-hygiene", "scope-management",
    "attack-patterns-reference", "target-intel", "osint",
    "pentest-playbook", "web-recon-pipeline", "vuln-test-checklists",
    "report-writing", "finding-validation", "hunt-memory", "hunt-orchestration",
    "attack-surface-ranking", "external-tool-arsenal", "payloads-waf-bypass",
    # recon-signal / weak-signal orphans deferred to a wiring slice:
    "subdomain-takeover", "parameter-pollution",
    # methodology/technique docs with no endpoint or fingerprint signal of their own
    # (pulled via rag_search on demand, not class-driven):
    "browser-automation", "cross-wave-delta-analysis", "framework-specific-hunting",
    "docker-privesc", "sector-recon-methodology",
    # vuln domains outside the web endpoint matrix (mobile app / on-chain surface,
    # not reachable from an HTTP endpoint or tech fingerprint rule):
    "mobile-pentest", "web3-audit",
    # deferred vuln classes with no wired signal yet (candidates for a future
    # wiring slice, same status as subdomain-takeover/parameter-pollution above):
    "cloud-attack", "credential-attack", "enterprise-appliance-attack",
    # always-injected tool for the auth_hunt role (hardcoded in build_context,
    # not class-driven) — reachable in practice, exempted from the class model:
    "idor-replay",
})


def _all_skill_dirs() -> set[str]:
    return {d.name for d in Path(SKILLS_DIR).iterdir()
            if (d / "SKILL.md").exists()}


def auto_inject_skills() -> set[str]:
    """Skill dirs that a class/role is expected to auto-inject (not rag-only)."""
    return _all_skill_dirs() - _REFERENCE_ONLY


def emittable_classes() -> set[str]:
    """Every vuln_class token any deterministic rule can produce."""
    from amaterasu.agent.vuln_catalog import CATALOG
    from amaterasu.agent.endpoint_matrix import EMITTED_CLASSES
    classes: set[str] = set(CATALOG.keys())
    classes |= set(EMITTED_CLASSES)
    for _needle, cls_list, _conf in TRIAGE_TECH_RULES:
        classes |= set(cls_list)
    return classes


def _strip_frontmatter(text: str) -> str:
    if text.startswith("---"):
        end = text.find("\n---", 3)
        if end != -1:
            nl = text.find("\n", end + 1)
            return text[nl + 1:].lstrip("\n") if nl != -1 else ""
    return text


@lru_cache(maxsize=None)
def load_role(role: str) -> str:
    p = Path(ROLES_DIR) / f"{role}.md"
    return _strip_frontmatter(p.read_text(encoding="utf-8")) if p.exists() else ""


def skill_dir_for(vuln_class: str | None) -> str | None:
    vc = (vuln_class or "").strip().lower()
    if not vc:
        return None
    # coerce (not just normalize): an editorialized freeform class like
    # "sqli (union-based ...)" must still resolve to its specialist skill.
    vc = coerce_vuln_class(vc)
    if vc in _SKILL_ALIASES:
        return _SKILL_ALIASES[vc]
    for cand in (f"{vc}-hunting", vc):
        if (Path(SKILLS_DIR) / cand / "SKILL.md").exists():
            return cand
    return None


@lru_cache(maxsize=None)
def load_skill(name: str, *, budget: int | None = None) -> str:
    p = Path(SKILLS_DIR) / name / "SKILL.md"
    if not p.exists():
        return ""
    cut = SKILL_BUDGET_CHARS if budget is None else budget
    return _strip_frontmatter(p.read_text(encoding="utf-8"))[:cut]


# Actionable section headings, best-first, matched case-insensitively as a substring
# of a "## "/"### " heading (verified against arsenal/skills). Intro/prose sections
# not on this list are dropped first when budget is tight.
_SKILL_PRIORITY = [
    "attack surface signals", "payload & detection patterns",
    "step-by-step hunting methodology", "gate 0 validation",
    "oob-or-it-didn't-happen gate", "bypass techniques",
    "chains & compositions", "common root causes",
    "crown jewel targets", "real impact examples",
]


def _split_sections(body: str) -> list[tuple[str, str]]:
    """Split a SKILL.md body into (heading_line, section_text) at `## `/`### ` marks.
    Text before the first heading is returned under an empty heading."""
    import re as _re
    out: list[tuple[str, str]] = []
    lines = body.splitlines(keepends=True)
    cur_head, buf = "", []
    for ln in lines:
        if _re.match(r"^#{2,3} ", ln):
            out.append((cur_head, "".join(buf)))
            cur_head, buf = ln.rstrip("\n"), [ln]
        else:
            buf.append(ln)
    out.append((cur_head, "".join(buf)))
    return out


@lru_cache(maxsize=None)
def load_skill_sections(name: str, *, budget: int) -> str:
    """Section-aware skill text: emit the actionable sections (by `_SKILL_PRIORITY`)
    up to `budget` chars, dropping intro/prose. Deterministic. Falls back to the
    head-cut (`load_skill(name, budget=budget)`) for skills lacking canonical
    headings, so a thin/non-canonical skill degrades gracefully."""
    pth = Path(SKILLS_DIR) / name / "SKILL.md"
    if not pth.exists():
        return ""
    body = _strip_frontmatter(pth.read_text(encoding="utf-8"))
    sections = _split_sections(body)

    def _rank(head: str) -> int:
        h = head.lower()
        for i, key in enumerate(_SKILL_PRIORITY):
            if key in h:
                return i
        return len(_SKILL_PRIORITY) + 1     # non-priority sections last

    ranked = [(h, t) for (h, t) in sections if h and _rank(h) <= len(_SKILL_PRIORITY)]
    if not ranked:
        return load_skill(name, budget=budget)   # no canonical section -> head-cut
    ranked.sort(key=lambda ht: _rank(ht[0]))
    out, used = [], 0
    for _h, text in ranked:
        if used + len(text) > budget:
            break
        out.append(text)
        used += len(text)
    if not out:                                  # first section alone exceeds budget
        return load_skill(name, budget=budget)
    return "".join(out)


def _first_mappable(vuln_class) -> str | None:
    """From a class (or list of classes), return the first that maps to a skill."""
    classes = vuln_class if isinstance(vuln_class, (list, tuple)) else [vuln_class]
    for v in classes:
        if skill_dir_for(v):
            return v
    return classes[0] if classes else None


def build_context(role: str, vuln_class=None, *, dedicated: bool = False,
                  skill_budget: int | None = None) -> str:
    """Persona + matching-skill block for a role, ready to prepend to a prompt."""
    parts: list[str] = []
    persona = load_role(role)
    if persona:
        parts.append(f"# AGENT PERSONA ({role})\n{persona}")

    inline: list[str] = []
    name_only: list[str] = []
    if role in ("hunt", "auth_hunt", "logic_hunt"):
        sd = skill_dir_for(_first_mappable(vuln_class))
        if sd:
            inline.append(sd)
        elif role == "hunt":
            name_only = _HUNT_DEFAULTS
        if role == "auth_hunt":
            inline.append("idor-replay")   # always teach the replay MCP tool
    elif role in _ROLE_SKILL:
        inline.append(_ROLE_SKILL[role])

    # S2 thin-skills: a hand-authored card REPLACES the fat inline inject for its
    # class (depth stays in the KB, pulled via the card's rag_search pointer). Only
    # when enabled AND a card exists — else the normal inject below is unchanged.
    if role in ("hunt", "auth_hunt", "logic_hunt") and _thin_skills_on():
        _card = load_card(vuln_class)
        if _card:
            parts.append("# SKILL CARD ("
                         + normalize_vuln_class(str(vuln_class).strip().lower())
                         + ")\n" + _card)
            inline = []

    if skill_budget is not None:
        ded_budget = skill_budget
    elif dedicated and role in ("hunt", "auth_hunt", "logic_hunt"):
        ded_budget = dedicated_skill_budget(slim=_config.HUNT_PROMPT_SLIM)
    else:
        ded_budget = SKILL_BUDGET_CHARS_DEDICATED
    for name in inline:
        if dedicated and role in ("hunt", "auth_hunt", "logic_hunt"):
            txt = load_skill_sections(name, budget=ded_budget)
        else:
            txt = load_skill(name, budget=skill_budget)
        if txt:
            parts.append(f"# SKILL: {name}\n{txt}")
    if name_only:
        parts.append("# SKILLS TO PULL via rag_search: " + ", ".join(name_only)
                     + "\nRecon the surface, identify the likely vuln class, then pull "
                       "the matching skill with rag_search before probing.")
    if role in ("hunt", "auth_hunt", "logic_hunt") and vuln_class:
        from amaterasu.agent import tool_playbook as _tp
        pb = _tp.render_playbooks(_first_mappable(vuln_class))
        if pb:
            parts.append(
                "# TOOL PLAYBOOKS (drive these to CONFIRM this class — WHEN to reach, "
                "exact INVOKE, how to READ output, what CONFIRMS vs noise)\n" + pb)
    return "\n\n".join(parts)


# Deterministic tech -> candidate-class rules for triage stage 2a. Each rule:
# (substring matched against any lowercased tech/framework token, [classes], base_confidence)
TRIAGE_TECH_RULES = [
    ("salesforce", ["business-logic", "idor", "info-disclosure"], 0.6),
    ("graphql", ["graphql"], 0.7),
    ("nginx", ["request-smuggling", "host-header", "ssrf"], 0.4),
    ("envoy", ["request-smuggling", "host-header", "ssrf"], 0.4),
    ("haproxy", ["request-smuggling", "host-header"], 0.4),
    ("varnish", ["web-cache", "request-smuggling"], 0.4),
    ("wordpress", ["wordpress", "sqli", "xss", "rce"], 0.5),
    ("firebase", ["firebase", "idor"], 0.6),
    ("firebaseio", ["firebase", "idor"], 0.7),
    ("firestore", ["firebase", "idor"], 0.7),
    ("supabase", ["supabase", "idor"], 0.7),
    ("grpc", ["grpc", "auth-bypass"], 0.5),
    ("grpc-web", ["grpc", "auth-bypass"], 0.6),
    ("next.js", ["ssrf", "prototype-pollution", "rce", "supply-chain"], 0.4),
    ("nextjs", ["ssrf", "prototype-pollution", "rce", "supply-chain"], 0.4),
    ("laravel", ["laravel", "sqli", "deserialization", "info-disclosure"], 0.6),
    ("express", ["nodejs", "prototype-pollution", "rce"], 0.5),
    ("spring", ["springboot", "deserialization", "ssrf", "rce"], 0.6),
    ("actuator", ["springboot", "info-disclosure"], 0.7),
    ("next.js", ["nextjs"], 0.5),
    ("oauth", ["oauth-saml-sso", "auth-bypass", "mfa-bypass"], 0.6),
    ("openid", ["oauth-saml-sso", "auth-bypass"], 0.6),
    ("saml", ["oauth-saml-sso", "auth-bypass"], 0.6),
    ("okta", ["oauth-saml-sso", "mfa-bypass"], 0.6),
    ("auth0", ["oauth-saml-sso", "mfa-bypass"], 0.6),
    ("keycloak", ["oauth-saml-sso", "auth-bypass"], 0.6),
    ("react", ["xss", "prototype-pollution", "rce", "supply-chain"], 0.3),
    ("angular", ["xss", "prototype-pollution", "supply-chain"], 0.3),
    ("vue", ["xss", "prototype-pollution"], 0.3),
    ("socket.io", ["websocket"], 0.5),
    ("websocket", ["websocket"], 0.5),
    ("ldap", ["ldap"], 0.5),
    ("openldap", ["ldap"], 0.6),
    ("jwt", ["jwt", "auth-bypass"], 0.6),
]


def _fp_tokens(fp: dict) -> list[str]:
    toks: list[str] = []
    server = fp.get("server", {}) or {}
    toks += [str(t).lower() for t in server.get("tech", [])]
    for key in ("webserver", "cdn", "waf"):
        if server.get(key):
            toks.append(str(server[key]).lower())
    toks += [str(v).lower() for v in (server.get("headers") or {}).values()]
    client = fp.get("client", {}) or {}
    toks += [str(f.get("name", "")).lower() for f in client.get("frameworks", [])]
    toks += [str(lib).lower() for lib in client.get("libs", [])]
    toks += [str(e).lower() for e in (fp.get("js", {}) or {}).get("endpoints", [])]
    return toks


def tech_signals(fp: dict) -> list[dict]:
    """Stage 2a: map a fingerprint to deterministic suspected-class signals."""
    if not fp:
        return []
    toks = _fp_tokens(fp)
    blob = " ".join(toks)
    out: dict[str, dict] = {}

    def add(vc, signal, conf):
        cur = out.get(vc)
        if cur is None or conf > cur["confidence"]:
            out[vc] = {"vuln_class": vc, "signal": signal,
                       "confidence": round(conf, 2), "evidence": ""}

    for needle, classes, conf in TRIAGE_TECH_RULES:
        if needle in blob:
            for vc in classes:
                add(vc, f"tech/endpoint match: {needle}", conf)
    # a CVE in the fingerprint is a high-confidence lead
    for cve in (fp.get("server", {}) or {}).get("cve", []):
        add("rce", f"nuclei CVE on host: {cve}", 0.8)
    return sorted(out.values(), key=lambda s: s["confidence"], reverse=True)
