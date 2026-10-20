"""Deterministic grey-box source miner (Phase 1, Capability A).

Reads a local source tree with a pure-python recursive scan and extracts:
  - routes      — declared HTTP routes, incl. feature-flag / config-gated ones
  - sinks       — dangerous sinks (ssrf / rce / cmdi / deser / lfi)
  - authz_gaps  — routes lacking an auth/authz guard a sibling route has

No LLM, no external binary. ripgrep is NOT required (the `rg` on this host is a
shell wrapper, not the binary — see the Phase-1 ledger Setup Ruling); the
default `scan_fn` walks the tree with os.walk + re. The seam stays injectable
so a faster backend (real ripgrep) or a test fake can replace it. Every failure
path degrades to an empty catalog — a broken scan never crashes the hunt.

Mirrors `js_api_miner` (pure functions over an injected I/O seam) so `--mock`
and tests stay honest.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

from amaterasu.agent.vuln_catalog import normalize_vuln_class

# Files worth reading. Kept small for Phase 1 (Node/JS + Python + Java/Spring
# cover the grounding targets: Elastic/Kibana, Juice Shop). Builder extends.
_SOURCE_EXT = {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs",
               ".py", ".java", ".rb", ".go", ".php"}
_SKIP_DIRS = {".git", "node_modules", "vendor", "dist", "build", "__pycache__",
              ".venv", "venv", "target", ".next", "coverage"}
_MAX_BYTES = 2_000_000   # skip minified/huge blobs (a single 10MB bundle line)

# Route declarations → (method, path). Express/Koa, Flask, Spring.
_ROUTE_PATTERNS = (
    # express/koa: router.get('/x' | app.post("/x"
    re.compile(r"""\b(?:router|app|route)\.(get|post|put|delete|patch|all)\s*\(\s*['"]([^'"]+)['"]""",
               re.IGNORECASE),
    # flask: @app.route('/x', methods=['POST'])
    re.compile(r"""@\w+\.route\s*\(\s*['"]([^'"]+)['"]"""),
    # spring: @GetMapping("/x") / @RequestMapping("/x")
    re.compile(r"""@(Get|Post|Put|Delete|Patch|Request)Mapping\s*\(\s*['"]([^'")]+)"""),
)

# A route guarded in-line by one of these is NOT an authz gap.
_GUARD_RE = re.compile(
    r"\b(authMiddleware|requireAuth|ensureAuth|isAuthenticated|authenticate|"
    r"login_required|jwt_required|@PreAuthorize|@Secured|verifyToken|checkAuth|"
    r"authorize|requiresPermission)\b", re.IGNORECASE)

# Feature-flag / experimental / config gate idioms → captured flag name.
_GATE_RES = (
    # config.X only when it is an `if (config.X)` GUARD, not a mere nearby ref
    # (the bare pattern falsely gated every route near any config.* read).
    re.compile(r"\bif\b[^={]*\b(config\.\w+)"),
    re.compile(r"\b(?:feature|flags?|toggles?)\.(\w+)", re.IGNORECASE),
    re.compile(r"\b(experimental\w*)", re.IGNORECASE),
    re.compile(r"\bisEnabled\(\s*['\"](\w+)['\"]"),
)

# vuln_class -> sink regexes. Minimal Phase-1 seed set; builder extends per the
# spec's IMPACT_CLASSES priority order.
SINK_PATTERNS: dict[str, list[re.Pattern]] = {
    "ssrf": [re.compile(
        r"\b(?:axios|got|fetch|request|superagent|https?|urllib|requests|"
        r"HttpClient|RestTemplate|WebClient)\b[^\n;]*\.?(?:get|post|request|"
        r"urlopen|open|fetch|exchange)\s*\(", re.IGNORECASE)],
    "rce": [re.compile(r"\b(?:eval|Function|vm\.runIn\w+|Runtime\.getRuntime|"
                       r"ProcessBuilder)\b\s*\(")],
    "command-injection": [re.compile(r"\b(?:child_process|exec|execSync|execFile|spawn|"
                        r"os\.system|subprocess\.\w+|popen|Popen)\b\s*\(")],
    "deserialization": [re.compile(r"\b(?:pickle\.loads|yaml\.load|unserialize|"
                                   r"readObject|Marshal\.load|ObjectInputStream)\b")],
    "lfi": [re.compile(r"\b(?:readFile|readFileSync|sendFile|include|require|"
                       r"open|File)\s*\([^)\n]*(?:req\.|request\.|params|query|input|argv)",
                       re.IGNORECASE)],
}

# User-controlled input markers (for a sink's `param` hint).
_INPUT_RE = re.compile(r"\b(?:req|request)\.(?:query|params|body|headers)\.(\w+)"
                       r"|\binput\.(\w+)|\bparams\[?['\"]?(\w+)", re.IGNORECASE)


def _default_scan(root) -> list[tuple[str, int, str]]:
    """Yield (relpath, 1-based lineno, text) for every line of every source file
    under `root`. Pure-python; the injectable default backend."""
    out: list[tuple[str, int, str]] = []
    root = Path(root)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
        for fn in filenames:
            if Path(fn).suffix.lower() not in _SOURCE_EXT:
                continue
            fp = Path(dirpath) / fn
            try:
                if fp.stat().st_size > _MAX_BYTES:
                    continue
                rel = str(fp.relative_to(root))
                with fp.open(encoding="utf-8", errors="replace") as fh:
                    for i, line in enumerate(fh, start=1):
                        out.append((rel, i, line.rstrip("\n")))
            except (OSError, ValueError):
                continue
    return out


def _gate_for(window: list[str]) -> str | None:
    """First feature-flag/config gate name found in the line window, else None."""
    for text in window:
        for rx in _GATE_RES:
            m = rx.search(text)
            if m:
                return m.group(1) if m.lastindex else m.group(0)
    return None


def _route_from_line(text: str):
    """(method, path) if the line declares a route, else None."""
    for rx in _ROUTE_PATTERNS:
        m = rx.search(text)
        if not m:
            continue
        groups = m.groups()
        if len(groups) == 2 and groups[0] and not groups[0].startswith("/"):
            return groups[0].upper(), groups[1]
        # flask-style single capture → method unknown (GET default)
        return "GET", groups[-1]
    return None


def _param_for(text: str) -> str:
    m = _INPUT_RE.search(text)
    if not m:
        return ""
    return next((g for g in m.groups() if g), "")


def mine_source(source_dir, *, scan_fn=None) -> dict:
    """Source tree -> {routes, sinks, authz_gaps}. Fail-open: any scan error
    (missing dir, unreadable, backend raising) yields the empty catalog.

    scan_fn(root) -> list[(relpath, lineno, text)] is the injected backend
    (default: pure-python os.walk). Tests pass a fake."""
    scan = scan_fn or _default_scan
    try:
        lines = scan(source_dir)
    except Exception:
        return {"routes": [], "sinks": [], "authz_gaps": []}

    # Group by file, preserving order, so "nearest preceding route" + gate
    # windows are per-file.
    by_file: dict[str, list[tuple[int, str]]] = {}
    for rel, ln, text in lines:
        by_file.setdefault(rel, []).append((ln, text))

    routes: list[dict] = []
    sinks: list[dict] = []
    authz_gaps: list[dict] = []

    for rel, entries in by_file.items():
        file_routes: list[dict] = []
        guarded_any = False
        for idx, (ln, text) in enumerate(entries):
            rt = _route_from_line(text)
            if rt:
                method, path = rt
                window = [e[1] for e in entries[max(0, idx - 3):idx + 1]]
                guard = bool(_GUARD_RE.search(text))
                guarded_any = guarded_any or guard
                r = {"path": path, "method": method, "file": rel, "line": ln,
                     "gated_by": _gate_for(window), "_guarded": guard}
                routes.append(r)
                file_routes.append(r)
            for cls, pats in SINK_PATTERNS.items():
                if any(p.search(text) for p in pats):
                    nearest = None
                    for fr in reversed(file_routes):
                        nearest = fr["path"]
                        break
                    sinks.append({
                        "file": rel, "line": ln,
                        "vuln_class": normalize_vuln_class(cls),
                        "param": _param_for(text),
                        "nearest_route": nearest,
                        "snippet": text.strip()[:200]})
                    break  # one class per line
        # authz-gap: only meaningful when a sibling in the same file IS guarded
        if guarded_any:
            for r in file_routes:
                if not r["_guarded"]:
                    authz_gaps.append({k: v for k, v in r.items() if k != "_guarded"})

    for r in routes:
        r.pop("_guarded", None)
    return {"routes": routes, "sinks": sinks, "authz_gaps": authz_gaps}


# ── catalog -> hunt surface (mirrors js_api_miner.catalog_to_surface) ──────────
from urllib.parse import urljoin  # noqa: E402

from amaterasu.agent.endpoint_matrix import endpoint_vuln_classes  # noqa: E402
from amaterasu.agent.js_api_miner import _as_base  # noqa: E402

_SINK_RANK_BOOST = 3    # top of the endpoint-matrix rank scale (seed rank_boost feeds make_lead *0.25)


def _sub_type(gated_by) -> str:
    """A route behind a server-side config/feature gate is treated as config-off
    (`gated_off`) — a hypothesis with no attacker toggle; anything else is
    `reachable` (the live hunt can demonstrate a PoC with the right auth/param)."""
    return "gated_off" if gated_by else "reachable"


def source_catalog_to_surface(catalog: dict, host: str, *,
                              base_url: str | None = None):
    """Mined source catalog -> (surface_items, class_only_suspected).

    surface_items carry the js_api_miner.catalog_to_surface field set plus
    `evidence:{file,line,snippet}`, `gated_by`, `source_grounded:True`,
    `sub_type`. Sinks with no enclosing route become class-only `suspected`
    entries (for triage.merge_suspected), never surface items with a bogus url."""
    base = _as_base(base_url or host)
    routes = (catalog or {}).get("routes") or []
    sinks = (catalog or {}).get("sinks") or []
    authz_gaps = (catalog or {}).get("authz_gaps") or []

    # Dedup routes by (method, path); authz-gap routes merge in (they carry the
    # same shape). Keep a path -> route index for sink attachment.
    seen_routes: dict[tuple, dict] = {}
    for r in list(routes) + list(authz_gaps):
        seen_routes.setdefault((r.get("method", "GET"), r.get("path")), r)
    route_by_path = {r.get("path"): r for r in seen_routes.values()}

    out: list[dict] = []
    seen_items: set[tuple] = set()

    def _emit(url, param, vuln_class, tier, rank, method, resource, route):
        gated_by = (route or {}).get("gated_by")
        key = (url, param or "", vuln_class)
        if key in seen_items:
            return
        seen_items.add(key)
        out.append({
            "url": url, "host": host, "param": param or "",
            "vuln_class": normalize_vuln_class(vuln_class),
            "impact_tier": tier, "rank_boost": rank,
            "method": method, "resource": resource,
            "case": "source", "source": "source_miner",
            "evidence": {"file": (route or {}).get("file"),
                         "line": (route or {}).get("line"),
                         "snippet": (route or {}).get("snippet", "")},
            "gated_by": gated_by, "source_grounded": True,
            "sub_type": _sub_type(gated_by)})

    # 1. Every route -> URL-shape vuln-class fan-out (carries route evidence).
    for (method, path), r in seen_routes.items():
        url = urljoin(base + "/", (path or "").lstrip("/"))
        ep = {"method": method, "path": path, "params": [],
              "sensitive": None, "resource": path}
        for cls, param, tier, rank in endpoint_vuln_classes(ep):
            _emit(url, param, cls, tier, rank, method, path, r)

    # 2. Sinks WITH an enclosing route -> a source-proven lead for that class,
    #    evidence = the sink line (overrides the route-evidence item on key).
    class_only: list[dict] = []
    for s in sinks:
        nr = s.get("nearest_route")
        if nr and nr in route_by_path:
            r = route_by_path[nr]
            url = urljoin(base + "/", (nr or "").lstrip("/"))
            key = (url, s.get("param", "") or "", normalize_vuln_class(s["vuln_class"]))
            seen_items.discard(key)   # let the sink-evidence item win over route-shape
            gated_by = r.get("gated_by")
            seen_items.add(key)
            out.append({
                "url": url, "host": host, "param": s.get("param", "") or "",
                "vuln_class": normalize_vuln_class(s["vuln_class"]),
                "impact_tier": 1, "rank_boost": _SINK_RANK_BOOST,
                "method": r.get("method", "GET"), "resource": nr,
                "case": "source", "source": "source_miner",
                "evidence": {"file": s.get("file"), "line": s.get("line"),
                             "snippet": s.get("snippet", "")},
                "gated_by": gated_by, "source_grounded": True,
                "sub_type": _sub_type(gated_by)})
        else:
            # 3. class-only: a sink with no route -> suspected merge, no url.
            class_only.append({
                "vuln_class": normalize_vuln_class(s["vuln_class"]),
                "signal": s.get("snippet", ""), "confidence": 0.5,
                "evidence": f"{s.get('file')}:{s.get('line')}"})

    print(f"source matrix: {len(seen_routes)} routes + {len(sinks)} sinks "
          f"-> {len(out)} leads, {len(class_only)} class-only")
    return out, class_only
