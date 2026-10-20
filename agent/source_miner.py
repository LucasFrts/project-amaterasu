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
    re.compile(r"\b(config\.\w+)"),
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
    "cmdi": [re.compile(r"\b(?:child_process|exec|execSync|execFile|spawn|"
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
