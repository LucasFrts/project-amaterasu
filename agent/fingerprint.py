"""Deterministic per-host tech fingerprint (server + client + JS). No LLM.

Parses the arsenal runner's httpx-fp (JSON), nuclei, katana and leaklens output.
Deep-JS tools only run on reachable status (200/3xx) to avoid wasting time on
locked internal hosts (403/401); a 403 apex's live JS is swept via the SP2
browser crawl -> leaklens bridge instead.
"""
from __future__ import annotations

import json
import re

from amaterasu.agent.browser_backend import get_browser_backend
from amaterasu.agent.lightpanda_probe import spa_detector
from amaterasu.agent.targeturl import target_url

_CVE = re.compile(r"(CVE-\d{4}-\d{3,7})", re.I)
_VER = re.compile(r"[/:]\s*v?(\d+(?:\.\d+){1,3})")
_CLIENT_FRAMEWORKS = {"react", "angular", "vue", "next.js", "nextjs", "nuxt",
                      "svelte", "ember", "backbone", "jquery", "alpine.js"}
_WAF_NAMES = {"cloudflare", "akamai", "imperva", "incapsula", "f5", "big-ip",
              "sucuri", "barracuda", "fortiweb", "modsecurity", "aws waf",
              "arkose", "datadome", "wallarm", "edgecast"}
_WANT_HEADERS = ("server", "x-powered-by", "via", "set-cookie", "x-aspnet-version")
DEEP_JS_OK = ("200", "301", "302", "303", "307", "308")
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}")


def _has_jwt_token(headers: dict) -> bool:
    """True if any header value carries a JWT-shaped token (3 base64url segments)."""
    for v in (headers or {}).values():
        for item in (v if isinstance(v, list) else [v]):
            if _JWT_RE.search(str(item or "")):
                return True
    return False


_SERVER_FRAMEWORKS = {
    "laravel": ("laravel", "laravel_session", "x-powered-by: laravel"),
    "express": ("express", "x-powered-by: express"),
    "spring": ("spring", "whitelabel error page"),
    "actuator": ("/actuator",),
}


def _server_framework_tokens(headers: dict, tech: list) -> list[str]:
    blob = " ".join([str(v).lower() for v in (headers or {}).values()]
                    + [str(t).lower() for t in (tech or [])])
    return [name for name, needles in _SERVER_FRAMEWORKS.items()
            if any(n in blob for n in needles)]


def _httpx_json(text: str) -> dict:
    """Parse the last JSON record from httpx-fp output. Empty dict if none."""
    for ln in reversed((text or "").splitlines()):
        ln = ln.strip()
        if ln.startswith("{"):
            try:
                return json.loads(ln)
            except Exception:
                continue
    return {}


def _leaklens_secrets(text: str) -> list[str]:
    """Parse leaklens `--format json` output into readable secret lines.

    leaklens emits a JSON list (or {"results":[...]}) of matches, each roughly
    {rule, value/match, file/url/location, validation/validated}. We render one
    compact line per match. Fully defensive: any shape we don't recognise — or
    non-JSON line-based output — degrades to non-empty stripped lines, and a parse
    failure yields []. Never raises (keeps the host fingerprint alive)."""
    text = (text or "").strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except Exception:
        # not JSON (older/line-based build) — fall back to raw lines
        return [ln.strip() for ln in text.splitlines() if ln.strip()]
    items = data.get("results", data) if isinstance(data, dict) else data
    if not isinstance(items, list):
        return []
    out = []
    for it in items:
        if not isinstance(it, dict):
            out.append(str(it))
            continue
        rule = it.get("rule") or it.get("type") or it.get("name") or "secret"
        loc = (it.get("url") or it.get("file") or it.get("location")
               or it.get("path") or "")
        valid = it.get("validation") or it.get("validated") or it.get("status")
        line = f"{rule}: {loc}".strip().rstrip(":")
        if valid:
            line += f" [{valid}]"
        out.append(line)
    return out


def _versions(tech: list[str], webserver: str) -> dict:
    out: dict[str, str] = {}
    for t in [webserver] + list(tech):
        if not t:
            continue
        m = _VER.search(t)
        if m:
            name = re.split(r"[/:]", t)[0].strip().lower()
            if name:
                out[name] = m.group(1)
    return out


def merge_service_scan(fp: dict, service_scans: list[dict], host: str) -> dict:
    """Merge nmap service/product/version entries for `host` into a COPY of
    `fp` — the same server.versions/server.tech shape cve_match._fp_products
    and flat_tech already read, so nmap-discovered non-HTTP services reach
    CVE matching without a separate consumer. Entries with no product are
    skipped (nothing to key a CVE lookup on). Never mutates the input."""
    import copy
    out = copy.deepcopy(fp) if fp else {"server": {"tech": [], "versions": {}}}
    server = out.setdefault("server", {})
    versions = server.setdefault("versions", {})
    tech = server.setdefault("tech", [])
    for entry in service_scans or []:
        if entry.get("host") != host:
            continue
        product = str(entry.get("product") or "").strip().lower()
        if not product:
            continue
        version = str(entry.get("version") or "").strip()
        if version:
            versions[product] = version
        if product not in tech:
            tech.append(product)
    return out


def _waf(tokens: list[str]) -> str:
    blob = " ".join(t for t in tokens if t).lower()
    for w in _WAF_NAMES:
        if w in blob:
            return w
    return ""


def _scope_lines(text: str, in_scope_fn, *, denied: list[int] | None = None) -> list[str]:
    """`denied`, when given, is a 1-element mutable counter (`[0]`) bumped once
    per line that parsed as a candidate URL but was dropped by `in_scope_fn` --
    the caller's only way to tell "the gate denied everything" apart from "the
    tool found nothing" (request-corpus-pipeline Task 9 fix-round-2 finding 4).
    Optional and back-compat: every existing call site that doesn't pass it
    behaves exactly as before."""
    out: list[str] = []
    for ln in (text or "").splitlines():
        u = ln.strip()
        if not u.startswith("http"):
            continue
        if not in_scope_fn(u):
            if denied is not None:
                denied[0] += 1
            continue
        if u not in out:
            out.append(u)
    return out


def _ffuf_urls(target: str, text: str, in_scope_fn, *, denied: list[int] | None = None) -> list[str]:
    """ffuf -s prints one matched path (the FUZZ word) per line. Turn each into a
    full, scope-filtered URL under target. Lines that already look like URLs
    (defensive — ffuf without -s) are passed through scope_lines instead.

    `denied` -- see `_scope_lines`: same optional, back-compat gate-denied
    counter."""
    base = target.rstrip("/")
    out: list[str] = []
    for ln in (text or "").splitlines():
        p = ln.strip()
        if not p or p.startswith("#"):
            continue
        url = p if p.startswith("http") else base + "/" + p.lstrip("/")
        if not in_scope_fn(url):
            if denied is not None:
                denied[0] += 1
            continue
        if url not in out:
            out.append(url)
    return out


def _thin_body(hx: dict) -> bool:
    """A suspiciously thin/empty 200 body — classic SPA shell. Defensive: a
    missing/non-numeric content_length (older httpx builds, or a probe that
    didn't request it) means we don't know, so we don't guess — not thin,
    no spa_detector call, no quota burned."""
    cl = hx.get("content_length")
    if cl is None:
        return False
    try:
        return int(cl) < 600
    except (TypeError, ValueError):
        return False


def collect(host: str, *, runner_fn, in_scope_fn, fuzz_ok: bool = False,
           backend_factory=get_browser_backend) -> dict:
    """Build the fingerprint dict for one host using runner_fn(tool, target).

    httpx-fp returns JSON (tech/webserver/cdn/headers/status). Status gates the
    deep-JS tools (katana/leaklens) so locked hosts don't burn
    crawl time. With `fuzz_ok` (core-tier, active-scan permitted) a reachable host
    also gets content discovery — ffuf (brute) + gau (historical) — merged into the
    endpoint map so unlinked endpoints surface deterministically, not by hand. All
    field reads are defensive (.get) — a missing field yields an empty value, never
    a crash.
    """
    target = target_url(host)
    hx = _httpx_json(getattr(runner_fn("httpx-fp", target), "stdout", ""))
    status = str(hx.get("status_code", "") or "")
    title = str(hx.get("title", "") or "").strip()
    tech = [str(t) for t in (hx.get("tech") or [])]
    webserver = str(hx.get("webserver", "") or "")
    cdn = str(hx.get("cdn_name", "") or "")
    headers_all = hx.get("header") or hx.get("response_header") or {}
    headers = ({k: headers_all[k] for k in headers_all if k.lower() in _WANT_HEADERS}
               if isinstance(headers_all, dict) else {})
    cve = sorted(set(_CVE.findall(getattr(runner_fn("nuclei", target), "stdout", ""))))

    ws_base = re.split(r"[/:]", webserver.lower())[0].strip()
    frameworks, libs = [], []
    for t in tech:
        base = re.split(r"[/:]", t.lower())[0].strip()
        if base in _CLIENT_FRAMEWORKS:
            m = _VER.search(t)
            frameworks.append({"name": base, "version": m.group(1) if m else ""})
        elif base and base != ws_base:        # don't duplicate the server tech as a client lib
            libs.append(base)

    if _has_jwt_token(headers_all if isinstance(headers_all, dict) else {}):
        tech = list(tech) + ["jwt"]

    tech = list(tech) + [t for t in _server_framework_tokens(
        headers_all if isinstance(headers_all, dict) else {}, tech) if t not in tech]

    # SPA probe (SP-Lightpanda Phase 2): a thin/empty 200 body with no client
    # framework already fingerprinted from headers is the classic SPA-shell
    # case — one cheap browser round-trip decides whether it's really a
    # client-rendered app before anything escalates to the vision-LLM
    # amaterasu-explore agent. Gated tightly (status==200, thin body, no
    # known framework) so normal hosts never burn Lightpanda quota. Wrapped
    # defensively even though spa_detector already fails safe on its own —
    # same belt-and-suspenders style as the leaklens call below.
    is_spa = False
    if status == "200" and not frameworks and _thin_body(hx):
        try:
            spa = spa_detector(host, backend_factory=backend_factory)
        except Exception:
            spa = {"is_spa": False, "title": "", "framework_hint": None}
        is_spa = bool(spa.get("is_spa"))
        if is_spa:
            if not title:
                title = spa.get("title") or title
            hint = spa.get("framework_hint")
            if hint and hint not in tech:
                tech = list(tech) + [hint]

    server = {"tech": tech, "versions": _versions(tech, webserver), "cve": cve,
              "waf": _waf(tech + [webserver, cdn] + [str(v) for v in headers.values()]),
              "cdn": cdn, "webserver": webserver, "headers": headers, "status": status,
              "title": title, "is_spa": is_spa}

    eps, maps, secrets = [], [], []
    if status in DEEP_JS_OK:
        eps = _scope_lines(getattr(runner_fn("katana", target), "stdout", ""), in_scope_fn)
        if fuzz_ok:
            # Content discovery (active): brute unlinked paths + pull historical
            # URLs, then merge what's in scope into the same endpoint map.
            for u in _ffuf_urls(target, getattr(runner_fn("ffuf", target), "stdout", ""),
                                in_scope_fn):
                if u not in eps:
                    eps.append(u)
            for u in _scope_lines(getattr(runner_fn("gau", target), "stdout", ""), in_scope_fn):
                if u not in eps:
                    eps.append(u)
        maps = [u for u in eps if u.endswith(".map")]
        # leaklens is the registered secrets scanner (JSON output). Wrapped so a
        # leaklens crash/timeout never aborts the whole host fingerprint.
        try:
            secrets = _leaklens_secrets(
                getattr(runner_fn("leaklens", target), "stdout", ""))
        except Exception:
            secrets = []
    return {
        "server": server,
        "client": {"frameworks": frameworks, "libs": sorted(set(libs))},
        "js": {"endpoints": eps, "sourcemaps": maps, "secrets": secrets},
    }


def flat_tech(fp: dict) -> list[str]:
    """Flat, deduped, lowercased tech list for the analyst RAG query."""
    out: list[str] = []
    server = fp.get("server", {}) or {}
    for t in server.get("tech", []):
        if t.lower() not in out:
            out.append(t.lower())
    if server.get("webserver") and server["webserver"].lower() not in out:
        out.append(server["webserver"].lower())
    client = fp.get("client", {}) or {}
    for f in client.get("frameworks", []):
        n = str(f.get("name", "")).lower()
        if n and n not in out:
            out.append(n)
    for lib in client.get("libs", []):
        if lib not in out:
            out.append(lib)
    return out
