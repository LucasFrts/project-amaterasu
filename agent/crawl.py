"""SP2 deep-crawl harvest core: drive the SP1 authenticated browser, read its
network panel, and normalize the real in-scope endpoints the app calls into
deduped, path-templated Endpoint records + a route map. Deterministic + offline-
testable; the live browser-drive is an injected seam. Param NAMES only — values
are never stored (secret hygiene)."""
from __future__ import annotations

import hashlib
import json as _json
import re
from pathlib import Path
from urllib.parse import parse_qs, parse_qsl, urlencode, urlparse, urlunparse

from amaterasu.agent.config import (CRAWL_MAX_DEPTH, CRAWL_PER_PAGE_REQUESTS,
                                    CRAWL_TIMEOUT_S, DS_API_TIMEOUT,
                                    FLOW_WALK_MAX_CLICKS, MAX_REPLAY_INSTANCES,
                                    OBJECT_REF_KEYS, REDACT_QUERY_KEYS)
from amaterasu.agent import session as session_mod
from amaterasu.agent.targeturl import target_url

_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                   r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEXLONG = re.compile(r"^[0-9a-fA-F]{16,}$")
_DIGITS = re.compile(r"^\d+$")


def _is_id_segment(seg: str) -> bool:
    return bool(seg) and (bool(_DIGITS.match(seg)) or bool(_UUID.match(seg))
                          or bool(_HEXLONG.match(seg)))


def normalize_path(path: str) -> str:
    if not path or path == "/":
        return path or "/"
    parts = path.split("/")
    out = [":id" if _is_id_segment(p) else p for p in parts]
    return "/".join(out)


def endpoint_key(ep: dict) -> tuple:
    return (str(ep.get("method", "")).upper(),
            normalize_path(str(ep.get("path", ""))),
            tuple(sorted(ep.get("params") or [])))


def endpoint_key_str(ep: dict) -> str:
    """Json-safe stable rendering of endpoint_key: 'METHOD /norm/path (p1,p2)'."""
    method, path, params = endpoint_key(ep)
    return f"{method} {path} ({','.join(params)})"


def _is_ref_key(key: str) -> bool:
    k = (key or "").lower()
    return k in OBJECT_REF_KEYS or k == "id" or k.endswith("_id")


def is_object_scoped(ep: dict) -> bool:
    """True when the endpoint carries an object reference: its path took an :id
    template segment, or it has a ref-looking query/body param."""
    if ":id" in normalize_path(str(ep.get("path", "") or "")):
        return True
    return any(_is_ref_key(p) for p in (ep.get("params") or []))


_IDENTITY_HEADERS = frozenset({"cookie", "authorization", "x-csrf-token",
                               "x-xsrf-token", "x-auth-token", "x-api-key",
                               "x-access-token"})


def _strip_identity_headers(headers: dict, extra=None) -> dict:
    """Drop request headers carrying the capturing identity; they are re-injected
    from the chosen AuthContext at replay time (SP3 §4.2). `extra` = additional
    header NAMES to strip (e.g. an AuthContext's own bespoke auth header)."""
    deny = set(_IDENTITY_HEADERS) | {str(e).lower() for e in (extra or ())}
    return {k: v for k, v in (headers or {}).items() if str(k).lower() not in deny}


_HEXDASH = set("0123456789abcdefABCDEF-")


def _looks_secret(v: str) -> bool:
    """A query value that looks like a credential (long opaque token), NOT a short
    id or a hex UUID object-ref. len>=40 always; 24-39 only if it has non-hex chars
    (base64/JWT-ish), so a 32/36-char hex UUID ref is kept."""
    if len(v) < 24:
        return False
    if len(v) >= 40:
        return True
    return any(c not in _HEXDASH for c in v)


def _redact_query_creds(url: str) -> str:
    """Replace well-known auth query-param VALUES with <redacted> so secrets never
    land on disk. Object/share refs (id, ref, token) are kept for IDOR replay."""
    parsed = urlparse(url or "")
    if not parsed.query:
        return url
    changed = False
    pairs = []
    for k, v in parse_qsl(parsed.query, keep_blank_values=True):
        if v and (k.lower() in REDACT_QUERY_KEYS or _looks_secret(v)):
            pairs.append((k, "<redacted>"))
            changed = True
        else:
            pairs.append((k, v))
    return urlunparse(parsed._replace(query=urlencode(pairs))) if changed else url


def to_instance(rec: dict, *, captured_as: str, detail_fn=None,
                extra_strip=None) -> dict | None:
    """Build a concrete, identity-neutral replay instance from a network record.
    Returns None unless the endpoint is object-scoped. detail_fn(rec) supplies the
    real request headers/body + response body; it is fail-open (errors -> empty)."""
    ep = to_endpoint(rec)
    if ep is None or not is_object_scoped(ep):
        return None
    detail = {}
    if detail_fn is not None:
        try:
            detail = detail_fn(rec) or {}
        except Exception:
            detail = {}
    resp_body = str(detail.get("resp_body", "") or "")
    return {
        "method": ep["method"].upper(),
        "url": _redact_query_creds(ep["url"]),
        "headers": _strip_identity_headers(detail.get("headers") or {}, extra_strip),
        "body": detail.get("body"),
        "endpoint_key": endpoint_key_str(ep),
        "captured_as": captured_as,
        "baseline_status": ep["status"],
        "baseline_len": len(resp_body),
        "baseline_body": resp_body,
    }


def harvest_instances(records: list[dict], in_scope_fn, *, captured_as: str,
                      detail_fn=None, cap: int | None = None, extra_strip=None) -> list[dict]:
    """Concrete object-scoped instances from network records: in-scope only,
    deduped by endpoint_key (first instance per key), capped."""
    cap = MAX_REPLAY_INSTANCES if cap is None else cap
    seen: set = set()
    out: list[dict] = []
    for rec in records or []:
        url = str(rec.get("url", "") or "")
        if not url or not in_scope_fn(url):
            continue
        inst = to_instance(rec, captured_as=captured_as, detail_fn=detail_fn,
                           extra_strip=extra_strip)
        if inst is None or inst["endpoint_key"] in seen:
            continue
        seen.add(inst["endpoint_key"])
        out.append(inst)
        if len(out) >= cap:
            break
    return out


def har_evidence_path(apex_dir, host: str) -> Path:
    """Deterministic path for an opt-in HAR evidence artifact (D3): a full-traffic
    dump for the hunter/replay to mine, kept OUT of the leaklens secrets path."""
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", host or "host")
    d = Path(apex_dir) / "evidence" / "har"
    d.mkdir(parents=True, exist_ok=True)
    return d / f"{safe}.har"


def _replay_dir(apex_dir, context: str) -> Path:
    return Path(apex_dir) / "replay" / context


def persist_instances(apex_dir, context: str, instances: list[dict]) -> Path:
    """Write instances to targets/<apex>/replay/<context>/instances.jsonl; the
    baseline body of each is offloaded to bodies/<hash>.txt and replaced by
    baseline_body_ref (keeps the jsonl small + bodies addressable for diffing)."""
    d = _replay_dir(apex_dir, context)
    bodies = d / "bodies"
    bodies.mkdir(parents=True, exist_ok=True)
    lines: list[str] = []
    for inst in instances:
        rec = dict(inst)
        body = rec.pop("baseline_body", "") or ""
        key = rec.get("endpoint_key") or f"{rec.get('method','')} {rec.get('url','')}"
        h = hashlib.sha256(str(key).encode()).hexdigest()[:16]
        bp = bodies / f"{h}.txt"
        bp.write_text(body, encoding="utf-8")
        rec["baseline_body_ref"] = str(bp)
        lines.append(_json.dumps(rec))
    p = d / "instances.jsonl"
    p.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return p


def load_instances(apex_dir, context: str) -> list[dict]:
    p = _replay_dir(apex_dir, context) / "instances.jsonl"
    if not p.exists():
        return []
    out: list[dict] = []
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            out.append(_json.loads(line))
    return out


_EP_KEY_RE = re.compile(r'^(\S+) (\S+) \((.*)\)$')


def instances_to_endpoints(instances: list[dict]) -> list[dict]:
    """Recover Endpoint dicts ({method, path, url, params}) from persisted replay
    instances — the inverse of to_instance's endpoint_key encoding
    ('METHOD /norm/path (p1,p2)'). Deterministic + offline: lets the auth_hunt
    phase re-seed the authed surface from what capture_contexts already
    persisted, without re-touching the network. Malformed/missing keys are
    skipped (fail-open, never crashes the surface seed)."""
    out: list[dict] = []
    for inst in instances or []:
        m = _EP_KEY_RE.match(str(inst.get("endpoint_key", "")))
        if not m:
            continue
        method, path, params_s = m.groups()
        params = [p for p in params_s.split(",") if p]
        out.append({"method": method, "path": path,
                    "url": inst.get("url", ""), "params": params})
    return out


def to_endpoint(rec: dict) -> dict | None:
    url = str(rec.get("url", "") or "")
    if not url:
        return None
    parsed = urlparse(url)
    query_keys = list(parse_qs(parsed.query).keys())
    body_keys = [str(k) for k in (rec.get("body_keys") or [])]
    params = sorted(set(query_keys) | set(body_keys))
    return {"method": str(rec.get("method", "GET")), "url": url,
            "path": parsed.path or "/", "params": params,
            "resource": str(rec.get("resource", "") or ""),
            "status": int(rec.get("status", 0) or 0)}


def harvest_endpoints(records: list[dict], in_scope_fn) -> list[dict]:
    seen: set = set()
    out: list[dict] = []
    for rec in records or []:
        ep = to_endpoint(rec)
        if ep is None or not in_scope_fn(ep["url"]):
            continue
        k = endpoint_key(ep)
        if k in seen:
            continue
        seen.add(k)
        out.append(ep)
    return out


def crawl_host(host, *, in_scope_fn, driver_fn, max_depth=None, session=None) -> dict:
    """Deterministic same-origin crawl of one host: navigate the root, harvest
    network records, read in-scope <a href> routes from the snapshot, and visit
    them up to max_depth. driver_fn(action, arg) is the browser seam:
    ("navigate", url) -> None; ("records", None) -> list[record];
    ("routes", None) -> list[url]. Returns {host, endpoints, routes}."""
    depth = CRAWL_MAX_DEPTH if max_depth is None else max_depth
    root = target_url(host).rstrip("/") + "/"
    records: list[dict] = []
    routes: list[str] = []
    visited: set = set()

    frontier = [(root, 0)]
    while frontier:
        url, d = frontier.pop(0)
        if url in visited or not in_scope_fn(url):
            continue
        visited.add(url)
        driver_fn("navigate", url)
        for rec in (driver_fn("records", None) or []):
            records.append(rec)
        for link in (driver_fn("routes", None) or []):
            if link not in routes and in_scope_fn(link):
                routes.append(link)
            if d < depth and link not in visited:
                frontier.append((link, d + 1))

    return {"host": host, "endpoints": harvest_endpoints(records, in_scope_fn),
            "routes": routes, "bundles": collect_js_bundles(records, in_scope_fn),
            "records": records}


def capture_contexts(host: str, *, apex_dir, in_scope_fn, contexts: list[str],
                     driver_factory, detail_factory=None,
                     max_depth=None) -> dict:
    """Drive a per-context crawl of `host` for each named AuthContext and persist
    its object-scoped request instances (SP3 §4.2 dual-context capture).
    driver_factory(context) -> driver_fn; detail_factory(context) -> detail_fn (or
    None). The live per-context browser (own --userDataDir profile) is the injected
    factory seam. Returns {context: instances_path}. Fail-open per context."""
    out: dict = {}
    for ctx in contexts or []:
        try:
            driver_fn = driver_factory(ctx)
            detail_fn = detail_factory(ctx) if detail_factory else None
            ctx_obj = session_mod.load(apex_dir, ctx) or {}
            extra = list((ctx_obj.get("headers") or {}).keys())
            res = crawl_host(host, in_scope_fn=in_scope_fn, driver_fn=driver_fn,
                             max_depth=max_depth)
            instances = harvest_instances(res.get("records", []), in_scope_fn,
                                          captured_as=ctx, detail_fn=detail_fn,
                                          extra_strip=extra)
            out[ctx] = persist_instances(apex_dir, ctx, instances)
        except Exception as exc:  # fail-open: one bad context never sinks the rest
            print(f"capture_contexts: context {ctx!r} failed ({exc!r}); skipped")
    return out


# ── 403 JS-bundle -> leaklens bridge (SP2 §3.3) ──────────────────────────────

_JS_BUNDLE_EXT = (".js", ".map", ".mjs")


def collect_js_bundles(records: list[dict], in_scope_fn) -> list[str]:
    """In-scope JS-bundle URLs from network records: resource == script, or a
    .js/.map/.mjs path. Deduped, first-seen order. These are the live bundles the
    browser captured even on a 403 host, to feed leaklens (closes the
    secrets-blind-on-403 gap)."""
    out: list[str] = []
    for rec in records or []:
        url = str(rec.get("url", "") or "")
        if not url:
            continue
        res = (rec.get("resource") or "").lower()
        path = urlparse(url).path.lower()
        if (res == "script" or path.endswith(_JS_BUNDLE_EXT)) and in_scope_fn(url) and url not in out:
            out.append(url)
    return out


def scan_bundles_for_secrets(bundle_urls: list[str], *, body_fn, scan_fn) -> list[str]:
    """Fetch each bundle body (body_fn(url)->js text, via the browser so a 403
    host's bundles are still read), scan them with leaklens (scan_fn(bodies)->
    leaklens JSON stdout), and parse to secret lines via fingerprint._leaklens_secrets.
    Fail-open: a body/scan error yields no secrets, never raises."""
    from amaterasu.agent.fingerprint import _leaklens_secrets
    bodies: dict = {}
    for u in bundle_urls or []:
        try:
            txt = body_fn(u)
        except Exception:
            txt = ""
        if txt:
            bodies[u] = txt
    if not bodies:
        return []
    try:
        stdout = scan_fn(bodies)
    except Exception:
        return []
    seen: set = set()
    out: list[str] = []
    for line in _leaklens_secrets(stdout):
        if line not in seen:
            seen.add(line)
            out.append(line)
    return out


def merge_bundle_secrets(fp: dict, secrets: list[str]) -> dict:
    """Fold browser-bundle secret lines into fp['js']['secrets'], deduped, order
    preserved (existing first)."""
    js = fp.setdefault("js", {})
    merged = list(js.get("secrets") or [])
    for s in secrets or []:
        if s not in merged:
            merged.append(s)
    js["secrets"] = merged
    return fp


def leaklens_filescan_to_json(stdout: str, location: str = "") -> str:
    """Normalize leaklens `scan <dir>` output (noseyparker schema:
    RuleID/RuleName/Location, no per-match file provenance) into the dinosn-shape
    JSON `[{rule,url,validation}]` that fingerprint._leaklens_secrets renders. So a
    file-scan of browser-captured bundles flows through the same parser as a normal
    leaklens run. `location` labels every match (the file scan lacks provenance)."""
    try:
        data = _json.loads(stdout or "")
    except Exception:
        return "[]"
    if isinstance(data, dict):
        data = data.get("results") or data.get("matches") or []
    if not isinstance(data, list):
        return "[]"
    out = []
    for m in data:
        if not isinstance(m, dict):
            continue
        rule = m.get("RuleName") or m.get("RuleID") or m.get("rule") or "secret"
        out.append({"rule": rule, "url": location, "validation": ""})
    return _json.dumps(out)


# ── endpoint classification + surface conversion (SP2 §3.2) ──────────────────

_STATIC_EXT = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
               ".woff", ".woff2", ".ttf", ".map", ".mp4", ".webp", ".avif")
_STATE_METHODS = ("POST", "PUT", "PATCH", "DELETE")
_AUTH_TOKENS = ("login", "logout", "auth", "oauth", "sso", "saml", "token",
                "session", "password", "passwd", "reset", "mfa", "otp", "2fa")
_REDIRECT_PARAMS = ("redirect", "redirect_uri", "redirecturl", "url", "next",
                    "return", "returnurl", "callback", "continue", "dest",
                    "destination", "goto")
_REFLECT_PARAMS = ("q", "query", "search", "term", "keyword", "s", "name",
                   "message", "comment", "title", "text")


def _is_id_param(name: str) -> bool:
    n = (name or "").lower()
    return (n == "id" or n.endswith("_id") or n.endswith("id")
            or n in ("uid", "uuid", "ref", "oid", "pid", "gid", "account",
                     "order", "invoice", "file", "doc", "object", "key"))


def _is_static(ep: dict) -> bool:
    path = (ep.get("path") or "").lower()
    return (path.endswith(_STATIC_EXT)
            or (ep.get("resource") or "").lower() in ("script", "stylesheet", "image", "font", "media"))


def classify_endpoint(ep: dict) -> dict:
    """Deterministic endpoint-shape -> {vuln_class, impact_tier, rank_boost}.
    impact_tier: 1 highest (hunted first), 4 floor. rank_boost breaks ties within a
    tier (higher first). Rules only — never LLM."""
    path = (ep.get("path") or "").lower()
    method = (ep.get("method") or "GET").upper()
    params = [str(p) for p in (ep.get("params") or [])]
    state = method in _STATE_METHODS
    has_id = any(_is_id_param(p) for p in params)

    if _is_static(ep):
        return {"vuln_class": "generic", "impact_tier": 4, "rank_boost": 0}
    if any(tok in path for tok in _AUTH_TOKENS):
        return {"vuln_class": "auth-bypass", "impact_tier": 1, "rank_boost": 3}
    if any(p.lower() in _REDIRECT_PARAMS for p in params):
        return {"vuln_class": "open-redirect", "impact_tier": 2, "rank_boost": 2}
    if state and has_id:
        return {"vuln_class": "idor", "impact_tier": 1, "rank_boost": 3}
    if has_id:
        return {"vuln_class": "idor", "impact_tier": 2, "rank_boost": 2}
    if any(p.lower() in _REFLECT_PARAMS for p in params):
        return {"vuln_class": "xss", "impact_tier": 2, "rank_boost": 1}
    if state:
        return {"vuln_class": "business-logic", "impact_tier": 2, "rank_boost": 1}
    return {"vuln_class": "generic", "impact_tier": 3, "rank_boost": 0}


def endpoints_to_surface(endpoints: list[dict], host: str) -> list[dict]:
    """Convert harvested Endpoints into hunt surface items the blackboard already
    understands. One item per param (param-bearing) or one bare item. Carries the
    deterministic vuln_class + impact_tier + rank_boost so rank_surface orders the
    authenticated surface best-first."""
    out: list[dict] = []
    for ep in endpoints or []:
        cls = classify_endpoint(ep)
        params = [str(p) for p in (ep.get("params") or [])] or [""]
        for p in params:
            out.append({
                "url": ep.get("url", ""), "host": host, "param": p,
                "vuln_class": cls["vuln_class"], "impact_tier": cls["impact_tier"],
                "rank_boost": cls["rank_boost"], "method": ep.get("method", "GET"),
                "resource": ep.get("resource", ""), "case": "authed-endpoint",
                "source": "crawl"})
    return out


# ── bounded LLM flow-walk (SP2 §3.4) — the one judgment step ──────────────────

_CLICKABLE_ROLES = ("link", "button", "menuitem", "tab")
_SNAP_LINE = re.compile(r'uid=(\S+)\s+(\w+)\s+"([^"]*)"(?:.*?url="([^"]*)")?')
_DESTRUCTIVE = ("delete", "remove", "pay", "purchase", "buy", "confirm", "logout",
                "log out", "sign out", "deactivate", "cancel", "unsubscribe",
                "transfer", "close account", "send money")
_UID_RE = re.compile(r'[0-9]+_[0-9]+')

_FLOW_WALK_PROMPT = (
    "You are mapping an authenticated web app's surface. Below are clickable "
    "controls (uid role \"label\"). Pick ONLY the ones that navigate DEEPER into "
    "the authenticated app (account, profile, settings, dashboard, panel, billing "
    "views) to reveal more API endpoints. Do NOT pick destructive or "
    "state-changing actions. Reply with ONLY a JSON array of uids, at most {n}.\n\n{listing}")


def parse_snapshot_controls(snapshot_text: str) -> list[dict]:
    """Clickable controls {uid, role, label, url} from a take_snapshot tree. Only
    link/button/menuitem/tab roles (text/headings excluded)."""
    out: list[dict] = []
    for line in (snapshot_text or "").splitlines():
        m = _SNAP_LINE.search(line)
        if not m:
            continue
        uid, role, label, url = m.group(1), m.group(2).lower(), m.group(3), m.group(4) or ""
        if role in _CLICKABLE_ROLES:
            out.append({"uid": uid, "role": role, "label": label, "url": url})
    return out


def is_destructive(label: str) -> bool:
    low = (label or "").lower()
    return any(tok in low for tok in _DESTRUCTIVE)


def _extract_uids(raw: str) -> list[str]:
    raw = (raw or "").strip()
    try:
        data = _json.loads(raw)
        if isinstance(data, list):
            return [str(x) for x in data]
    except Exception:
        pass
    return _UID_RE.findall(raw)


def plan_clicks(controls: list[dict], *, provider, max_clicks: int = FLOW_WALK_MAX_CLICKS,
                model: str = "") -> list[str]:
    """Ask the LLM which controls to click to reach the authenticated surface.
    Destructive controls are removed before the LLM sees them; the returned uids
    are filtered to known non-destructive controls and capped. Fail-open: any
    provider error -> []."""
    safe = [c for c in controls if not is_destructive(c.get("label", ""))]
    if not safe:
        return []
    listing = "\n".join(f'{c["uid"]} {c["role"]} "{c["label"]}"' for c in safe)
    prompt = _FLOW_WALK_PROMPT.format(n=max_clicks, listing=listing)
    try:
        raw = provider.complete(prompt, model=model, max_turns=1,
                                timeout=DS_API_TIMEOUT, tools_on=False)
    except Exception:
        return []
    valid = {c["uid"] for c in safe}
    out: list[str] = []
    for u in _extract_uids(raw):
        if u in valid and u not in out:
            out.append(u)
    return out[:max_clicks]


def flow_walk(host, *, driver_fn, provider, in_scope_fn, max_clicks=None, model="") -> list[dict]:
    """LLM-guided nav over the SP1 browser: snapshot the page, let the LLM pick a
    bounded set of non-destructive, in-scope controls to click, execute them
    deterministically, and harvest the endpoints each click surfaces. Fail-open:
    no controls / provider error / empty plan -> []. driver_fn actions:
    ("snapshot", None)->text; ("click", uid)->None; ("records", None)->list."""
    cap = FLOW_WALK_MAX_CLICKS if max_clicks is None else max_clicks
    try:
        snap = driver_fn("snapshot", None) or ""
    except Exception:
        return []
    controls = parse_snapshot_controls(snap)
    # scope-gate link targets (a control with a url must be in scope; buttons have none)
    controls = [c for c in controls if not c.get("url") or in_scope_fn(c["url"])]
    if not controls:
        return []
    uids = plan_clicks(controls, provider=provider, max_clicks=cap, model=model)
    records: list[dict] = []
    for uid in uids:
        try:
            driver_fn("click", uid)
            for rec in (driver_fn("records", None) or []):
                records.append(rec)
        except Exception:
            continue
    return harvest_endpoints(records, in_scope_fn)


# ── live browser drive (mcp SDK -> chrome-devtools-mcp) ───────────────────────

class LiveBrowser:
    """A persistent chrome-devtools-mcp session on a background event loop, so the
    SYNC crawl driver can issue many tool calls against ONE browser (navigate,
    snapshot, click, network reads). Context manager; opens the browser on enter,
    tears it down on exit. Integration path — not unit-tested."""

    def __init__(self, argv, *, call_timeout=None):  # pragma: no cover - integration
        self._argv = argv
        self._timeout = call_timeout or CRAWL_TIMEOUT_S
        self._loop = None
        self._thread = None
        self._session = None
        self._ready = None
        self._stop = None
        self._err = None

    def __enter__(self):  # pragma: no cover - integration
        import asyncio
        import threading
        self._loop = asyncio.new_event_loop()
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        if not self._ready.wait(120) or self._session is None:
            raise RuntimeError(f"chrome-devtools-mcp did not start: {self._err}")
        return self

    def _run(self):  # pragma: no cover - integration
        import asyncio
        asyncio.set_event_loop(self._loop)
        try:
            self._loop.run_until_complete(self._serve())
        except Exception as exc:
            self._err = repr(exc)
            self._ready.set()

    async def _serve(self):  # pragma: no cover - integration
        import asyncio
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
        params = StdioServerParameters(command=self._argv[0], args=self._argv[1:], env=None)
        self._stop = asyncio.Event()
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                self._session = session
                self._ready.set()
                await self._stop.wait()

    def call(self, name, args):  # pragma: no cover - integration
        import asyncio
        fut = asyncio.run_coroutine_threadsafe(self._session.call_tool(name, args), self._loop)
        res = fut.result(timeout=self._timeout)
        return "\n".join(getattr(c, "text", "") for c in (res.content or []))

    def __exit__(self, *exc):  # pragma: no cover - integration
        try:
            if self._stop is not None:
                self._loop.call_soon_threadsafe(self._stop.set)
            if self._thread is not None:
                self._thread.join(timeout=15)
        finally:
            try:
                self._loop.close()
            except Exception:
                pass
        return False


def live_bundle_body_fn(live):
    """body_fn(url) -> JS source, read from the live browser: find the request for
    url, dump its response body to a host temp file (responseFilePath avoids
    inline truncation of big bundles), read it. Falls back to the inline
    `### Response Body` section. Integration — `live` is a LiveBrowser."""
    from amaterasu.agent import browser as B

    def body_fn(url):  # pragma: no cover - integration
        import tempfile
        txt = live.call("list_network_requests", {"pageSize": CRAWL_PER_PAGE_REQUESTS})
        reqid = next((r["reqid"] for r in B.parse_network_rows(txt) if r["url"] == url), None)
        if reqid is None:
            return ""
        with tempfile.NamedTemporaryFile(suffix=".js", delete=False) as fh:
            out = fh.name
        try:
            live.call("get_network_request", {"reqid": reqid, "responseFilePath": out})
            body = Path(out).read_text(encoding="utf-8", errors="replace")
            if body.strip():
                return body
        except Exception:
            pass
        finally:
            try:
                Path(out).unlink()
            except Exception:
                pass
        return B.parse_response_body(live.call("get_network_request", {"reqid": reqid}))

    return body_fn


def _pick_debug_port() -> int:  # pragma: no cover - integration
    """Bind loopback:0 to get an OS-assigned free port, then release it so Chrome
    can bind it. There is an inherent (tiny) TOCTOU window; _wait_for_cdp below is
    what actually confirms Chrome came up on it."""
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _wait_for_cdp(port: int, timeout: float = 20) -> bool:  # pragma: no cover - integration
    """Poll Chrome's CDP HTTP endpoint until it answers or timeout. Closes the
    race between spawning Chrome and agent-browser attaching over --cdp."""
    import time
    import urllib.request
    deadline = time.monotonic() + timeout
    url = f"http://127.0.0.1:{port}/json/version"
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1) as resp:  # noqa: S310
                if resp.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(0.25)
    return False


def _spawn_our_chrome(apex, apex_dir, in_patterns, *, port, headless,
                      context=None):  # pragma: no cover - integration
    """Launch OUR leak-hardened native Chrome (chrome_launch_argv: egress proxy +
    WebRTC-off + per-apex persistent profile) so agent-browser can attach over
    --cdp. agent-browser only attaches; it never launches its own browser here."""
    import subprocess

    from amaterasu.agent import browser as B
    argv = B.chrome_launch_argv(apex, apex_dir, in_patterns, headless=headless,
                                remote_debug_port=port, context=context)
    proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if not _wait_for_cdp(port):
        proc.terminate()
        raise RuntimeError("our Chrome did not open CDP port")
    return proc


def ab_live_bundle_body_fn(session):  # pragma: no cover - integration
    """body_fn(url) -> JS source via agent-browser: find the request for url, read
    its response body from `agent_browser_network_request {requestId}`."""
    from amaterasu.agent import browser as B

    def body_fn(url):
        txt = session.call("agent_browser_network_requests", {})
        reqid = next((r["reqid"] for r in B.parse_ab_network_rows(txt) if r["url"] == url), None)
        if not reqid:
            return ""
        detail = session.call("agent_browser_network_request", {"requestId": reqid})
        return B.parse_ab_response_body(detail)

    return body_fn


def _docker_leaklens_scan(host_dir: Path, container: str) -> str:  # pragma: no cover - integration
    """Copy a dir of browser-captured bundles into the arsenal container and run
    leaklens over it (leaklens scan accepts a local directory). Returns raw JSON."""
    import subprocess
    dest = "/tmp/crawl-bundles"
    subprocess.run(["docker", "exec", container, "rm", "-rf", dest],
                   capture_output=True, timeout=30)
    subprocess.run(["docker", "cp", str(host_dir), f"{container}:{dest}"],
                   capture_output=True, timeout=60, check=True)
    proc = subprocess.run(
        ["docker", "exec", container, "leaklens", "scan", dest,
         "--format", "json", "--no-update-check"],
        capture_output=True, timeout=CRAWL_TIMEOUT_S, text=True)
    return proc.stdout


def leaklens_scan_fn(apex_dir, *, host: str = "", container: str = "amaterasu-arsenal",
                     exec_fn=None):
    """Build a scan_fn(bodies) for scan_bundles_for_secrets: write the browser-
    captured bundle bodies to files under apex_dir/.crawl-bundles, run leaklens over
    that dir (exec_fn, default docker exec into the arsenal container), and normalize
    the file-scan output into the dinosn JSON _leaklens_secrets renders. This is what
    lets a 403 apex — whose JS leaklens itself cannot fetch — still be swept."""
    import hashlib

    exec_fn = exec_fn or _docker_leaklens_scan

    def scan(bodies: dict) -> str:
        bdir = Path(apex_dir) / ".crawl-bundles"
        bdir.mkdir(parents=True, exist_ok=True)
        for old in bdir.glob("*.js"):
            try:
                old.unlink()
            except Exception:
                pass
        for url, text in (bodies or {}).items():
            name = hashlib.sha1(url.encode("utf-8")).hexdigest()[:16] + ".js"
            (bdir / name).write_text(text, encoding="utf-8")
        stdout = exec_fn(bdir, container)
        return leaklens_filescan_to_json(stdout, f"browser bundle ({host or apex_dir})")

    return scan


def live_driver(live, in_scope_fn):
    """Map crawl driver actions to chrome-devtools-mcp tool calls on a LiveBrowser.
    `live` needs a `.call(tool, args) -> text` method (LiveBrowser or a fake)."""
    from amaterasu.agent import browser as B

    def driver(action, arg=None):
        if action == "navigate":
            live.call("navigate_page", {"url": arg})
            return None
        if action == "records":
            txt = live.call("list_network_requests", {"pageSize": CRAWL_PER_PAGE_REQUESTS})
            return [{"method": r["method"], "url": r["url"], "status": r["status"],
                     "resource": ""} for r in B.parse_network_rows(txt)]
        if action == "routes":
            snap = live.call("take_snapshot", {})
            return [c["url"] for c in parse_snapshot_controls(snap)
                    if c["role"] == "link" and c.get("url") and in_scope_fn(c["url"])]
        if action == "snapshot":
            return live.call("take_snapshot", {})
        if action == "click":
            live.call("click", {"uid": arg})
            return None
        return None

    return driver


def ab_live_driver(session, in_scope_fn):
    """Crawl driver over an AgentBrowserSession-like `.call(name,args)->text`.
    Same action contract as live_driver; agent-browser tool names, @ref (D2),
    and includeUrls snapshots for route discovery."""
    from amaterasu.agent import browser as B

    def driver(action, arg=None):
        if action == "navigate":
            session.call("agent_browser_open", {"url": arg})
            return None
        if action == "records":
            txt = session.call("agent_browser_network_requests", {})
            return [{"method": r["method"], "url": r["url"], "status": r["status"],
                     "resource": ""} for r in B.parse_ab_network_rows(txt)]
        if action == "routes":
            snap = session.call("agent_browser_snapshot", {"includeUrls": True})
            return [c["url"] for c in B.parse_ab_snapshot_links(snap)
                    if c.get("url") and in_scope_fn(c["url"])]
        if action == "snapshot":
            return session.call("agent_browser_snapshot", {})
        if action == "click":
            session.call("agent_browser_click", {"selector": arg})
            return None
        return None

    return driver


def _run_crawl_body(host, *, driver_fn, session, provider, flow, max_depth, in_scope_fn,
                    sweep_secrets, apex_dir, body_fn):  # pragma: no cover - integration
    """Shared crawl body (crawl_host + optional flow-walk + optional secrets sweep)
    used by BOTH the chrome-devtools and agent-browser paths of crawl_live, so the
    two drivers don't duplicate this block verbatim."""
    result = crawl_host(host, in_scope_fn=in_scope_fn, driver_fn=driver_fn,
                        max_depth=max_depth, session=session)
    if flow and provider is not None:
        seen = {endpoint_key(e) for e in result["endpoints"]}
        for e in flow_walk(host, driver_fn=driver_fn, provider=provider,
                           in_scope_fn=in_scope_fn):
            if endpoint_key(e) not in seen:
                seen.add(endpoint_key(e))
                result["endpoints"].append(e)
    result["secrets"] = []
    if sweep_secrets and result.get("bundles"):
        scan_fn = leaklens_scan_fn(apex_dir, host=host)
        result["secrets"] = scan_bundles_for_secrets(
            result["bundles"], body_fn=body_fn, scan_fn=scan_fn)
    return result


def crawl_live(host, *, apex, apex_dir, in_patterns, in_scope_fn, session=None,
               provider=None, flow=False, max_depth=None, sweep_secrets=False,
               driver="agent-browser"):  # pragma: no cover - integration
    """End-to-end live crawl of one host: launch the SP1 browser (egress-proxied,
    persistent per-apex profile => authenticated if the operator logged in via
    assisted capture), deterministically crawl + harvest, then optionally run the
    bounded LLM flow-walk. With sweep_secrets, feed the browser-captured JS bundles
    through leaklens (closes the 403 secrets gap). Returns {host, endpoints, routes,
    bundles, secrets}. Auth rides the persistent profile (neither backend has a
    per-request cookie tool).

    `driver` selects the browser backend: "agent-browser" (default) spawns OUR
    leak-hardened native Chrome (chrome_launch_argv) and attaches agent-browser to
    it over --cdp; "chrome-devtools" keeps the original chrome-devtools-mcp path
    (LiveBrowser/live_driver) as a fallback."""
    from amaterasu.agent import browser as B

    if driver == "chrome-devtools":
        argv = B.launch_argv(apex, apex_dir, in_patterns, headless=True)
        with LiveBrowser(argv) as live:
            return _run_crawl_body(
                host, driver_fn=live_driver(live, in_scope_fn), session=session,
                provider=provider, flow=flow, max_depth=max_depth,
                in_scope_fn=in_scope_fn, sweep_secrets=sweep_secrets,
                apex_dir=apex_dir, body_fn=live_bundle_body_fn(live))

    from amaterasu.agent.agent_browser import AgentBrowserSession
    port = _pick_debug_port()
    chrome_proc = _spawn_our_chrome(apex, apex_dir, in_patterns, port=port, headless=True)
    try:
        with AgentBrowserSession(port) as ab_session:
            return _run_crawl_body(
                host, driver_fn=ab_live_driver(ab_session, in_scope_fn), session=session,
                provider=provider, flow=flow, max_depth=max_depth,
                in_scope_fn=in_scope_fn, sweep_secrets=sweep_secrets,
                apex_dir=apex_dir, body_fn=ab_live_bundle_body_fn(ab_session))
    finally:
        chrome_proc.terminate()
        try:
            chrome_proc.wait(timeout=10)
        except Exception:
            chrome_proc.kill()


def live_capture_factory(apex, apex_dir, in_patterns, in_scope_fn,
                         driver="agent-browser", _spawn=None):  # pragma: no cover - integration on default path
    """driver_factory(context) -> a live crawl driver bound to that context's OWN
    persistent Chrome profile (auth rides the profile). Memoized per context so the
    probe, capture, and sweep share ONE browser per identity. factory.backend(context)
    exposes that context's BrowserBackend for the in-page-fetch transport. Call
    factory.close_all() when done. `_spawn(context)->(driver_fn, backend)` is the
    injected seam (default = real chrome/agent-browser spawn)."""
    from amaterasu.agent import browser as B
    from amaterasu.agent.browser_backend import AgentBrowserBackend, CDPBackend
    browsers, ab_sessions, chrome_procs = [], [], []
    cache: dict = {}   # context -> (driver_fn, backend)

    def _real_spawn(context):
        if driver == "chrome-devtools":
            argv = B.launch_argv(apex, apex_dir, in_patterns, headless=True, context=context)
            live = LiveBrowser(argv); live.__enter__(); browsers.append(live)
            return live_driver(live, in_scope_fn), CDPBackend(live)
        from amaterasu.agent.agent_browser import AgentBrowserSession
        port = _pick_debug_port()
        proc = _spawn_our_chrome(apex, apex_dir, in_patterns, port=port, headless=True, context=context)
        chrome_procs.append(proc)
        ab = AgentBrowserSession(port); ab.__enter__(); ab_sessions.append(ab)
        return ab_live_driver(ab, in_scope_fn), AgentBrowserBackend(ab)

    spawn = _spawn or _real_spawn

    def _ensure(context):
        if context not in cache:
            cache[context] = spawn(context)
        return cache[context]

    def factory(context):
        return _ensure(context)[0]

    def backend(context):
        return _ensure(context)[1]

    def close_all():
        for b in browsers:
            try: b.__exit__(None, None, None)
            except Exception: pass
        for s in ab_sessions:
            try: s.__exit__(None, None, None)
            except Exception: pass
        for p in chrome_procs:
            try: p.terminate(); p.wait(timeout=10)
            except Exception:
                try: p.kill()
                except Exception: pass
    factory.backend = backend
    factory.close_all = close_all
    return factory
