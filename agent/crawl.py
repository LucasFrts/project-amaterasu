"""SP2 deep-crawl harvest core: drive the SP1 authenticated browser, read its
network panel, and normalize the real in-scope endpoints the app calls into
deduped, path-templated Endpoint records + a route map. Deterministic + offline-
testable; the live browser-drive is an injected seam. Param NAMES only — values
are never stored (secret hygiene)."""
from __future__ import annotations

import json as _json
import re
from urllib.parse import parse_qs, urlparse

from amaterasu.agent.config import (CRAWL_MAX_DEPTH, CRAWL_PER_PAGE_REQUESTS,
                                    CRAWL_TIMEOUT_S, DS_API_TIMEOUT,
                                    FLOW_WALK_MAX_CLICKS)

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
    root = "https://" + host + "/"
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
            "routes": routes}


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


def crawl_live(host, *, apex, apex_dir, in_patterns, in_scope_fn, session=None,
               provider=None, flow=False, max_depth=None):  # pragma: no cover - integration
    """End-to-end live crawl of one host: launch the SP1 browser (egress-proxied,
    persistent per-apex profile => authenticated if the operator logged in via
    assisted capture), deterministically crawl + harvest, then optionally run the
    bounded LLM flow-walk. Returns {host, endpoints, routes}. Auth rides the
    persistent profile (chrome-devtools-mcp has no per-request cookie tool)."""
    from amaterasu.agent import browser as B
    argv = B.launch_argv(apex, apex_dir, in_patterns, headless=True)
    with LiveBrowser(argv) as live:
        driver = live_driver(live, in_scope_fn)
        result = crawl_host(host, in_scope_fn=in_scope_fn, driver_fn=driver,
                            max_depth=max_depth, session=session)
        if flow and provider is not None:
            seen = {endpoint_key(e) for e in result["endpoints"]}
            for e in flow_walk(host, driver_fn=driver, provider=provider,
                               in_scope_fn=in_scope_fn):
                if endpoint_key(e) not in seen:
                    seen.add(endpoint_key(e))
                    result["endpoints"].append(e)
        return result
