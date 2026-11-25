"""Deterministic reflected-XSS oracle — ground truth, not an LLM self-report.

The hunt agent is told it can drive dalfox/xsstrike via MCP, but a hunt that
never calls them (or hits a degraded arsenal container) leaves XSS candidates
resting on nothing but the model's own claim that its payload "reflected
unescaped". impact_validation.py gives authz candidates a deterministic
replay; this gives XSS candidates the equivalent: fire ONE benign marker at
the declared injection point and check the literal response body for it,
unescaped. Same technique dalfox/xsstrike run internally, just in-process so
validate's evidence never depends on the hunter remembering to invoke a tool.
Fully deterministic, fail-safe (never raises), non-destructive (no <script>,
no event handler, pure string-presence check), egress-only transport via the
existing replay.replay seam (scope + host-header gates apply as usual)."""
from __future__ import annotations

import re
import secrets
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from amaterasu.agent import replay as replay_mod

_XSS_PHRASES = ("xss", "cross-site-scripting", "cross site scripting")
_PATH_PLACEHOLDER = re.compile(r"\{([^{}]+)\}")
# HTML elements whose content is raw/escapable text — a `<` inside them does NOT
# start a tag, so a reflected `"><xss-..>` there is inert, not executable.
_RAWTEXT_OPEN = re.compile(r"<(textarea|title|script|style|xmp|noscript)\b[^>]*>", re.I)


def _executable_context(body: str, idx: int) -> bool:
    """Would a `"><xss-..>` reflected at `idx` actually parse as a tag? False when it
    sits inside an HTML comment or a rawtext/escapable-rawtext element still open at
    that point (textarea/title/script/style/xmp/noscript) — the marker round-trips
    unescaped but is not executable, so the gate must not claim a PoC."""
    pre = body[:idx]
    # An HTML comment is closed by either `-->` or `--!>` (both are valid per the
    # HTML5 parser) — treat the nearest of the two as the close, so a `--!>`
    # breakout that closes the comment is correctly read as executable.
    if pre.rfind("<!--") > max(pre.rfind("-->"), pre.rfind("--!>")):
        return False
    for m in _RAWTEXT_OPEN.finditer(pre):
        tag = m.group(1).lower()
        if not re.search(r"</" + tag + r"\s*>", pre[m.end():], re.I):
            return False   # an un-closed rawtext element encloses the marker
    return True


def _is_xss(vuln_class) -> bool:
    from amaterasu.agent.vuln_catalog import normalize_vuln_class
    t = normalize_vuln_class(str(vuln_class or "").strip().lower())
    return any(p in t for p in _XSS_PHRASES)


def skip_reason(cand: dict, *, send_fn) -> str | None:
    """Why xss_check will not run for this candidate, or None if it will.
    Attributable, same reasoning as impact_validation.skip_reason — a silent
    skip reads the same whether no XSS candidate ever arrived or injection-point
    extraction is broken, which is exactly how that module stayed dark before.

    Checks the SAME fragment-less URL `xss_check` actually probes (a server
    never sees a fragment, so a candidate whose only injection point lives in
    the fragment must read as `no_injection_point` here too — otherwise this
    would claim "will run" for a candidate `xss_check` then silently skips,
    which is exactly the attribution gap this function exists to avoid)."""
    if send_fn is None:
        return "no_transport"
    if not _is_xss(cand.get("vuln_class")):
        return "not_xss"
    url = str(cand.get("url") or cand.get("endpoint") or "").strip()
    if not url:
        return "no_url"
    parts = urlsplit(url)
    server_url = urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))
    if _injection_point(server_url, cand.get("param")) is None:
        return "no_injection_point"
    return None


def _injection_point(url: str, param) -> tuple[str, str] | None:
    """Where to inject the marker: ("path", name) for an unresolved
    `{name}` template segment still in the URL's path; ("query", key) for a
    REAL query param; ("fragment_query", key) for a param that lives inside
    a hash-router's fragment (`#/search?q=...`) instead.

    A hunt lead's URL is often still templated (e.g. a listed route
    `/products/{id}/reviews` the hunter never substituted a real id into) —
    that is a real, reachable injection point, not a dead end, so it is
    tried before falling back to query. Preference order: declared `param`
    matching a path placeholder > declared `param` already a REAL query key
    > declared `param` only reachable via a route-shaped fragment (a
    hash-router SPA reads ONLY `location.hash`, never `location.search`, so
    a param not present in the real query but on a URL carrying a non-empty
    fragment is a fragment-query candidate, not a dead query guess) >
    declared `param` as a plain query key (no fragment at all, or a fragment
    that isn't route-shaped) > the sole path placeholder (unambiguous) > the
    URL's first real query param > the URL's first fragment-embedded query
    param. None when nothing above applies — a bare path with no param and
    no template segment, nothing to probe without guessing.

    Non-fragment candidates are byte-identical to the pre-fragment-aware
    behavior (the server-body `xss_check` relies on this — servers never see
    a fragment, so this path never fires for it in practice)."""
    parts = urlsplit(url)
    path_placeholders = _PATH_PLACEHOLDER.findall(parts.path)
    p = str(param or "").strip()
    frag = parts.fragment or ""
    if p and p in path_placeholders:
        return ("path", p)
    if p:
        real_keys = {k for k, _ in parse_qsl(parts.query, keep_blank_values=True)}
        if p not in real_keys and frag:
            return ("fragment_query", p)
        return ("query", p)
    if len(path_placeholders) == 1:
        return ("path", path_placeholders[0])
    q = parse_qsl(parts.query, keep_blank_values=True)
    if q:
        return ("query", q[0][0])
    if frag:
        fq = parse_qsl(frag.split("?", 1)[1] if "?" in frag else "", keep_blank_values=True)
        if fq:
            return ("fragment_query", fq[0][0])
    return None


def _probe_url(url: str, kind: str, key: str, marker: str) -> str:
    parts = urlsplit(url)
    if kind == "path":
        new_path = parts.path.replace("{" + key + "}", quote(marker, safe=""))
        return urlunsplit((parts.scheme, parts.netloc, new_path, parts.query, parts.fragment))
    if kind == "fragment_query":
        # A hash-router SPA reads ONLY the fragment, never the real query —
        # inject `key=marker` into the FRAGMENT's own query component and
        # leave the real query (`parts.query`) untouched.
        frag = parts.fragment or ""
        frag_path, _, frag_q = frag.partition("?")
        fq = parse_qsl(frag_q, keep_blank_values=True)
        replaced = False
        new_fq = []
        for k, v in fq:
            if k == key and not replaced:
                new_fq.append((k, marker))
                replaced = True
            else:
                new_fq.append((k, v))
        if not replaced:
            new_fq.append((key, marker))
        new_fragment = frag_path + ("?" + urlencode(new_fq) if new_fq else "")
        return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, new_fragment))
    q = parse_qsl(parts.query, keep_blank_values=True)
    replaced = False
    new_q = []
    for k, v in q:
        if k == key and not replaced:
            new_q.append((k, marker))
            replaced = True
        else:
            new_q.append((k, v))
    if not replaced:
        new_q.append((key, marker))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(new_q), parts.fragment))


def _marker_battery(marker: str) -> list[dict]:
    """Ordered, benign reflection markers (filter-bypass escalation).

    One fixed `"><xss-..>` only confirms the ONE context it breaks out of and
    dies to any filter that touches the double-quote or the `<xss-` token. This
    battery varies the BREAKOUT PREFIX across the common reflection contexts so
    a reflection a basic filter mangles in one shape still round-trips in
    another — every entry still ends in the same inert custom-element marker
    `<xss-{marker}>` (NON-executing; this oracle demonstrates an injection
    POINT via unescaped reflection-in-executable-context, never real script
    execution — the DOM oracle owns execution). All are non-destructive
    string-presence probes. The caller fires them in order and stops at the
    first that reflects unescaped in an executable context."""
    tag = f"<xss-{marker}>"
    return [
        # double-quote attribute break (baseline — byte-identical to the old probe)
        {"label": "attr-dq", "payload": f'">{tag}'},
        # single-quote attribute break (attr value delimited by ')
        {"label": "attr-sq", "payload": f"'>{tag}"},
        # bare text/html context (reflection sits between tags, no attr to escape)
        {"label": "text", "payload": tag},
        # break OUT of a rawtext element that would otherwise make the marker inert
        {"label": "rawtext-textarea", "payload": f"</textarea>{tag}"},
        {"label": "rawtext-title", "payload": f"</title>{tag}"},
        # break out of an HTML comment the reflection lands inside
        {"label": "comment", "payload": f"--!>{tag}"},
    ]


def xss_check(cand: dict, *, scope_gate, send_fn) -> dict | None:
    """Fire a benign marker BATTERY and report whether any reflects unescaped.

    Returns None when the check could not run (skip, out-of-scope, refused,
    any error) — fall back to pure-LLM validate rather than injecting a
    misleading signal. Otherwise a compact verdict dict: {"ran": True,
    "reflected": bool, "escaped": bool, "marker": str, "probe_url": str, ...}.
    `reflected=True` is strong evidence (the exact unescaped marker round-
    tripped); `escaped=True` means the app HTML-encoded it (not vulnerable to
    this simple case); neither means the marker never came back at all.

    Fires an ordered battery of context-varied breakout markers (filter-bypass
    escalation) and stops at the first that reflects unescaped in an executable
    context; `payload_label`/`attempts` name the winner and how many it took.
    If none reaches an executable context, reports the LAST attempt's verdict
    (reflected/escaped) so the escaped/non-reflected signal is still surfaced."""
    try:
        if not _is_xss(cand.get("vuln_class")):
            return None
        url = str(cand.get("url") or cand.get("endpoint") or "").strip()
        if not url:
            return None
        # A server NEVER sees a URL fragment (the browser strips it before
        # the request leaves) — operate on the fragment-less URL so
        # `_injection_point` can never pick the "fragment_query" kind here.
        # That kind only makes sense for `xss_dom_oracle.xss_dom_check`,
        # which drives a real browser (the browser DOES see the fragment)
        # and passes the full URL. Without this fence, a candidate URL that
        # happens to carry a `#fragment` (e.g. a route reused from the
        # xss_surface DOM lane) would inject the marker into a fragment the
        # server never receives — a silent false negative here, never a
        # scope/FP issue, but worth fencing structurally rather than by luck.
        _parts = urlsplit(url)
        server_url = urlunsplit((_parts.scheme, _parts.netloc, _parts.path, _parts.query, ""))
        point = _injection_point(server_url, cand.get("param"))
        if point is None:
            return None
        kind, key = point
        marker = "ama" + secrets.token_hex(4)
        marker_tag = f"<xss-{marker}>"   # the inert element whose context we judge
        last: dict | None = None
        attempts = 0
        for entry in _marker_battery(marker):
            payload = entry["payload"]
            probe_url = _probe_url(server_url, kind, key, payload)
            instance = {"method": "GET", "url": probe_url, "headers": {}, "body": None}
            rec = replay_mod.replay(instance, identity=None, scope_gate=scope_gate,
                                    send_fn=send_fn)
            if rec.get("refused") or "body" not in rec:
                # transport refused/dead — never a confirmation; if the very first
                # marker can't even be sent, there is nothing to report.
                return last if attempts else None
            attempts += 1
            body = str(rec.get("body", ""))
            reflected = payload in body
            escaped = (not reflected) and (marker in body)
            # Context matters: a `"><xss-..>` that round-trips into a text/html body is a
            # demonstrable injection point; the same string echoed into a JSON/text API
            # response is inert (no browser parses it as markup), so html_context guards
            # the validate gate against over-claiming reflected XSS on a non-HTML sink.
            ctype = ""
            for k, v in (rec.get("headers") or {}).items():
                if str(k).lower() == "content-type":
                    ctype = str(v or "")
                    break
            html_context = "text/html" in ctype.lower()
            # Judge executability at the INERT MARKER TAG, not the whole payload:
            # a breakout prefix (e.g. `</textarea>`) exists precisely to close the
            # enclosing context, so what matters is where the `<xss-..>` that
            # follows it lands. Indexing the payload start would wrongly read the
            # marker as still inside the context the prefix just closed.
            executable_context = bool(
                reflected and html_context and _executable_context(body, body.find(marker_tag)))
            verdict = {"ran": True, "reflected": reflected, "escaped": escaped,
                       "marker": marker, "probe_url": probe_url,
                       "content_type": ctype, "html_context": html_context,
                       "executable_context": executable_context,
                       "payload_label": entry["label"], "attempts": attempts}
            last = verdict
            # Stop at the first marker that reaches an executable context — the
            # strongest confirmation. Otherwise keep escalating breakout shapes.
            if executable_context:
                return verdict
        return last
    except Exception:
        return None
