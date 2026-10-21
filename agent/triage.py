"""Triage stage: deterministic tech signals + a fast analyst agent -> suspected classes."""
from __future__ import annotations

from amaterasu.agent.browser_backend import get_browser_backend
from amaterasu.agent.config import DEFAULT_MODEL, TRIAGE_MAX_TURNS, TRIAGE_BATCH_MAX_TURNS
from amaterasu.agent.dispatch import run_agent
from amaterasu.agent.lightpanda_probe import endpoint_liveness_batch
from amaterasu.agent.personas import tech_signals
from amaterasu.agent.sector import detect_sector, SECTOR_MIN_CONFIDENCE

JS_HEAVY_ROUTE_CAP = 8


def deterministic_signals(fp: dict) -> list[dict]:
    """Stage 2a — rule-based class hypotheses from the fingerprint."""
    return tech_signals(fp)


def _js_heavy_route_signal(fp: dict, *, backend_factory=get_browser_backend,
                           cap: int = JS_HEAVY_ROUTE_CAP) -> list[dict]:
    """Stage 2a addendum — a weak 'js-heavy-route' advisory hint.

    fingerprint.collect() already paid for the one browser round-trip that
    decides a host is a client-rendered SPA (server.is_spa); a confirmed SPA
    whose katana/gau candidate endpoints all come back 200 with a near-
    identical body is exactly the "ambiguous, same-status/same-body cluster"
    this probe exists for — no separate per-URL status/length fetch needed,
    the SPA flag already is that signal. With fewer than 2 candidate
    endpoints there's nothing to disambiguate, so skip. Advisory only
    (confidence 0.3): never a vuln class on its own, just a readable hint for
    the hunter that SOME of these routes render distinct content via JS.
    Never raises — any probe failure yields no signal, same fail-safe
    contract as the probe itself."""
    server = fp.get("server", {}) or {}
    if not server.get("is_spa"):
        return []
    urls = [u for u in (fp.get("js", {}) or {}).get("endpoints", []) if u][:cap]
    if len(urls) < 2:
        return []
    try:
        results = endpoint_liveness_batch(urls, backend_factory=backend_factory, cap=cap)
    except Exception:
        return []
    rendered = [r for r in results if r.get("js_rendered")]
    if not rendered:
        return []
    evidence = "; ".join(f'{r["url"]} -> "{r["rendered_title"]}"' for r in rendered[:3])
    return [{
        "vuln_class": "js-heavy-route",
        "signal": f"{len(rendered)}/{len(results)} candidate routes render distinct JS content",
        "confidence": 0.3,
        "evidence": evidence,
    }]


def _app_identity_line(fp: dict) -> str:
    """Anchor the analyst on the ACTUAL product from the page title + detected tech.
    Without this the model guesses the app from generic libs and chases the wrong
    product's CVEs (Juice Shop -> hallucinated 'Grafana' -> 0 findings). Empty when
    no title was captured."""
    server = fp.get("server", {}) or {}
    title = str(server.get("title", "") or "").strip()
    if not title:
        return ""
    tech = ", ".join(str(t) for t in (server.get("tech") or [])) or "n/a"
    return (
        f'IDENTIFIED APP (page title): "{title}" — tech: {tech}. '
        "Identify the actual product/framework from THIS title+tech and target its "
        "known vulnerability classes. Do NOT infer a different product from generic "
        "libraries alone."
    )


def _vuln_classes(raw) -> list[str]:
    """Normalize an entry's vuln_class into a list of usable class names.

    The triage agent sometimes answers with a LIST ("vuln_class": ["sqli","idor"])
    instead of a string. Fan those out into one entry per class rather than letting
    an unhashable value reach the dict key and kill the run.
    """
    if isinstance(raw, str):
        vc = raw.strip()
        return [vc] if vc else []
    if isinstance(raw, (list, tuple, set)):
        out = []
        for item in raw:
            for vc in _vuln_classes(item):
                if vc not in out:
                    out.append(vc)
        return out
    return []


def merge_suspected(det: list[dict], agent: list[dict]) -> list[dict]:
    """Union by vuln_class; keep the higher-confidence entry; sort desc."""
    by_class: dict[str, dict] = {}
    for s in list(det) + list(agent):
        if not isinstance(s, dict):
            continue
        for vc in _vuln_classes(s.get("vuln_class")):
            cur = by_class.get(vc)
            if cur is None or s.get("confidence", 0) > cur.get("confidence", 0):
                by_class[vc] = {"vuln_class": vc, "signal": s.get("signal", ""),
                                "confidence": round(float(s.get("confidence", 0) or 0), 2),
                                "evidence": s.get("evidence", "")}
    return sorted(by_class.values(), key=lambda s: s["confidence"], reverse=True)


def _body(host: str, fp: dict, det: list[dict], sector: dict | None = None,
          cve_leads: str = "") -> str:
    lines = [
        f"Triage host https://{host}/.",
        f"FINGERPRINT: {fp}",
        f"DETERMINISTIC SIGNALS (confirm/drop/extend these): {det}",
    ]
    _app = _app_identity_line(fp)
    if _app:
        lines.append(_app)
    if sector:
        lines.append(
            f'SECTOR (detected, confidence {sector["confidence"]:.2f}): {sector["sector"]}. '
            f'Prioritise rag_search "{sector["sector"]} sector baseline" for compliance/data-class intel.'
        )
    if cve_leads:
        lines.append(
            "KNOWN-STACK CVEs (B2 intel — prioritise; chase the PoC link, "
            "confirm in-scope before acting):\n" + cve_leads
        )
    lines.append(
        "Make AT MOST 2 HTTP requests total (e.g. / and one high-signal path). "
        "Do NOT enumerate config/internal/admin paths — that is the hunter's "
        "job, not triage's."
    )
    lines.append(
        # Observed repeatedly in production (trip.com, 2026-09-02): a 403 from an
        # edge WAF (Cloudflare/Akamai/envoy/Incapsula/Imperva/etc. named in the
        # body or headers) was reported as "path present/exists" — the request
        # never reached the app at all. A real app-level 403/401 (no WAF
        # signature) IS valid evidence; only the edge-block case is not.
        "A 403/406 whose body or headers name a WAF/edge product (Cloudflare, "
        "Akamai, envoy, Incapsula, Imperva, Sucuri, AWS WAF, etc.) means the "
        "request was blocked at the EDGE, not by the app — never report that "
        "path as present/existing, and never cite it as evidence a vuln class "
        "applies there."
    )
    lines.append(
        "Probe lightly (read-only, via Burp), then return the suspected classes "
        "as the JSON array described in your persona."
    )
    return "\n".join(lines)


def run_triage(host: str, fp: dict, *, in_scope: list[str], provider,
               model: str = DEFAULT_MODEL, context_text: str = "",
               cve_leads: str = "", backend_factory=get_browser_backend) -> list[dict]:
    det = deterministic_signals(fp) + _js_heavy_route_signal(fp, backend_factory=backend_factory)
    # host contributes to keyword detection — e.g. "patientportal.x.com" matches healthcare
    hits = [h for h in detect_sector(fp, f"{context_text} {host}")
            if h["confidence"] >= SECTOR_MIN_CONFIDENCE]
    sector = hits[0] if hits else None
    res = run_agent("triage", _body(host, fp, det, sector, cve_leads), in_scope,
                    provider=provider, model=model, max_turns=TRIAGE_MAX_TURNS)
    agent = res["data"] if isinstance(res["data"], list) else []
    merged = merge_suspected(det, agent)
    if sector:
        # advisory only: vuln_class "sector-intel" intentionally routes to NO hunt
        # skill (skill_dir_for finds nothing). It carries the RAG pointer downstream.
        merged.append({"vuln_class": "sector-intel", "signal": sector["sector"],
                       "confidence": sector["confidence"], "evidence": sector["evidence"]})
    return merged


def _host_block(host: str, fp: dict, det: list[dict], sector: dict | None,
                cve_leads: str, visual_signal: str = "") -> str:
    lines = [
        f"### HOST: {host}",
        f"FINGERPRINT: {fp}",
        f"DETERMINISTIC SIGNALS (confirm/drop/extend these): {det}",
    ]
    _app = _app_identity_line(fp)
    if _app:
        lines.append(_app)
    if sector:
        lines.append(
            f'SECTOR (detected, confidence {sector["confidence"]:.2f}): {sector["sector"]}. '
            f'Prioritise rag_search "{sector["sector"]} sector baseline" for compliance/data-class intel.'
        )
    if cve_leads:
        lines.append(
            "KNOWN-STACK CVEs (B2 intel — prioritise; chase the PoC link, "
            "confirm in-scope before acting):\n" + cve_leads
        )
    if visual_signal:
        lines.append(
            "VISUAL/STATUS SIGNAL (gowitness — status class, title, tech; "
            "a 5xx/403-heavy host suggests WAF/erroring, a clean 2xx "
            "suggests fully live app surface):\n" + visual_signal
        )
    return "\n".join(lines)


def _batch_body(hosts: list[dict], det_by_host: dict[str, list[dict]],
                sector_by_host: dict[str, dict | None]) -> str:
    """hosts: [{"host", "fp", "cve_leads", optional "visual_signal"}, ...] —
    the optional keys degrade to an omitted block, never an error."""
    header = (
        f"Triage {len(hosts)} hosts from their fingerprints ONLY — no live "
        "requests in this pass. For each host below, decide the suspected "
        "vulnerability classes as described in your persona."
    )
    blocks = [
        _host_block(item["host"], item["fp"], det_by_host[item["host"]],
                    sector_by_host[item["host"]], item.get("cve_leads", ""),
                    item.get("visual_signal", ""))
        for item in hosts
    ]
    footer = (
        f"Return ONE JSON array covering all {len(hosts)} hosts listed above "
        "(use empty suspected:[] for a host with nothing suspected — never "
        "omit a host)."
    )
    return "\n\n".join([header] + blocks + [footer])


def run_triage_batch(hosts: list[dict], *, in_scope: list[str], provider,
                     model: str = DEFAULT_MODEL, context_text: str = "",
                     backend_factory=get_browser_backend) -> dict[str, list[dict]]:
    """hosts: [{"host": str, "fp": dict, "cve_leads": str,
    "visual_signal": str (optional)}, ...], typically
    len <= TRIAGE_BATCH_SIZE. Returns {host: merged_suspected_list} for every
    host in the input, in the same order. Deterministic signals and sector
    detection are computed per host in Python (same logic as run_triage);
    only the LLM call is batched."""
    det_by_host: dict[str, list[dict]] = {}
    sector_by_host: dict[str, dict | None] = {}
    for item in hosts:
        det_by_host[item["host"]] = (deterministic_signals(item["fp"])
                                     + _js_heavy_route_signal(item["fp"], backend_factory=backend_factory))
        hits = [h for h in detect_sector(item["fp"], f"{context_text} {item['host']}")
                if h["confidence"] >= SECTOR_MIN_CONFIDENCE]
        sector_by_host[item["host"]] = hits[0] if hits else None

    body = _batch_body(hosts, det_by_host, sector_by_host)
    try:
        res = run_agent("triage_batch", body, in_scope, provider=provider,
                        model=model, max_turns=TRIAGE_BATCH_MAX_TURNS)
        raw = res["data"] if isinstance(res["data"], list) else []
    except Exception:
        # A provider-level failure (timeout, connection drop) must not crash the
        # whole orchestrator run — degrade to deterministic-only signals for this
        # batch, same fallback already used for a malformed/missing agent reply.
        raw = []
    agent_by_host: dict[str, list[dict]] = {
        row.get("host"): row.get("suspected", [])
        for row in raw if isinstance(row, dict) and row.get("host")
    }

    out: dict[str, list[dict]] = {}
    for item in hosts:
        h = item["host"]
        merged = merge_suspected(det_by_host[h], agent_by_host.get(h, []))
        sector = sector_by_host[h]
        if sector:
            merged.append({"vuln_class": "sector-intel", "signal": sector["sector"],
                           "confidence": sector["confidence"], "evidence": sector["evidence"]})
        out[h] = merged
    return out
