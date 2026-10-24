"""Dispatch the host-enumeration stages a ReconTheory suggested (Part 3B-ii).
Deliberately separate from agent/recon.py -- that module is the deterministic
apex-enumeration pass; this is the LLM-suggested follow-up pass, run from the
triage phase. Reuses recon._valid_host so a bogus/policy-prose "host" can
never slip through here either."""
from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from pathlib import Path

from amaterasu.agent import wave as wave_mod
from amaterasu.agent.config import (
    FFUF_PAGE_CAP, HARVEST_TOOLS, RECON_DISPATCH_WAVE_WALL_S, RECON_DISPATCH_WAVE_WIDTH)
from amaterasu.agent.corpus import RequestRecord, from_capture, from_url, merge
from amaterasu.agent.endpoint_matrix import (
    _is_static, endpoint_vuln_classes, is_sensitive, url_to_endpoint)
from amaterasu.agent.evidence_paths import container_path, evidence_dir
from amaterasu.agent.fingerprint import _ffuf_urls, _scope_lines
from amaterasu.agent.recon import _valid_host
from amaterasu.agent.targeturl import target_url

HOST_ENUM_TOOLS = frozenset({"amass", "assetfinder", "findomain", "shuffledns", "dnsx"})
CONTENT_DISCOVERY_TOOLS = frozenset({"waybackurls", "gobuster", "dirsearch"})
PORT_SCAN_TOOLS = frozenset({"naabu"})
SCREENSHOT_TOOLS = frozenset({"gowitness"})
PARAM_DISCOVERY_TOOLS = frozenset({"arjun"})


def _dispatch_targets(pairs: list[tuple[dict, str]], *, runner_fn):
    """Run each (stage, dispatch_target) pair's tool call concurrently (Part 4
    Plan B), results aligned back to input order via wave.run_wave. A stage
    whose tool call raises or overruns the wall yields None for its slot --
    one bad/slow stage never blocks the others. width<=1 runs inline
    (wave.run_wave's own byte-equivalent sequential anchor)."""
    def _call(pair):
        stage, target = pair
        return runner_fn(stage["tool"], target)
    return wave_mod.run_wave(pairs, _call, width=RECON_DISPATCH_WAVE_WIDTH,
                             wall=RECON_DISPATCH_WAVE_WALL_S)


def dispatch_host_enum_stages(stages: list[dict], *, gate, runner_fn) -> list[tuple[str, str]]:
    pairs: list[tuple[dict, str]] = []
    for stage in stages or []:
        tool = (stage or {}).get("tool")
        if tool not in HOST_ENUM_TOOLS:
            continue
        target = stage.get("host")
        if not target:
            continue
        # The theory's `host` is an LLM-chosen enumeration TARGET -- unlike
        # recon.discover(), whose targets come deterministically from the
        # scope file. Must be fail-closed gated BEFORE dispatch, not just its
        # results after, or a theory naming an out-of-scope zone would run a
        # real tool against it. This check stays serial, before any wave
        # submission -- parallelizing dispatch must never parallelize (or
        # skip) this gate.
        if not _valid_host(target.strip().lower()) or not gate.allows("https://" + target):
            continue
        pairs.append((stage, target))

    out: list[tuple[str, str]] = []
    seen: set[str] = set()
    for _pair, res in _dispatch_targets(pairs, runner_fn=runner_fn):
        if res is None:
            continue
        stdout = getattr(res, "stdout", "") or ""
        for line in stdout.splitlines():
            h = line.strip().lower()
            if not h or h in seen or not _valid_host(h):
                continue
            if not gate.allows("https://" + h):
                continue
            seen.add(h)
            out.append((h, "core"))
    return out


def dispatch_content_discovery_stages(stages: list[dict], *, gate, runner_fn) -> list[dict]:
    pairs: list[tuple[dict, str]] = []
    for stage in stages or []:
        tool = (stage or {}).get("tool")
        if tool not in CONTENT_DISCOVERY_TOOLS:
            continue
        host = stage.get("host")
        if not host:
            continue
        h = host.strip().lower()
        # Same fail-closed target gate dispatch_host_enum_stages uses -- stays
        # serial, before any wave submission.
        if not _valid_host(h) or not gate.allows("https://" + h):
            continue
        # waybackurls takes a bare host; gobuster/dirsearch need a full target URL.
        dispatch_target = h if tool == "waybackurls" else target_url(h)
        pairs.append((stage, dispatch_target))

    out: list[dict] = []
    seen: set[tuple] = set()
    for pair, res in _dispatch_targets(pairs, runner_fn=runner_fn):
        if res is None:
            continue
        stage, dispatch_target = pair
        tool = stage["tool"]
        h = stage["host"].strip().lower()
        stdout = getattr(res, "stdout", "") or ""
        if tool in ("gobuster", "dirsearch"):
            urls = _ffuf_urls(dispatch_target, stdout, gate.allows)
        else:
            urls = _scope_lines(stdout, gate.allows)
        for u in urls:
            try:
                ep = url_to_endpoint(u)
                for cls, param, tier, rank in endpoint_vuln_classes(ep):
                    key = (u, param, cls)
                    if key in seen:
                        continue
                    seen.add(key)
                    out.append({"url": u, "host": h, "param": param,
                                "vuln_class": cls, "impact_tier": tier,
                                "rank_boost": rank, "method": "GET",
                                "resource": ep.get("path", ""),
                                "case": "recon-endpoint", "source": "recon-dispatch"})
            except Exception:
                continue
    return out


def dispatch_port_scan_stages(stages: list[dict], *, gate, runner_fn) -> list[dict]:
    pairs: list[tuple[dict, str]] = []
    for stage in stages or []:
        tool = (stage or {}).get("tool")
        if tool not in PORT_SCAN_TOOLS:
            continue
        target = stage.get("host")
        if not target:
            continue
        h = target.strip().lower()
        # Same fail-closed target gate every dispatch function in this module uses.
        if not _valid_host(h) or not gate.allows("https://" + h):
            continue
        pairs.append((stage, h))   # naabu takes a bare host, not a URL

    out: list[dict] = []
    seen: set[tuple] = set()
    for _pair, res in _dispatch_targets(pairs, runner_fn=runner_fn):
        if res is None:
            continue
        stdout = getattr(res, "stdout", "") or ""
        for line in stdout.splitlines():
            line = line.strip()
            if ":" not in line:
                continue
            host_part, _, port_part = line.rpartition(":")
            if not host_part or not port_part.isdigit():
                continue
            key = (host_part, int(port_part))
            if key in seen:
                continue
            seen.add(key)
            out.append({"host": host_part, "port": int(port_part)})
    return out


def dispatch_service_scan_stages(open_ports: list[dict], *, apex_dir: Path,
                                 gate, runner_fn) -> list[dict]:
    """Run nmap -sV once per host, scoped to exactly the ports naabu already
    found for that host (never a blind sweep) -oX'd to a shared evidence
    file, parsed into {host, port, service, product, version} entries.
    Fail-soft throughout: an out-of-scope host, a runner exception, or
    unparseable XML yields nothing for that host, never raises."""
    by_host: dict[str, list[int]] = {}
    for p in open_ports or []:
        h = str(p.get("host", "")).strip().lower()
        port = p.get("port")
        if not h or not isinstance(port, int) or not _valid_host(h) or \
                not gate.allows("https://" + h):
            continue
        by_host.setdefault(h, []).append(port)

    ev_dir = evidence_dir(apex_dir)
    out: list[dict] = []
    for host, ports in by_host.items():
        xml_path = ev_dir / f"{host}-nmap.xml"
        # Insertion-order dedup (not sorted) -- preserves the order naabu's
        # results (and callers' open_ports) surfaced the ports in.
        ports_csv = ",".join(str(p) for p in dict.fromkeys(ports))
        # container_path() only resolves paths under the amaterasu checkout's
        # parent (real apex_dir values, e.g. targets/<apex>/..., always are).
        # A test-only apex_dir elsewhere (pytest tmp_path) can't be mapped
        # into the container -- fall back to the host path as the -oX arg so
        # that failure alone never suppresses the (fail-soft) nmap dispatch.
        try:
            oxml = container_path(xml_path)
        except ValueError:
            oxml = str(xml_path)
        # Staleness guard: the evidence path is host-keyed and survives runs. If
        # this run's tool call never writes (crash, egress block, denied exec),
        # a PRIOR run's file would otherwise be parsed as if it were fresh.
        # Drop it first -> a failed write leaves nothing to misread.
        xml_path.unlink(missing_ok=True)
        try:
            res = runner_fn("nmap", host,
                            extra_args=["-p", ports_csv, "-oX", oxml])
        except Exception:
            continue
        # The fake runner in tests writes XML straight to stdout; the real
        # arsenal runner writes the file inside the container (visible here
        # via the same mount, see evidence_paths.py) and returns no stdout --
        # prefer the file if it exists, else fall back to stdout so unit
        # tests don't need a real container.
        xml_text = xml_path.read_text(encoding="utf-8") if xml_path.exists() \
            else getattr(res, "stdout", "") or ""
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError:
            continue
        for port_el in root.findall(".//port"):
            state = port_el.find("state")
            if state is None or state.get("state") != "open":
                continue
            portid = port_el.get("portid")
            svc = port_el.find("service")
            if not portid or svc is None:
                continue
            out.append({
                "host": host, "port": int(portid),
                "service": svc.get("name", ""),
                "product": svc.get("product", "").lower(),
                "version": svc.get("version", ""),
            })
    return out


def dispatch_screenshot_stages(stages: list[dict], *, apex_dir: Path, gate,
                               runner_fn) -> list[dict]:
    """Run gowitness per host, --write-jsonl-file'd to a shared evidence file
    (evidence_paths.py) so the structured record (status/title/screenshot
    path/tech) survives instead of being discarded — the file gowitness's
    own JsonWriter produces (response_code/title/screenshot/technologies,
    upstream pkg/models/models.go), not stdout."""
    ev_dir = evidence_dir(apex_dir)
    out: list[dict] = []
    for stage in stages or []:
        if (stage or {}).get("tool") not in SCREENSHOT_TOOLS:
            continue
        target = stage.get("host")
        if not target:
            continue
        h = target.strip().lower()
        if not _valid_host(h) or not gate.allows("https://" + h):
            continue
        jsonl_path = ev_dir / f"{h}.jsonl"
        # container_path() only resolves paths under the amaterasu checkout's
        # parent (real apex_dir values, e.g. targets/<apex>/..., always are).
        # A test-only apex_dir elsewhere (pytest tmp_path) can't be mapped
        # into the container -- fall back to the host path as the arg so
        # that failure alone never suppresses the (fail-soft) gowitness
        # dispatch (mirrors dispatch_service_scan_stages's oxml fallback).
        try:
            jsonl_arg = container_path(jsonl_path)
        except ValueError:
            jsonl_arg = str(jsonl_path)
        try:
            shot_dir_arg = container_path(ev_dir)
        except ValueError:
            shot_dir_arg = str(ev_dir)
        # Staleness guard (mirrors dispatch_service_scan_stages): drop a prior
        # run's host-keyed jsonl BEFORE dispatch so a failed write this run is
        # read as absent, never as fresh.
        jsonl_path.unlink(missing_ok=True)
        try:
            # gowitness's --write-jsonl is a BOOLEAN enable flag (cmd/scan.go:
            # BoolVar); the output path is the separate --write-jsonl-file.
            # --screenshot-path pins the images next to the jsonl (its
            # `screenshot` field is relative to that dir) instead of the
            # container-cwd default ./screenshots, which nothing can find.
            runner_fn("gowitness", target_url(h),
                      extra_args=["--write-jsonl", "--write-jsonl-file", jsonl_arg,
                                  "--screenshot-path", shot_dir_arg])
        except Exception:
            continue
        if not jsonl_path.exists():
            continue
        for line in jsonl_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            screenshot_name = rec.get("screenshot") or ""
            out.append({
                "host": h,
                "status_code": rec.get("response_code", 0) or 0,
                "title": rec.get("title", "") or "",
                "screenshot_path": str(ev_dir / screenshot_name) if screenshot_name else "",
                "tech": [t.get("value", "") for t in (rec.get("technologies") or [])
                        if isinstance(t, dict) and t.get("value")],
            })
    return out


def status_buckets(screenshots: list[dict]) -> dict[str, list[dict]]:
    """Group screenshot records by HTTP status class — the "categorized
    picture" downstream triage reads instead of re-deriving per host."""
    buckets: dict[str, list[dict]] = {"2xx": [], "3xx": [], "4xx": [], "5xx": [], "failed": []}
    for rec in screenshots or []:
        code = rec.get("status_code", 0) or 0
        if 200 <= code < 300:
            buckets["2xx"].append(rec)
        elif 300 <= code < 400:
            buckets["3xx"].append(rec)
        elif 400 <= code < 500:
            buckets["4xx"].append(rec)
        elif 500 <= code < 600:
            buckets["5xx"].append(rec)
        else:
            buckets["failed"].append(rec)
    return buckets


def visual_signal_summary(screenshots: list[dict], host: str) -> str:
    """One-line-per-record summary of a host's gowitness captures, for the
    triage prompt (status_buckets() is for programmatic grouping; this is
    for the LLM to read). No captures for the host -> ""."""
    hits = [s for s in (screenshots or []) if s.get("host") == host]
    if not hits:
        return ""
    return "\n".join(
        f"- status {s.get('status_code', 0)}, title \"{s.get('title', '')}\", "
        f"tech: {', '.join(s.get('tech') or []) or 'n/a'}"
        for s in hits)


def dispatch_dork_stages(apex_host: str, *, gate, runner_fn) -> list[dict]:
    """Run google-dork once for the apex, scope-filter and wrap results into
    the exact surface-entry shape dispatch_content_discovery_stages already
    produces — reuses the existing surface -> endpoint_matrix -> suspected
    consumer chain, no new consumer needed."""
    try:
        res = runner_fn("google-dork", apex_host)
    except Exception:
        return []
    stdout = getattr(res, "stdout", "") or ""
    out: list[dict] = []
    seen: set[str] = set()
    for u in _scope_lines(stdout, gate.allows):
        if u in seen:
            continue
        seen.add(u)
        try:
            ep = url_to_endpoint(u)
            for cls, param, tier, rank in endpoint_vuln_classes(ep):
                out.append({"url": u, "host": apex_host, "param": param,
                            "vuln_class": cls, "impact_tier": tier,
                            "rank_boost": rank, "method": "GET",
                            "resource": ep.get("path", ""),
                            "case": "recon-endpoint", "source": "google-dork"})
        except Exception:
            continue
    return out


def _parse_arjun_params(stdout: str) -> list[str]:
    """Discovered param names from arjun's JSON stdout, order-preserving + deduped.
    Fail-open: unparseable / non-dict output yields no params, never raises."""
    out: list[str] = []
    try:
        data = json.loads(stdout or "")
    except Exception:
        return out
    if not isinstance(data, dict):
        return out
    seen: set[str] = set()
    for params in data.values():
        if not isinstance(params, list):
            continue
        for p in params:
            if isinstance(p, str) and p and p not in seen:
                seen.add(p)
                out.append(p)
    return out


def select_paramless_endpoints(surface: list[dict], *, root_url: str,
                               cap: int) -> list[str]:
    """URLs of mined endpoints that carry NO params yet (the hollow ones), ranked
    sensitive-first, with the host root appended as a cheap baseline. Static
    resources excluded. Capped at `cap` (root reserves one slot)."""
    from urllib.parse import urlparse
    seen: set[str] = set()
    sensitive: list[str] = []
    plain: list[str] = []
    for ep in surface or []:
        url = (ep or {}).get("url")
        if not url or (ep or {}).get("params"):
            continue
        path = urlparse(url).path or "/"
        if _is_static(path.lower(), ""):
            continue
        if url in seen:
            continue
        seen.add(url)
        (sensitive if is_sensitive(path) else plain).append(url)
    ordered = sensitive + plain
    if cap <= 0:
        return []
    if root_url and root_url not in seen:
        ordered = ordered[:max(0, cap - 1)] + [root_url]
    return ordered[:cap]


def build_param_surface(endpoints: list[str], *, gate, runner_fn) -> list[dict]:
    """Run arjun against each in-scope endpoint URL and re-matrix every discovered
    param into real injection leads (xss/sqli/...). Out-of-scope URLs are skipped
    fail-closed (no tool call). Returns surface lead dicts (case=param-discovery)."""
    from urllib.parse import urlparse
    out: list[dict] = []
    for url in endpoints or []:
        if not url or not gate.allows(url):
            continue
        try:
            res = runner_fn("arjun", url)
        except Exception:
            continue
        host = (urlparse(url).hostname or "").lower()
        for p in _parse_arjun_params(getattr(res, "stdout", "") or ""):
            sep = "&" if "?" in url else "?"
            purl = f"{url}{sep}{p}=FUZZ"
            ep = url_to_endpoint(purl)
            for cls, param, tier, rank in endpoint_vuln_classes(ep):
                out.append({"vuln_class": cls, "param": param, "url": purl,
                            "tier": tier, "rank_boost": rank, "host": host,
                            "method": "GET", "resource": "",
                            "case": "param-discovery", "source": "param-discovery"})
    return out


def param_discovery_allowed(enabled: bool, policy_ok: bool, hosts_done: int,
                            host_cap: int) -> bool:
    """Run-level gate for default param-discovery: the feature flag, the ROE
    policy gate for arjun, AND the per-run host cap (PARAM_DISCOVERY_HOST_CAP) —
    so a wide-scope run can't fire arjun on hundreds of hosts."""
    return bool(enabled and policy_ok and hosts_done < host_cap)


def param_discovery_for_host(surface: list[dict], *, root_url: str, gate,
                             runner_fn, allowed: bool, endpoint_cap: int) -> dict:
    """Fix B composer: select hollow endpoints -> arjun -> re-matrix, with counts
    for telemetry/health. `allowed` folds the policy-gate + feature-flag decision
    (False -> no-op zeros, no tool call). endpoints_probed counts only in-scope
    endpoints actually handed to arjun."""
    if not allowed:
        return {"surface": [], "endpoints_probed": 0, "params_found": 0}
    eps = select_paramless_endpoints(surface, root_url=root_url, cap=endpoint_cap)
    in_scope = [u for u in eps if gate.allows(u)]
    leads = build_param_surface(in_scope, gate=gate, runner_fn=runner_fn)
    params_found = len({(l["url"].split("?", 1)[0], l["param"]) for l in leads})
    return {"surface": leads, "endpoints_probed": len(in_scope),
            "params_found": params_found}


def dispatch_param_discovery_stages(stages: list[dict], *, gate, runner_fn) -> list[dict]:
    pairs: list[tuple[dict, str]] = []
    for stage in stages or []:
        tool = (stage or {}).get("tool")
        if tool not in PARAM_DISCOVERY_TOOLS:
            continue
        target = stage.get("host")
        if not target:
            continue
        h = target.strip().lower()
        if not _valid_host(h) or not gate.allows("https://" + h):
            continue
        pairs.append((stage, target_url(h)))   # arjun needs a full target URL

    out: list[dict] = []
    # Keyed on (dispatch_target, param), not param alone -- a bare param-name key
    # would silently drop a legitimate lead for host B when host A's theory stage
    # already discovered the same common param name (e.g. "id", "token"), since
    # every dispatch function in this module keys its dedup by the target the
    # lead actually belongs to (mirrors dispatch_content_discovery_stages's
    # (url, param, vuln_class) key).
    seen: set[tuple[str, str]] = set()
    for pair, res in _dispatch_targets(pairs, runner_fn=runner_fn):
        if res is None:
            continue
        stage, dispatch_target = pair
        stdout = getattr(res, "stdout", "") or ""
        try:
            data = json.loads(stdout)
        except Exception:
            continue   # fail open -- unparseable output yields no params, never raises
        if not isinstance(data, dict):
            continue
        for params in data.values():
            if not isinstance(params, list):
                continue
            for p in params:
                if not isinstance(p, str):
                    continue
                key = (dispatch_target, p)
                if key in seen:
                    continue
                seen.add(key)
                out.append({"url": dispatch_target, "host": stage["host"].strip().lower(),
                            "param": p, "vuln_class": "generic", "impact_tier": 2,
                            "rank_boost": 1, "method": "GET", "resource": "",
                            "case": "recon-endpoint", "source": "recon-dispatch"})
    return out


def _harvest_archive_pairs(hosts: list[str], *, gate) -> list[tuple[dict, str]]:
    """One (stage, dispatch_target) pair per (host, HARVEST_TOOLS tool) --
    same fail-closed target gate every dispatch function in this module uses,
    checked BEFORE dispatch, not just on the results after. waybackurls takes
    a bare host (same convention as dispatch_content_discovery_stages);
    gau/katana need a full target URL."""
    pairs: list[tuple[dict, str]] = []
    for host in hosts or []:
        h = (host or "").strip().lower()
        if not h or not _valid_host(h) or not gate.allows("https://" + h):
            continue
        for tool in HARVEST_TOOLS:
            dispatch_target = h if tool == "waybackurls" else target_url(h)
            pairs.append(({"tool": tool, "host": h}, dispatch_target))
    return pairs


def harvest_requests(hosts: list[str], *, apex_dir: Path, gate, runner_fn,
                      capture_rows: list[dict] | None = None) -> list[RequestRecord]:
    """Harvest the three sources into one deduped `RequestRecord` corpus
    (Task 6, request-corpus-pipeline plan): the archive/active-crawl tools in
    `HARVEST_TOOLS` (gau, katana, waybackurls), a bounded ffuf per-page pass
    over paths those tools already found, and the capture rows a live
    crawl/replay session already recorded. `apex_dir` is accepted for parity
    with this module's other evidence-writing stages (dispatch_service_scan_
    stages, dispatch_screenshot_stages) -- this stage writes no evidence file
    of its own today.

    Every URL passes the scope gate before it can become a record: the
    archive-tool pass is gated at dispatch (same as every other stage here)
    AND again on parse via `_scope_lines`/`_ffuf_urls`; capture rows are
    gated on the capture's own URL. A tool that fails or returns nothing is
    skipped, never fatal -- `_dispatch_targets` already yields None for a
    raising/overrunning call, and a per-record `from_url`/`from_capture`
    failure is a refused record, never an aborted batch (see corpus.py)."""
    pairs = _harvest_archive_pairs(hosts, gate=gate)
    records: list[RequestRecord | None] = []
    # Per-host dedup list of URLs the archive pass found -- what the bounded
    # ffuf pass below is seeded from (never a blind root brute).
    urls_by_host: dict[str, list[str]] = {}
    for pair, res in _dispatch_targets(pairs, runner_fn=runner_fn):
        if res is None:
            continue
        stage, _dispatch_target = pair
        tool = stage["tool"]
        h = stage["host"]
        stdout = getattr(res, "stdout", "") or ""
        for u in _scope_lines(stdout, gate.allows):
            records.append(from_url(u, source=tool))
            seen_for_host = urls_by_host.setdefault(h, [])
            if u not in seen_for_host:
                seen_for_host.append(u)

    # Bounded ffuf per-page discovery: only on paths the harvest already
    # found, capped at FFUF_PAGE_CAP per host -- a dense host can't turn one
    # harvest pass into an unbounded number of active-fuzz tool calls.
    for h, urls in urls_by_host.items():
        for u in urls[:FFUF_PAGE_CAP]:
            try:
                res = runner_fn("ffuf", u)
            except Exception:
                continue
            stdout = getattr(res, "stdout", "") or ""
            for found in _ffuf_urls(u, stdout, gate.allows):
                records.append(from_url(found, source="ffuf"))

    for cap in capture_rows or []:
        rec = from_capture(cap, source="crawl")
        if rec is not None and gate.allows(rec.url):
            records.append(rec)

    return merge(records)
