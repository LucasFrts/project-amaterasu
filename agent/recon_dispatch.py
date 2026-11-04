"""Dispatch the host-enumeration stages a ReconTheory suggested (Part 3B-ii).
Deliberately separate from agent/recon.py -- that module is the deterministic
apex-enumeration pass; this is the LLM-suggested follow-up pass, run from the
triage phase. Reuses recon._valid_host so a bogus/policy-prose "host" can
never slip through here either."""
from __future__ import annotations

import json
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlparse

from amaterasu.agent import wave as wave_mod
from amaterasu.agent.config import (
    ARCHIVE_CRAWL_REQUEST_BUDGET_PER_HOST, CONTENT_DISCOVERY_RATE_RPS,
    CONTENT_DISCOVERY_REQUEST_BUDGET_PER_HOST, FFUF_DEST_HOST_CAP, FFUF_PAGE_CAP,
    FFUF_RATE_RPS, FFUF_REQUEST_BUDGET_PER_HOST, HARVEST_TOOLS, KATANA_RATE_RPS,
    RECON_DISPATCH_WAVE_WALL_S, RECON_DISPATCH_WAVE_WIDTH)
from amaterasu.agent.corpus import RequestRecord, from_capture, from_url, merge
from amaterasu.agent.endpoint_matrix import (
    _is_static, endpoint_vuln_classes, is_sensitive, url_to_endpoint)
from amaterasu.agent.evidence_paths import container_path, evidence_dir
from amaterasu.agent.fingerprint import _ffuf_urls, _scope_lines
from amaterasu.agent.recon import _valid_host
from amaterasu.agent.targeturl import target_url

HOST_ENUM_TOOLS = frozenset({"amass", "assetfinder", "findomain", "shuffledns", "dnsx"})
CONTENT_DISCOVERY_TOOLS = frozenset({"waybackurls", "gobuster", "dirsearch"})
# D5 (Stage-5 correction round): the ACTIVE subset of CONTENT_DISCOVERY_TOOLS
# -- an unpaced wordlist brute against the live target, unlike waybackurls
# (a third-party archive-API query). Gated behind the operator's own
# `--content-discovery` opt-in, same flag `harvest_requests`' ffuf pass uses,
# and paced through the run's Pacer exactly like ffuf/katana (R1/R2).
ACTIVE_CONTENT_DISCOVERY_TOOLS = frozenset({"gobuster", "dirsearch"})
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


def dispatch_content_discovery_stages(stages: list[dict], *, gate, runner_fn,
                                       content_discovery_enabled: bool = False,
                                       pacer=None) -> list[dict]:
    """D5 (Stage-5 correction round): `gobuster`/`dirsearch`
    (ACTIVE_CONTENT_DISCOVERY_TOOLS) used to dispatch with a bare
    `runner_fn` -- no pacer, no rate/thread cap, and reachable from the
    DEFAULT-ON recon strategist during triage with NO opt-in at all, giving
    a plain-defaults run ~9,000-36,000 requests/host at 50-200rps (their own
    default thread counts against a 180s tool timeout, no rate flag). They
    now get the SAME treatment `harvest_requests`' ffuf pass already got in
    R1: gated behind `content_discovery_enabled` (default False, the same
    flag that gates ffuf -- one opt-in for every active content-discovery
    tool in the repo), charged to the pacer via `acquire_many` BEFORE each
    dispatch (`CONTENT_DISCOVERY_REQUEST_BUDGET_PER_HOST`, derived from
    CONTENT_DISCOVERY_RATE_RPS x the tools' own arsenal/tools.yaml timeout --
    the real worst case either tool can put on the wire, never an arbitrary
    smaller number, per D7's honesty rule), and self-throttled by their own
    `-t`/`--delay`/`--max-rate` flags as belt-and-suspenders. `waybackurls`
    (the one CONTENT_DISCOVERY_TOOLS member that only queries a third-party
    archive API, not the live target) is UNAFFECTED by this gate -- it keeps
    dispatching regardless, same as gau/waybackurls in `harvest_requests`."""
    pairs: list[tuple[dict, str]] = []
    for stage in stages or []:
        tool = (stage or {}).get("tool")
        if tool not in CONTENT_DISCOVERY_TOOLS:
            continue
        if tool in ACTIVE_CONTENT_DISCOVERY_TOOLS and not content_discovery_enabled:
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

    # D5: gobuster's `-t`/`--delay` and dirsearch's `-t`/`--max-rate`, derived
    # from CONTENT_DISCOVERY_RATE_RPS so the flag and the pacer agree -- the
    # same belt-and-suspenders discipline R1/R2 apply to ffuf/katana.
    _delay_ms = max(1, round(1000 / CONTENT_DISCOVERY_RATE_RPS))
    _cd_extra_args = {
        "gobuster": ["-t", str(CONTENT_DISCOVERY_RATE_RPS), "--delay", f"{_delay_ms}ms"],
        "dirsearch": ["-t", str(CONTENT_DISCOVERY_RATE_RPS),
                       "--max-rate", str(CONTENT_DISCOVERY_RATE_RPS)],
    }

    # D6: this wave's own wall-clock deadline, same discipline as the
    # harvest stage -- a reservation that would sleep past it is skipped,
    # never launched after the wave has already given up on it.
    _cd_deadline = time.monotonic() + RECON_DISPATCH_WAVE_WALL_S

    def _paced_runner(tool, target):
        if pacer is not None and tool in ACTIVE_CONTENT_DISCOVERY_TOOLS:
            host = urlparse(target).netloc or target
            pacer.acquire_many(host, CONTENT_DISCOVERY_REQUEST_BUDGET_PER_HOST,
                               deadline=_cd_deadline)
        extra = _cd_extra_args.get(tool)
        if extra is not None:
            return runner_fn(tool, target, extra_args=extra)
        return runner_fn(tool, target)

    out: list[dict] = []
    seen: set[tuple] = set()
    for pair, res in _dispatch_targets(pairs, runner_fn=_paced_runner):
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


def _harvest_archive_pairs(hosts: list[str], *, gate,
                            stats: dict | None = None) -> list[tuple[dict, str]]:
    """One (stage, dispatch_target) pair per (host, HARVEST_TOOLS tool) --
    same fail-closed target gate every dispatch function in this module uses,
    checked BEFORE dispatch, not just on the results after. waybackurls takes
    a bare host (same convention as dispatch_content_discovery_stages);
    gau/katana need a full target URL. Iterates `sorted(HARVEST_TOOLS)`, not
    the frozenset directly -- frozenset iteration order is hash-randomized
    per interpreter, which previously made dispatch order, record order and
    (via `_richness`'s tiebreak) even which source "won" a merge collision
    non-reproducible across runs (fix-round finding 4/15).

    `stats`, when given, is filled with the two ways a HOST can be dropped
    before any tool ever dispatches (request-corpus-pipeline plan Task 10,
    Ruling 6): `hosts_gate_denied` (the host failed `_valid_host` and passed,
    but the scope gate itself refused `https://<host>` -- the mis-anchored/
    carve-out-scope shape this counter exists to catch, distinct from the
    per-URL `gate_denied` counted later in `harvest_requests` once a tool's
    stdout is actually parsed) and `hosts_invalid` (the host string itself
    failed `_valid_host`, e.g. a bogus/policy-prose "host"). The caller
    alarms when `hosts_gate_denied == len(hosts)` -- every host pre-dispatch-
    denied is the one shape `gate_denied` (URL-level) can never detect, since
    a gate that denies the host never reaches a single archive-tool line."""
    pairs: list[tuple[dict, str]] = []
    hosts_gate_denied = 0
    hosts_invalid = 0
    for host in hosts or []:
        h = (host or "").strip().lower()
        if not h or not _valid_host(h):
            hosts_invalid += 1
            continue
        if not gate.allows("https://" + h):
            hosts_gate_denied += 1
            continue
        for tool in sorted(HARVEST_TOOLS):
            dispatch_target = h if tool == "waybackurls" else target_url(h)
            pairs.append(({"tool": tool, "host": h}, dispatch_target))
    if stats is not None:
        stats["hosts_gate_denied"] = hosts_gate_denied
        stats["hosts_invalid"] = hosts_invalid
    return pairs


def _ffuf_seed_base(url: str) -> str | None:
    """Normalize a harvested URL into an ffuf-safe brute base: scheme://netloc
    plus the path's directory, with the query string and fragment dropped.

    Seeding ffuf with the raw harvested URL (including its query string) was
    the fix-round finding 2/7/11/17 bug: `-u {target}/FUZZ` then put FUZZ
    inside a query VALUE (`.../a?id=1/FUZZ`), so the wordlist brute-forced a
    parameter value instead of a path, found nothing, and the resulting noise
    record's query_params collided with and overwrote the genuine captured
    example value on merge. Returns None for a URL with no parseable
    scheme/netloc (never raises)."""
    try:
        parsed = urlparse(url)
    except ValueError:
        return None
    if not parsed.scheme or not parsed.netloc:
        return None
    path = parsed.path or "/"
    if "/" in path:
        parent, last = path.rsplit("/", 1)
        # A last segment that looks like a file (has a dot, e.g. "app.js")
        # bases ffuf on its parent directory instead of brute-forcing
        # alongside a concrete filename.
        directory = parent if last and "." in last else path
    else:
        directory = "/"
    if not directory.startswith("/"):
        directory = "/" + directory
    directory = directory.rstrip("/") or ""
    return f"{parsed.scheme}://{parsed.netloc}{directory}"


def _harvest_ffuf_seeds(urls: list[str]) -> dict[str, list[str]]:
    """Bucket harvested URLs into ffuf seed bases keyed by DESTINATION host --
    not the recon host that produced them. Multiple recon hosts whose archive
    output names one shared third-party host must share ONE `FFUF_PAGE_CAP`
    against that host, not get `FFUF_PAGE_CAP` each (fix-round finding 9).
    Deduped on the query/fragment-stripped directory base (so N query-value
    variants of the same path collapse to one ffuf call) and iterated in
    sorted order for reproducibility (finding 4/15)."""
    seen_per_dest: dict[str, set[str]] = {}
    out: dict[str, list[str]] = {}
    for u in sorted(set(urls or [])):
        base = _ffuf_seed_base(u)
        if base is None:
            continue
        dest = urlparse(base).netloc
        seen = seen_per_dest.setdefault(dest, set())
        if base in seen:
            continue
        seen.add(base)
        out.setdefault(dest, []).append(base)
    return out


# The miner stamps a literal "body" param to mean "this route takes a JSON
# body"; it is not a query-param name (see the js-catalog block below).
_CATALOG_BODY_PLACEHOLDERS = frozenset({"body"})


def harvest_requests(hosts: list[str], *, apex_dir: Path, gate, runner_fn,
                      capture_rows: list[dict] | None = None,
                      catalog_rows: list[dict] | None = None,
                      base_url: str | None = None,
                      fuzz_ok: bool = False, pacer=None,
                      stats: dict | None = None) -> list[RequestRecord]:
    """Harvest the three sources into one deduped `RequestRecord` corpus
    (Task 6, request-corpus-pipeline plan): the archive/active-crawl tools in
    `HARVEST_TOOLS` (gau, katana, waybackurls), a bounded ffuf per-page pass
    over paths those tools already found, and the capture rows a live
    crawl/replay session already recorded. `apex_dir` is accepted for parity
    with this module's other evidence-writing stages (dispatch_service_scan_
    stages, dispatch_screenshot_stages) -- this stage writes no evidence file
    of its own today.

    `fuzz_ok` (default False) gates the ffuf pass the same way
    `fingerprint.collect`'s own `fuzz_ok` gates its single ffuf call --
    ffuf is `safety: active` in `arsenal/tools.yaml` (high-volume wordlist
    brute), so it never fires unless the caller explicitly opts a run into
    active content discovery (fix-round finding 6; the orchestrator only
    ever sets this True behind its own `--content-discovery on` CLI flag,
    off by default -- R1). When it does, each dispatch is charged via
    `pacer.acquire_many(dest_host, n)` (when a `pacer` is given) BEFORE it
    is launched, where `n` is that dispatch's share of
    `config.FFUF_REQUEST_BUDGET_PER_HOST` -- NOT one token per dispatch
    (that was the R1 defect: a 2,500-word ffuf process could put ~62,500
    requests/host on the wire at >100rps while `paced_waits_s` reported it
    as 25 acquires). `config.FFUF_DEST_HOST_CAP` additionally bounds how
    many distinct destination hosts get any ffuf pass at all, and each
    dispatch's own `-rate`/`-t` flags are derived from
    `config.FFUF_RATE_RPS` (== `RATE_PER_HOST_RPS`) so the tool is
    self-throttled near the per-host ceiling even on a path that somehow
    never reaches the pacer. This stage's active traffic now genuinely
    shares the cross-cutting rate ceiling with `probe_corpus` and the
    battery executor (finding 3/9/10/18, R1), through `_dispatch_targets`
    (the same `RECON_DISPATCH_WAVE_WALL_S`-bounded wave every other stage
    in this module uses) so one slow/hanging host cannot stall the whole
    harvest (finding 3/10/18) -- never a bare serial loop.

    Every URL passes the scope gate before it can become a record: the
    archive-tool pass is gated at dispatch (same as every other stage here)
    AND again on parse via `_scope_lines`/`_ffuf_urls`; capture rows are
    gated on the capture's own URL. A tool that fails or returns nothing is
    skipped, never fatal -- `_dispatch_targets` already yields None for a
    raising/overrunning call, and a per-record `from_url`/`from_capture`
    failure is a refused record, never an aborted batch (see corpus.py).

    `stats`, when given, is filled in place with `by_source` (per-tool raw
    URL counts -- zero, not absent, for a tool that ran and found nothing;
    NOTE -- zero is ambiguous today between "ran and found nothing" and
    "never really ran at all": a tool whose dispatch is counted into
    `dispatch_refused` below still contributes 0 to its own `by_source`
    entry, so a reader distinguishing the two must check `dispatch_refused`/
    `dispatch_failed` alongside `by_source`, not read a 0 there as proof the
    tool executed), `dispatch_failed` (archive-pass calls whose dispatch
    itself raised/overran -- `_dispatch_targets` yields `None` for that
    slot), `dispatch_refused` (archive-pass calls that returned a real
    `ToolResult` but never actually ran it -- `ran is False` or a non-zero
    `exit_code`: a down container, a missing/PATH-shadowed binary, an egress
    refusal, or a runner-side scope reject. Task 10 Ruling 1 amendment: this
    is NOT the same condition as `dispatch_failed` -- a refused call returns
    a result object, it never raises, so it previously vanished into
    `harvested=0` indistinguishable from a target with no archive history),
    `ffuf_calls`, `harvested` (pre-dedup record count), `gate_denied`
    (distinct candidate URLs the scope gate itself dropped on parse, across
    both the archive and ffuf passes -- counted once per URL, not once per
    denied line, so the same out-of-scope URL named by N different tools
    reads as 1, not N; Task 9 fix-round-2 finding 4 / Task 10 Ruling 6:
    without this, a mis-anchored/carve-out scope file that denies every
    archive hit reads identically to a target with no archive history at
    all -- `harvested=0` either way), `hosts_gate_denied`/`hosts_invalid`
    (pre-dispatch HOST-level drops from `_harvest_archive_pairs` -- see its
    own docstring; this is the counter that actually detects a mis-anchored
    scope, since a host-level deny never produces a single denied URL line)
    and `merge` (the `corpus.merge` stats dict: `skipped`/`merged`) --
    fix-round finding 5, the one source of truth Task 8's telemetry needs."""
    _archive_stats: dict = {}
    pairs = _harvest_archive_pairs(hosts, gate=gate, stats=_archive_stats)
    records: list[RequestRecord | None] = []
    by_source: dict[str, int] = {tool: 0 for tool in sorted(HARVEST_TOOLS)}
    dispatch_failed = 0
    dispatch_refused = 0
    all_urls: list[str] = []
    # Tracks distinct denied URLs (never raw denied LINES) by wrapping
    # `gate.allows` itself -- `_scope_lines`/`_ffuf_urls` call this once per
    # candidate URL they parse, so a `set` collapses the same out-of-scope
    # URL seen from 3 different tools into one entry (Task 10 Ruling 6).
    denied_urls: set[str] = set()

    def _tracking_allows(url: str) -> bool:
        if gate.allows(url):
            return True
        denied_urls.add(url)
        return False

    # R2: gau/katana/waybackurls used to reach `runner_fn` bare -- no pacer
    # at all. `katana` is an ACTIVE CRAWLER against the live target (unlike
    # gau/waybackurls, which only query a third-party archive API), so it is
    # charged `ARCHIVE_CRAWL_REQUEST_BUDGET_PER_HOST` via `acquire_many` (the
    # same style as R1's ffuf fix) before each dispatch, plus its own `-rl`
    # rate-limit flag derived from `KATANA_RATE_RPS`. gau/waybackurls still
    # go through the pacer (so a degenerate archive provider can't be used
    # to flood a target indirectly, and so `stats()` is one honest ledger of
    # every dispatch this stage makes) but at the ordinary one-token
    # `acquire()` cost -- there is no live-target request volume behind a
    # single archive-API query the way there is behind a katana crawl.
    _katana_extra_args = ["-rl", str(KATANA_RATE_RPS)]
    # D6 (Stage-5 correction round): this wave's own wall-clock deadline --
    # computed HERE, right before dispatch, same moment `_dispatch_targets`
    # below hands `RECON_DISPATCH_WAVE_WALL_S` to `wave.run_wave`, so both
    # agree on when the wave gives up. Threaded into every pacer call this
    # stage makes so a reservation that would need to sleep PAST this
    # deadline raises `PacerDeadlineExceeded` instead of sleeping and
    # launching the real tool after the wave has already abandoned it (F2:
    # `wave.run_wave`'s `shutdown(cancel_futures=True)` only cancels QUEUED
    # futures -- a worker already parked in `sleep_fn` wakes up and runs
    # anyway). `wave.run_wave`'s own per-lead try/except already converts
    # this raise into the ordinary "skipped" None slot, so no change to
    # `wave.py` is needed.
    _archive_deadline = time.monotonic() + RECON_DISPATCH_WAVE_WALL_S

    def _paced_archive_runner(tool, target, **kwargs):
        if pacer is not None:
            host = urlparse(target).netloc or target
            if tool == "katana":
                pacer.acquire_many(host, ARCHIVE_CRAWL_REQUEST_BUDGET_PER_HOST,
                                   deadline=_archive_deadline)
            else:
                pacer.acquire(host, deadline=_archive_deadline)
        if tool == "katana":
            return runner_fn(tool, target, extra_args=_katana_extra_args, **kwargs)
        return runner_fn(tool, target, **kwargs)

    for pair, res in _dispatch_targets(pairs, runner_fn=_paced_archive_runner):
        stage, _dispatch_target = pair
        tool = stage["tool"]
        if res is None:
            dispatch_failed += 1
            continue
        if getattr(res, "ran", True) is False or getattr(res, "exit_code", 0) != 0:
            # Task 10 Ruling 1 amendment: a returned-but-not-real run (down
            # container, missing/PATH-shadowed binary, egress refusal,
            # runner-side scope reject) must count separately from a raised
            # dispatch -- `stdout` on this kind of result is empty anyway,
            # but parsing it would silently fold a tool outage into the
            # ordinary "ran clean, found nothing" zero.
            dispatch_refused += 1
            continue
        stdout = getattr(res, "stdout", "") or ""
        for u in _scope_lines(stdout, _tracking_allows):
            records.append(from_url(u, source=tool))
            by_source[tool] += 1
            all_urls.append(u)

    # Bounded ffuf per-page discovery: only on paths the harvest already
    # found, per DESTINATION host at FFUF_PAGE_CAP (finding 9), only when the
    # caller opted into active fuzzing (finding 6), through the same
    # wave-wall-bounded dispatch (finding 3/10/18) and seeded from the
    # query-stripped directory base (finding 2/7/11/17).
    #
    # R1 (ffuf-flood fix, 2026-10-31): the pacer used to take ONE token per
    # DISPATCH (a whole wordlist-sized ffuf process), not per request the
    # process would actually fire -- so FFUF_PAGE_CAP x a ~2.5k-word wordlist
    # at `-rate 60 -t 30` could put tens of thousands of requests/host on the
    # wire while `paced_waits_s` reported one acquire per dispatch. Three
    # independent controls now hold this down together: (1) FFUF_DEST_HOST_CAP
    # bounds how many distinct destination hosts get an ffuf pass at all this
    # call; (2) each destination's FFUF_REQUEST_BUDGET_PER_HOST is charged to
    # the pacer via acquire_many BEFORE its dispatches run (split evenly
    # across however many dispatches that host actually gets), so the pacer's
    # aggregate ceiling binds the volume about to hit the wire, not just the
    # one dispatch call; (3) ffuf's own `-rate`/`-t` are derived from
    # FFUF_RATE_RPS (== RATE_PER_HOST_RPS) and passed as extra_args, so even a
    # dispatch the pacer never saw is still self-throttled near the per-host
    # ceiling by the tool itself.
    ffuf_calls = 0
    ffuf_found = 0
    ffuf_requests_launched = 0
    if fuzz_ok:
        seeds_by_dest = _harvest_ffuf_seeds(all_urls)
        dest_hosts = sorted(seeds_by_dest)[:FFUF_DEST_HOST_CAP]
        ffuf_pairs: list[tuple[dict, str]] = []
        per_dispatch_budget: dict[str, int] = {}
        for dest in dest_hosts:
            bases = seeds_by_dest[dest][:FFUF_PAGE_CAP]
            if not bases:
                continue
            per_dispatch_budget[dest] = FFUF_REQUEST_BUDGET_PER_HOST // len(bases)
            for base in bases:
                ffuf_pairs.append(({"tool": "ffuf", "host": dest, "base": base}, base))

        _ffuf_extra_args = ["-rate", str(FFUF_RATE_RPS), "-t", str(FFUF_RATE_RPS)]
        # D6: same wave-wall deadline discipline as the archive pass above --
        # computed fresh here (the ffuf pass is a separate `_dispatch_targets`
        # call with its own wall-clocked wave), threaded into acquire_many so
        # a reservation that would sleep past this wave's own deadline is
        # skipped, never launched after the wave gave up on it.
        _ffuf_deadline = time.monotonic() + RECON_DISPATCH_WAVE_WALL_S

        def _paced_runner(tool, target, **kwargs):
            nonlocal ffuf_requests_launched
            dest = urlparse(target).netloc or target
            if pacer is not None:
                n = per_dispatch_budget.get(dest, 0)
                pacer.acquire_many(dest, n, deadline=_ffuf_deadline)
                ffuf_requests_launched += n
            return runner_fn(tool, target, extra_args=_ffuf_extra_args, **kwargs)

        for pair, res in _dispatch_targets(ffuf_pairs, runner_fn=_paced_runner):
            if res is None:
                continue
            _stage, base = pair
            ffuf_calls += 1
            stdout = getattr(res, "stdout", "") or ""
            for found in _ffuf_urls(base, stdout, _tracking_allows):
                records.append(from_url(found, source="ffuf"))
                ffuf_found += 1

    capture_count = 0
    for cap in capture_rows or []:
        row = cap
        # An authed capture (a dual-context crawl/replay harvest, which
        # always stamps `captured_as` to the live context name -- see
        # `auth_hunt.build_authed_surface`/`crawl.harvest_instances`) must
        # not be read back as "unauth" just because its identity headers
        # were already stripped at capture time (fix-round finding 19):
        # stamp auth_level from the capture's own identity evidence BEFORE
        # `from_capture` -- never override an explicit auth_level the caller
        # already set.
        if row.get("captured_as") and not row.get("auth_level"):
            row = {**row, "auth_level": "authed"}
        rec = from_capture(row, source="crawl")
        if rec is not None and gate.allows(rec.url):
            records.append(rec)
            capture_count += 1

    # js-catalog source: the API catalog mined straight out of the site's JS
    # bundles (`js_api_miner.mine_site` -> recon/api_catalog.json). On an SPA
    # this is by far the richest param surface a run has -- the 2026-11-04
    # juice-shop benchmark mined 62 endpoints, 21 of them param-carrying
    # (`?email=`, `?key=`, `?q=`, `?current=`) -- while the archive tools
    # returned only static bundle URLs (`main.js`), so the corpus harvested 6
    # param-less records and `rank_corpus` expanded ZERO candidates. Feeding
    # the catalog in here is what gives the battery real injection points.
    catalog_count = 0
    if catalog_rows:
        _cbase = (base_url or ("https://" + (hosts[0] if hosts else ""))).rstrip("/")
        for row in catalog_rows:
            path = str((row or {}).get("path") or "")
            if not path:
                continue
            # A `body` entry is the miner's placeholder for "this route takes a
            # JSON body", not a query-param name -- never put it on the query
            # string (it would manufacture a phantom `?body=` param that the
            # target does not read, and bind battery templates to it).
            qs = [p for p in ((row or {}).get("params") or [])
                  if str(p).lower() not in _CATALOG_BODY_PLACEHOLDERS]
            url = _cbase + "/" + path.lstrip("/")
            if qs:
                url += ("&" if "?" in url else "?") + "&".join(f"{p}=" for p in qs)
            if not gate.allows(url):
                continue
            rec = from_url(url, method=str((row or {}).get("method") or "GET").upper(),
                           source="js_catalog")
            if rec is not None:
                records.append(rec)
                catalog_count += 1

    harvested = len(records)
    merge_stats: dict = {}
    out = merge(records, stats=merge_stats)
    if stats is not None:
        stats["by_source"] = dict(by_source, ffuf=ffuf_found, crawl=capture_count,
                                  js_catalog=catalog_count)
        stats["dispatch_failed"] = dispatch_failed
        stats["dispatch_refused"] = dispatch_refused
        stats["ffuf_calls"] = ffuf_calls
        # R1 point vi: the real volume ffuf's own dispatches were charged
        # against the pacer (not just the dispatch count) -- the number an
        # operator should check to confirm the flood is actually bounded,
        # kept distinct from `paced_waits_s` (the TIME spent waiting, not
        # the volume that caused the wait).
        stats["ffuf_requests_launched"] = ffuf_requests_launched
        stats["harvested"] = harvested
        stats["gate_denied"] = len(denied_urls)
        stats["hosts_gate_denied"] = _archive_stats.get("hosts_gate_denied", 0)
        stats["hosts_invalid"] = _archive_stats.get("hosts_invalid", 0)
        stats["merge"] = merge_stats
    return out
