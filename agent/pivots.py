"""Dynamic hunt worklist: a priority queue of leads the orchestrator pops best-first,
plus pivot extraction that turns probe observations into new leads. Deterministic —
the LLM may *propose* pivots, but every lead is scope-gated, deduped and depth-capped
here before it can be hunted."""
from __future__ import annotations

import heapq
import re as _re
from dataclasses import dataclass, field, replace
from typing import Callable
from urllib.parse import urlparse as _urlparse, parse_qs as _parse_qs, urlsplit as _urlsplit

from amaterasu.agent import config
from amaterasu.agent import lead_concretize as _lead_concretize
from amaterasu.agent.vuln_catalog import normalize_vuln_class


_UUID_RE = _re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_HEXBLOB_RE = _re.compile(r"^[0-9a-fA-F]{12,}$")


def _collapse_segment(seg: str) -> str:
    """One path segment -> ':id' when it is a volatile identifier (all-digits, a UUID,
    or a long hex blob/hash). Leaves named segments like 'v1'/'users' intact, so
    distinct resources and API versions never collapse together."""
    if not seg:
        return seg
    if seg.isdigit() or _UUID_RE.match(seg) or _HEXBLOB_RE.match(seg):
        return ":id"
    return seg


def _endpoint_template(url: str) -> str:
    """Endpoint TEMPLATE for coverage accounting: host + path with volatile id segments
    collapsed; query dropped. Two URLs that differ only by an id share one template."""
    try:
        p = _urlsplit(url)
    except Exception:
        return url                 # fail-open: an unparseable url is its own template
    return p.netloc + "/".join(_collapse_segment(s) for s in p.path.split("/"))


def _cluster_normalize(url: str, param: str, vuln_class: str, *,
                       concretized_id: str | None = None) -> str:
    """Endpoint-TEMPLATE x class fingerprint for near-duplicate dedup: host + path with
    volatile segments collapsed + sorted query param NAMES (values dropped) + the
    lead's injection param + the canonical vuln class. Two leads with this same
    fingerprint are one bug surface and need only one representative hunt.

    A concretized lead's id (`concretized_id`) is folded in: distinct ids (basket/1 vs
    basket/2) are distinct variants and must not collapse, while the SAME id pushed twice
    (resumed run, two producers agreeing) still collapses to one."""
    try:
        p = _urlsplit(url)
    except Exception:
        key = f"{url}|{param}|{vuln_class}"   # fail-open: never drop on a parse error
        return f"{key}|id={concretized_id}" if concretized_id is not None else key
    path = "/".join(_collapse_segment(s) for s in p.path.split("/"))
    names = ",".join(sorted(_parse_qs(p.query).keys()))
    key = f"{p.netloc}{path}?{names}|{param}|{normalize_vuln_class(vuln_class)}"
    return f"{key}|id={concretized_id}" if concretized_id is not None else key


def _looks_like_url(url: str) -> bool:
    """A real endpoint has no whitespace and parses to http(s)://<netloc>. Tool
    help-text / usage lines ("ffuf -u URL", "-oJ out.json", "Usage: ...") that a
    producer mistook for an endpoint fail this and never reach the heap."""
    if not url or url[:1] == "-" or any(c.isspace() for c in url):
        return False
    p = _urlsplit(url)
    return p.scheme in ("http", "https") and bool(p.netloc)


@dataclass(order=True)
class Lead:
    priority: float
    url: str = field(compare=False)
    host: str = field(compare=False)
    param: str = field(default="", compare=False)
    vuln_class: str = field(default="", compare=False)
    seed: dict | None = field(default=None, compare=False)
    case: str = field(default="ranked", compare=False)
    depth: int = field(default=0, compare=False)


def make_lead(*, url: str, host: str, param: str = "", vuln_class: str = "",
              seed: dict | None = None, case: str = "ranked", depth: int = 0,
              signal: bool = False) -> Lead:
    """Build a Lead with its priority precomputed. Lower `priority` pops first
    (heapq is a min-heap), so we negate the score: impact weight + seed confidence
    + the endpoint matrix's rank_boost + a concreteness bonus (a mined/crawled real
    endpoint outranks a bare always-on class baseline) + a small positive-signal bonus.

    Folding rank_boost + concreteness in is what stops generic misconfig baselines
    (info-disclosure/cors/host-header, base_conf 0.3, no concrete endpoint) from
    out-ranking the real mined surface (e.g. a business-logic money endpoint whose
    impact_weight is 0.0 but whose matrix rank_boost is high) — the failure mode where
    the real API got ~1% of the hunt budget."""
    s = seed or {}
    conf = float(s.get("confidence", 0) or 0)
    boost = float(s.get("rank_boost", 0) or 0) * 0.25   # matrix rank (1-3) -> 0.25-0.75
    concrete = 0.4 if s.get("source") in ("js_api_miner", "crawl",
                                           "source_miner", "analog-precise") else 0.0
    score = (config.impact_weight(vuln_class) + conf + boost + concrete
             + (0.25 if signal else 0.0)
             + config.class_priority_delta(normalize_vuln_class(vuln_class)))
    return Lead(priority=-score, url=url, host=host, param=param,
                vuln_class=vuln_class, seed=seed, case=case, depth=depth)


class Worklist:
    """Min-heap of Leads. `push` is the only enqueue path and enforces depth cap,
    scope and dedup (vs already-tested and already-queued keys)."""

    def __init__(self, seeds: list[Lead], *, is_tested: Callable[[str], bool],
                 in_scope: Callable[[str], bool], diversity: bool = True,
                 canonicalize: Callable[[str], str] | None = None,
                 cluster: bool | None = None,
                 concretize: Callable[[str, str], list[str]] | None = None):
        self._is_tested = is_tested
        self._in_scope = in_scope
        # #4: collapse near-duplicate leads (endpoint TEMPLATE x class) to one hunt.
        self._cluster = config.HUNT_LEAD_CLUSTER if cluster is None else cluster
        self._clusters: set[str] = set()
        # Optional deterministic URL correction applied to EVERY lead on the way in
        # (see agent/api_version.py): the hunter invents API versions the target
        # does not serve, and an uncorrected guess costs a whole hunt to 404. Runs
        # before dedup so two spellings of one route collapse to a single lead.
        self._canonicalize = canonicalize
        # FIX 5 fail-safe (agent/lead_concretize.py): expands any `{id}`-templated lead
        # into concrete variants before it can be queued. None -> pre-fix behavior.
        self._concretize = concretize
        self._queued: set[str] = set()
        self._heap: list[Lead] = []
        self._served: dict[str, int] = {}   # vuln_class -> leads already given
        # vuln_class -> {endpoint template: serves}. Counts (not a bare set) so a
        # deferred lead in pop_wave can be un-recorded without clearing a template
        # another lead still holds. Distinct templates = len() of the inner dict.
        self._served_eps: dict[str, dict[str, int]] = {}
        self._diversity = diversity
        for lead in seeds:
            self.push(lead)

    def _allowance(self, vc: str) -> int:
        """Coverage slots for a class in the coverage phase: HIGH_VALUE_CLASSES
        (PB2a) get COVERAGE_SLOTS_HIGH_VALUE, everything else gets 1. Normalize the
        membership test so a non-canonical alias still earns the reserve (FF-3)."""
        canon = normalize_vuln_class(vc)
        return (config.COVERAGE_SLOTS_HIGH_VALUE
                if canon in config.HIGH_VALUE_CLASSES else 1)

    def _endpoint_allowance(self, vc: str) -> int:
        """Distinct endpoint templates a class may serve in the coverage phase. The
        generic floor bucket gets COVERAGE_ENDPOINTS_GENERIC; every other class gets
        COVERAGE_ENDPOINTS_PER_CLASS, or its HIGH_VALUE slot count if that is larger."""
        if normalize_vuln_class(vc) == "generic":
            return config.COVERAGE_ENDPOINTS_GENERIC
        return max(config.COVERAGE_ENDPOINTS_PER_CLASS, self._allowance(vc))

    def _covered(self, vc: str) -> bool:
        return len(self._served_eps.get(vc, {})) >= self._endpoint_allowance(vc)

    def _record(self, lead: Lead) -> None:
        """Charge a served lead to its class and to its endpoint template."""
        vc = lead.vuln_class
        self._served[vc] = self._served.get(vc, 0) + 1
        eps = self._served_eps.setdefault(vc, {})
        t = _endpoint_template(lead.url)
        eps[t] = eps.get(t, 0) + 1

    def _unrecord(self, lead: Lead) -> None:
        """Undo _record for a lead returned unhunted to the heap (pop_wave deferral)."""
        vc = lead.vuln_class
        self._served[vc] = max(0, self._served.get(vc, 0) - 1)
        eps = self._served_eps.get(vc, {})
        t = _endpoint_template(lead.url)
        if t in eps:
            eps[t] -= 1
            if eps[t] <= 0:
                del eps[t]

    def key(self, lead: Lead) -> str:
        return f"{lead.url}|{lead.param}|{lead.vuln_class}"

    def push(self, lead: Lead) -> bool:
        if lead is None or not lead.url or not lead.host:
            return False
        if self._canonicalize is not None:
            try:
                fixed = self._canonicalize(lead.url)
            except Exception:
                fixed = None          # fail-open: a bad catalog must not drop leads
            if fixed and fixed != lead.url:
                lead = replace(lead, url=fixed)
        if not _looks_like_url(lead.url):
            return False
        if self._concretize is not None and _lead_concretize.has_placeholder(lead.url):
            # FIX 5 fail-safe: a templated `{id}` url never reaches the heap. Each
            # concrete variant runs through the single-lead path, so depth cap / scope /
            # dedup / cluster all apply per variant.
            try:
                variants = self._concretize(lead.url, lead.host) or []
            except Exception:
                return self._push_one(lead)   # fail-open: today's behavior
            accepted = False
            for u in variants:
                # Stamp the concrete id so the cluster key keeps each variant distinct.
                cid = _lead_concretize.diff_id(lead.url, u)
                new_seed = {**(lead.seed or {}), "concretized": True,
                            "concretized_id": cid}
                if self._push_one(replace(lead, url=u, seed=new_seed)):
                    accepted = True
            return accepted
        return self._push_one(lead)

    def _push_one(self, lead: Lead) -> bool:
        if lead.depth > config.PIVOT_DEPTH_CAP:
            return False
        if not self._in_scope(lead.host):
            return False
        k = self.key(lead)
        if k in self._queued or self._is_tested(k):
            return False
        if self._cluster:
            # Drop a near-duplicate of a lead already queued this run: same endpoint
            # template x class x injection param is one bug surface (the first-seen
            # lead is the representative hunt). Exact-key dedup above still persists
            # across runs via is_tested; this is the in-run breadth collapse.
            cid = ((lead.seed or {}).get("concretized_id")
                   if isinstance(lead.seed, dict) else None)
            ck = _cluster_normalize(lead.url, lead.param, lead.vuln_class,
                                    concretized_id=cid)
            if ck in self._clusters:
                return False
            self._clusters.add(ck)
        self._queued.add(k)
        heapq.heappush(self._heap, lead)
        return True

    def pop(self) -> Lead | None:
        if not self._heap:
            return None
        if not self._diversity:
            return heapq.heappop(self._heap)
        # PREEMPTION: any lead whose case is in QUOTA_EXEMPT_CASES ("cve" confirmed /
        # "pivot" live-spawned) bypasses breadth coverage and pops best-first among
        # exempt leads — regardless of a more-negative-priority COLD seed elsewhere
        # in the heap (a high impact_weight already yields a very negative priority,
        # so checking only the heap root would let a cold high-impact seed block an
        # exempt lead from ever preempting; scan the whole heap instead). Keys on
        # case, NOT absolute priority (see config.QUOTA_EXEMPT_CASES).
        exempt = [l for l in self._heap if l.case in config.QUOTA_EXEMPT_CASES]
        if exempt:
            chosen = min(exempt, key=lambda l: l.priority)
            self._heap = [l for l in self._heap if l is not chosen]   # identity-safe
            heapq.heapify(self._heap)
            self._record(chosen)
            return chosen
        # COVERAGE PHASE: while any class is under its endpoint allowance (see
        # _endpoint_allowance), pop the BEST remaining lead of an uncovered class whose
        # endpoint template has not yet been served for that class — each distinct route
        # of a class earns its own slot. Else fall through to best-first depth.
        unserved = [l for l in self._heap
                    if not self._covered(l.vuln_class)
                    and _endpoint_template(l.url)
                    not in self._served_eps.get(l.vuln_class, {})]
        if not unserved:
            lead = heapq.heappop(self._heap)
            self._record(lead)
            return lead
        # always-on baseline is the LOWEST coverage tier: serve every real
        # (non-baseline) unserved class before any baseline class, so a real
        # low-impact seeded lead is never starved by a speculative baseline probe.
        real_unserved = [l for l in unserved
                         if l.case not in config.BASELINE_COVERAGE_CASES]
        pool = real_unserved or unserved
        # Breadth first: a class with no served route yet beats an extra route of a class
        # already served, so every class still gets its first slot before any class
        # deepens (the Spec 3 invariant). Extra per-endpoint routes come after.
        fresh = [l for l in pool if self._served.get(l.vuln_class, 0) == 0]
        chosen = min(fresh or pool, key=lambda l: l.priority)
        self._heap = [l for l in self._heap if l is not chosen]   # identity-safe
        heapq.heapify(self._heap)
        self._record(chosen)
        return chosen

    def pop_wave(self, width: int) -> list["Lead"]:
        """Pop up to `width` leads of DISTINCT vuln_class for one parallel wave, using
        the same diversity/quota discipline as pop(). Same-class leads encountered
        while filling a wave are deferred (re-queued) so a later pop still serves them.
        Returns fewer than `width` when the worklist can't supply that many distinct
        classes. Never returns two leads of the same class in one wave."""
        wave: list[Lead] = []
        seen_classes: set[str] = set()
        deferred: list[Lead] = []
        while len(wave) < max(1, width):
            lead = self.pop()
            if lead is None:
                break
            vc = lead.vuln_class or ""
            if vc in seen_classes:
                # this lead is going back to the heap UNHUNTED — undo the coverage
                # slot pop() just charged to its class, else deferrals silently exhaust
                # a high-value class's allowance (PB2a reserve leak).
                self._unrecord(lead)
                deferred.append(lead)      # same class this wave — serve it later
                continue
            if deferred and lead.case in config.BASELINE_COVERAGE_CASES:
                # a real class's lead was deferred earlier THIS wave (its coverage
                # is still open, just invisible to pop() while sitting in `deferred`
                # instead of the heap) — don't let a lowest-tier baseline lead jump
                # the queue ahead of it. End the wave short; the deferred real lead
                # is visible again (and served) on the next pop_wave/pop call.
                self._unrecord(lead)
                deferred.append(lead)
                break
            seen_classes.add(vc)
            wave.append(lead)
        for lead in deferred:
            heapq.heappush(self._heap, lead)   # key already in _queued; direct re-push
        return wave

    def __len__(self) -> int:
        return len(self._heap)

    def reprioritize(self, *, boost_class: str = "", drop_classes=None,
                     boost_bonus: float = 1.0) -> int:
        """Re-order the queue from a Strategist theory: kill deprioritized-class
        leads (their keys stay in _queued so they never re-enqueue) and pull the
        focus class to the front. Deterministic; does not change scope/tested."""
        drop = {c.strip().lower() for c in (drop_classes or set())}
        boost = (boost_class or "").strip().lower()
        killed = 0
        kept: list[Lead] = []
        for lead in self._heap:
            vc = (lead.vuln_class or "").strip().lower()
            if vc in drop:
                killed += 1
                continue                       # dropped; key remains in _queued
            if boost and vc == boost:
                lead.priority -= boost_bonus   # smaller => pops earlier (min-heap)
            kept.append(lead)
        heapq.heapify(kept)
        self._heap = kept
        return killed


# High-signal response markers → derived vuln class on the SAME input.
_STACK_RE = _re.compile(r"SQLSTATE|java\.sql\.|ORA-\d{5}|SQLException", _re.I)
_TRACE_RE = _re.compile(r"Traceback \(most recent call last\)|at java\.|\.rb:\d+:in", _re.I)
_LOCATION_RE = _re.compile(r"^location:\s*(\S+)", _re.I | _re.M)


def _host(url: str) -> str:
    try:
        return _urlparse(url).netloc.split("@")[-1].split(":")[0]
    except Exception:
        return ""


def _pivot_entries(reply_data) -> list:
    """The proposed pivots, from either reply shape.

    A hunt reply is a JSON ARRAY of candidates, so a dict-only reader saw nothing
    on every real hunt — the queue ran 26 laps in one run and enqueued zero leads.
    Accept a `pivots` key on the reply object AND on any element of an array reply
    (the hunter appends `{"pivots": [...]}` as a trailing element)."""
    if isinstance(reply_data, dict):
        return list(reply_data.get("pivots") or [])
    out: list = []
    for item in (reply_data or []) if isinstance(reply_data, list) else []:
        if isinstance(item, dict):
            out.extend(item.get("pivots") or [])
    return out


def from_agent(reply_data, parent: Lead) -> list[Lead]:
    """Build child Leads from an agent-proposed `pivots` array. Off-host leads are
    kept (push-time scope gate rejects them); only non-dict / url-less entries drop."""
    out: list[Lead] = []
    for p in _pivot_entries(reply_data):
        if not isinstance(p, dict):
            continue
        url = str(p.get("url", "")).strip()
        if not url:
            continue
        out.append(make_lead(url=url, host=_host(url),
                             param=str(p.get("param", "")), vuln_class=str(p.get("vuln_class", "")),
                             case="pivot", depth=parent.depth + 1, signal=True))
    return out


def _reflected_params(parent: Lead, body: str) -> list[Lead]:
    """If a query-param value of the parent URL is echoed verbatim in the body,
    that param is a reflection lead (xss/ssti)."""
    leads: list[Lead] = []
    qs = _parse_qs(_urlparse(parent.url).query)
    for name, vals in qs.items():
        for v in vals:
            if len(v) >= 6 and v in body:
                leads.append(make_lead(url=parent.url, host=parent.host, param=name,
                                       vuln_class="xss", case="pivot",
                                       depth=parent.depth + 1, signal=True))
                break
    return leads


def extract_pivots(responses: list[str], parent: Lead) -> list[Lead]:
    """Deterministic scan of probe response text for new high-signal surface.
    Wrapped so a malformed response never aborts the host."""
    leads: list[Lead] = []
    for resp in responses or []:
        try:
            body = str(resp or "")
            leads += _reflected_params(parent, body)
            if _STACK_RE.search(body):
                leads.append(make_lead(url=parent.url, host=parent.host, param=parent.param,
                                       vuln_class="sqli", case="pivot",
                                       depth=parent.depth + 1, signal=True))
            if _TRACE_RE.search(body):
                leads.append(make_lead(url=parent.url, host=parent.host, param=parent.param,
                                       vuln_class="rce", case="pivot",
                                       depth=parent.depth + 1, signal=True))
            for m in _LOCATION_RE.finditer(body):
                loc = m.group(1).strip()
                if loc.startswith("http") and _host(loc) == parent.host:
                    leads.append(make_lead(url=loc, host=parent.host, vuln_class="",
                                           case="pivot", depth=parent.depth + 1))
        except Exception:
            continue
    return leads


def lateral_discovery(parent: Lead) -> list[Lead]:
    """Deterministic 'lateral discovery checklist' (pentest-playbook): when a lead is
    exhausted, spawn sibling-surface leads on the same host — parent-dir siblings and
    the standard admin/api/debug variants — so the hunt pivots vector instead of
    brute-forcing one dead lead. Scope + dedup are enforced at Worklist.push."""
    out: list[Lead] = []
    try:
        pr = _urlparse(parent.url)
        base = f"{pr.scheme}://{pr.netloc}"
        for sib in config.LATERAL_SIBLING_PATHS:
            out.append(make_lead(url=base + sib, host=parent.host, vuln_class="",
                                 case="pivot", depth=parent.depth + 1))
    except Exception:
        return []
    return out


def merge(agent_leads: list[Lead], extracted: list[Lead]) -> list[Lead]:
    """Combine agent + extracted leads, dedup by (url, param, vuln_class).
    Agent-proposed leads win ties (richer intent)."""
    out: dict[tuple, Lead] = {}
    for lead in list(extracted) + list(agent_leads):   # agent applied last → wins
        out[(lead.url, lead.param, lead.vuln_class)] = lead
    return list(out.values())
