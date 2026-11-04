"""Assemble the ranked corpus (Task 5,
docs/superpowers/plans/2026-10-24-request-corpus-pipeline.md).

Consumes the probe rows (Task 4's shape, `agent/corpus_probe.py`) and turns
every live `RequestRecord` into one or more ranked injection-point items —
`(inject_at, param)` pairs (`agent/corpus.py:injection_points`) bucketed by
vuln class (`agent/param_patterns.py:classify`) — then truncates to a budget
without letting bucketing degenerate into a filter (spec sec 1.5) or letting
one endpoint with many params consume the whole budget.

This module is pure: no network, no `send_fn`. It only ranks and truncates
rows a prior stage already probed.
"""
from __future__ import annotations

from typing import Any

from amaterasu.agent.corpus import _SYNTHESIZED_HEADER_POINTS, injection_points
from amaterasu.agent.param_patterns import BUCKETS, classify, rank_key

# Probe-time placeholder header points (`corpus.injection_points` synthesizes
# these on every record); they carry no captured value and no param semantics.
_SYNTHESIZED_POINT_NAMES = frozenset(n.lower() for n in _SYNTHESIZED_HEADER_POINTS)

# Not in config.py on purpose — a sibling task (recon_dispatch/orchestrator
# wiring) owns that file this wave; it may re-export this default.
CORPUS_BUDGET_PER_HOST: int = 1200

_GENERIC_TIER = len(BUCKETS)


def _why(vuln_class: str, inject_at: str, param: str, param_echo: bool) -> str:
    # `inject_at` is itself "param" on the common case, so folding in the
    # literal word "param" too used to render "... match on param param
    # '<name>'" (finding #9) — say where the match landed without the
    # duplicated word, for every `inject_at` value.
    base = f"{vuln_class} match on {inject_at} '{param}'"
    return f"{base} (echoed)" if param_echo else base


def _expand(rows: list[dict]) -> tuple[list[tuple[tuple, dict]], list[tuple[tuple, dict]]]:
    """Expand every live row into (priority, item) pairs, split into the
    classified pool and the generic (unbucketed) pool. `priority` sorts
    ascending = best first, in the order the plan's Task 5 step 3 specifies:
    bucket `tier` first, then echoed-before-not, then `rank_key` (more
    specific ahead of less), then a stable insertion-order tiebreak so two
    runs never reorder ties.

    `tier` leads the tuple on purpose (finding #3/#12 of the 2026-10-24
    round-1 review): `param_echo` is a per-ROW flag, computed from one
    record's own response, so without `tier` ahead of it a single echoed
    query param on a record promotes every injection point on THAT record —
    including a weak xss reflection — above a non-echoed idor/ssrf on a
    different record, inverting the class-priority ordering this module is
    named for. A real vuln class beats a reflection coincidence; among ties
    in the same class, the echoed one still wins."""
    classified: list[tuple[tuple, dict]] = []
    generic: list[tuple[tuple, dict]] = []
    idx = 0
    for row in rows:
        # R4(b): an "inconclusive" row (400/429/5xx -- real surface
        # evidence, not absence of it) stays in the corpus alongside a
        # confirmed-live one, just ranked below it (see the `inconclusive`
        # priority component below) -- only a genuinely dead/refused row
        # (verdict neither "live" nor "inconclusive") is dropped here.
        inconclusive = row.get("verdict") == "inconclusive"
        if not row.get("live") and not inconclusive:
            continue
        record = row.get("record")
        if record is None:
            continue
        param_echo = bool(row.get("param_echo"))
        for inject_at, param in injection_points(record):
            # `classify` keys purely on the point's NAME and ignores
            # `inject_at`, so the synthesized host-header probe points get
            # relabeled by pure coincidence: "Host" contains "host" -> ssrf
            # (tier 2), "X-Forwarded-Host" -> open-redirect (tier 4). Both are
            # wrong, and an ssrf/open-redirect `class_profile` battery template
            # would then bind to the point and fire that class's payloads into
            # a request header. No BUCKETS entry covers host-header-injection,
            # so these belong in the generic tail -- sampled, never dropped
            # wholesale, and never jumping a real param's bucket. Pinned by
            # `test_synthesized_host_header_points_are_not_classified_by_param_name`.
            if inject_at == "header" and param.lower() in _SYNTHESIZED_POINT_NAMES:
                buckets = []
            else:
                buckets = classify(param, url=record.url)
            if buckets:
                vuln_class = buckets[0]
                tier = BUCKETS.index(vuln_class)
            else:
                vuln_class = "generic"
                tier = _GENERIC_TIER
            priority = (tier, 1 if inconclusive else 0, 0 if param_echo else 1,
                       rank_key(param, url=record.url), idx)
            item = {
                "record": record,
                "inject_at": inject_at,
                "param": param,
                "vuln_class": vuln_class,
                "tier": tier,
                "why": _why(vuln_class, inject_at, param, param_echo),
            }
            idx += 1
            (generic if vuln_class == "generic" else classified).append((priority, item))
    classified.sort(key=lambda pair: pair[0])
    generic.sort(key=lambda pair: pair[0])
    return classified, generic


def _round_robin_select(pool: list[tuple[tuple, dict]], n: int) -> list[tuple[tuple, dict]]:
    """Pick up to `n` entries from `pool` (already sorted best-first), one
    per distinct URL per pass, so a single endpoint with many params cannot
    consume the whole allocation while a different endpoint starves."""
    if n <= 0 or not pool:
        return []
    groups: dict[str, list[tuple[tuple, dict]]] = {}
    order: list[str] = []
    for entry in pool:
        url = entry[1]["record"].url
        if url not in groups:
            groups[url] = []
            order.append(url)
        groups[url].append(entry)

    selected: list[tuple[tuple, dict]] = []
    while len(selected) < n:
        progressed = False
        for url in order:
            bucket = groups[url]
            if not bucket:
                continue
            selected.append(bucket.pop(0))
            progressed = True
            if len(selected) >= n:
                break
        if not progressed:
            break
    selected.sort(key=lambda pair: pair[0])
    return selected


def _interleave(classified: list[dict], generic: list[dict], tail_fraction: float) -> list[dict]:
    """Splice the reserved generic tail THROUGHOUT the returned list instead
    of appending it after every classified item (finding #10): a downstream
    consumer that truncates this list further — the battery executor sends
    only its own `DEFAULT_MAX_SCENARIOS` (100) regardless of how many
    scenarios it is handed — would otherwise never reach a tail item sitting
    past position ~1150 of a 1200-item corpus, making the spec sec 1.5
    reservation cosmetic: reserved in the returned list, never in the actual
    traffic. One generic item is spliced in roughly every `1 / tail_fraction`
    classified items, so the reservation survives any prefix truncation, not
    just the one this function itself applies."""
    if not generic:
        return classified
    if not classified:
        return generic
    step = max(1, round(1 / tail_fraction)) if tail_fraction > 0 else len(classified) + 1
    out: list[dict] = []
    gi = 0
    for i, item in enumerate(classified):
        out.append(item)
        if (i + 1) % step == 0 and gi < len(generic):
            out.append(generic[gi])
            gi += 1
    out.extend(generic[gi:])
    return out


def rank_corpus(rows: list[dict], *, budget: int, tail_fraction: float = 0.15,
                 stats: dict | None = None) -> list[dict]:
    """Rank every live row's injection points and truncate to `budget`.

    A `tail_fraction` share of the budget is reserved for unbucketed
    ("generic") items so an unusual param name is sampled, never dropped
    wholesale (spec sec 1.5), and truncation round-robins by URL so one
    endpoint with many params cannot eat the whole budget. The reserved
    share is interleaved through the output (`_interleave`), not appended
    after it, so it is still reachable after a downstream truncation.

    `stats`, when given, is filled in place with this call's own expansion
    counts -- `candidates` (every live injection point expanded, bucketed or
    not), `selected` (what actually made it past the budget, == len of the
    return value), `dropped_over_budget` (`candidates - selected`),
    `by_bucket` (selected count per non-generic `vuln_class`) and
    `generic_tail` (selected count whose `vuln_class == 'generic'`) -- the
    one source of truth for these counts (Task 9, request-corpus-pipeline
    plan): a caller must read them here rather than re-deriving
    `dropped_over_budget` by re-running `corpus.injection_points` over the
    live rows a second time, which duplicates this module's own selection
    logic and silently drifts the moment `_expand` changes it."""
    if stats is not None:
        stats.clear()
        stats.update({"candidates": 0, "selected": 0, "dropped_over_budget": 0,
                      "by_bucket": {}, "generic_tail": 0})

    if budget <= 0:
        return []

    classified, generic = _expand(rows)
    if stats is not None:
        stats["candidates"] = len(classified) + len(generic)

    tail_budget = min(len(generic), int(budget * tail_fraction)) if generic else 0
    main_budget = budget - tail_budget

    classified_selected = _round_robin_select(classified, main_budget)
    leftover = main_budget - len(classified_selected)
    if leftover > 0:
        tail_budget += leftover
    generic_selected = _round_robin_select(generic, tail_budget)

    classified_items = [item for _, item in classified_selected]
    generic_items = [item for _, item in generic_selected]
    result = _interleave(classified_items, generic_items, tail_fraction)

    if stats is not None:
        by_bucket: dict[str, int] = {}
        generic_tail = 0
        for item in result:
            vuln_class = item.get("vuln_class")
            if vuln_class == "generic":
                generic_tail += 1
            else:
                by_bucket[vuln_class] = by_bucket.get(vuln_class, 0) + 1
        stats["selected"] = len(result)
        stats["by_bucket"] = by_bucket
        stats["generic_tail"] = generic_tail
        stats["dropped_over_budget"] = stats["candidates"] - stats["selected"]

    return result
