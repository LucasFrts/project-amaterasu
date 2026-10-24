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

from amaterasu.agent.corpus import injection_points
from amaterasu.agent.param_patterns import BUCKETS, classify, rank_key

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
    ascending = best first: echoed before not, then `rank_key` (already
    orders classified ahead of unclassified, more specific ahead of less),
    then a stable insertion-order tiebreak so two runs never reorder ties."""
    classified: list[tuple[tuple, dict]] = []
    generic: list[tuple[tuple, dict]] = []
    idx = 0
    for row in rows:
        if not row.get("live"):
            continue
        record = row.get("record")
        if record is None:
            continue
        param_echo = bool(row.get("param_echo"))
        for inject_at, param in injection_points(record):
            buckets = classify(param, url=record.url)
            if buckets:
                vuln_class = buckets[0]
                tier = BUCKETS.index(vuln_class)
            else:
                vuln_class = "generic"
                tier = _GENERIC_TIER
            priority = (0 if param_echo else 1, rank_key(param, url=record.url), idx)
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


def rank_corpus(rows: list[dict], *, budget: int, tail_fraction: float = 0.15) -> list[dict]:
    """Rank every live row's injection points and truncate to `budget`.

    A `tail_fraction` share of the budget is reserved for unbucketed
    ("generic") items so an unusual param name is sampled, never dropped
    wholesale (spec sec 1.5), and truncation round-robins by URL so one
    endpoint with many params cannot eat the whole budget."""
    if budget <= 0:
        return []

    classified, generic = _expand(rows)

    tail_budget = min(len(generic), int(budget * tail_fraction)) if generic else 0
    main_budget = budget - tail_budget

    classified_selected = _round_robin_select(classified, main_budget)
    leftover = main_budget - len(classified_selected)
    if leftover > 0:
        tail_budget += leftover
    generic_selected = _round_robin_select(generic, tail_budget)

    return [item for _, item in classified_selected] + [item for _, item in generic_selected]
