"""Two-tier recall: merge RunMemory + TargetMemory nearest-first, tag tier, flag
a durable (target) hit stale when the app fingerprint moved on (spec §2.2, §6).
Staleness never suppresses — it only annotates for the caller to re-check."""
from __future__ import annotations

from amaterasu.agent.config import RECALL_K


def _safe_search(store, query, k):
    if store is None:
        return []
    try:
        return list(store.search(query, k))
    except Exception as exc:
        print(f"memory recall: store search failed ({exc}) — empty")
        return []


def recall(query, *, run_store, target_store=None, k=RECALL_K,
           current_app_fingerprint=""):
    rows = []
    for row in _safe_search(run_store, query, k):
        rows.append({**row, "tier": "run", "stale": False})
    for row in _safe_search(target_store, query, k):
        stale = bool(current_app_fingerprint) and \
            row.get("app_fingerprint", "") != current_app_fingerprint
        rows.append({**row, "tier": "target", "stale": stale})
    rows.sort(key=lambda r: r.get("distance", 1.0))
    return rows[:k]
