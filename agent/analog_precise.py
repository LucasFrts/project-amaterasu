"""Phase 2 — precise source-analog seam.

From a host's fingerprint, resolve the exact upstream repo+ref the target runs,
clone it (egress-routed), mine it with the Phase-1 miner, and emit hunt surface
items whose URLs target the REAL host (the analog gives the route/sink SHAPE; the
live hunt still demonstrates the PoC against the real target). Always-on when the
fingerprint resolves a catalog product; skipped under `--sandbox`. Fail-open
everywhere.
"""
from __future__ import annotations

from amaterasu.agent.analog_catalog import resolve_repo as _resolve_repo
from amaterasu.agent.analog_clone import clone_analog as _clone_analog
from amaterasu.agent.source_miner import (mine_source as _mine_source,
                                          source_catalog_to_surface as _convert)


def _pick_product(fp: dict, resolve_fn):
    """First fingerprinted product that has a catalog entry (the versions dict is
    unordered, so iterate and take the first resolvable — not a blind 'top')."""
    versions = ((fp or {}).get("server", {}) or {}).get("versions", {}) or {}
    for product, version in versions.items():
        ref = resolve_fn(product, version)
        if ref:
            return product, ref
    return None, None


def analog_precise_surface(fp, host, *, base_url, sandbox, egress, cache_dir,
                           resolve_fn=_resolve_repo, clone_fn=_clone_analog,
                           mine_fn=_mine_source, convert_fn=_convert,
                           loopback_fn=None, elog=None) -> list[dict] | None:
    """fingerprint -> precise-analog hunt surface (or None). Reading a resolved
    analog is a source read (the Phase-1 `source_read` provenance covers it);
    `--sandbox` skips the whole path."""
    if sandbox:
        return None
    _product, ref = _pick_product(fp, resolve_fn)
    if not ref:
        return None
    try:
        path = clone_fn(ref, cache_dir=cache_dir, egress=egress, loopback_fn=loopback_fn)
    except Exception:
        path = None
    if not path:
        return None
    try:
        catalog = mine_fn(path)
        surface, _class_only = convert_fn(catalog, host, base_url=base_url)
    except Exception as exc:
        print(f"analog-precise: mining {ref.get('org_repo')} failed ({exc!r})")
        return None
    tag = f"{ref['org_repo']}@{ref['ref']}"
    for it in surface:
        it["source"] = "analog-precise"
        it["analog_repo"] = tag
    if elog is not None:
        try:
            elog.subsystem("analog_precise", repo=tag, leads=len(surface))
        except Exception:
            pass
    print(f"analog-precise: {tag} -> {len(surface)} leads (urls target {host})")
    return surface or None
