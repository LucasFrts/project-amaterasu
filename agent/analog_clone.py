"""Egress-routed shallow clone of a resolved analog repo into a local cache.

The ONLY new outbound Phase 2 adds is this clone to github.com (a third party,
NOT the target). It routes through the egress proxy for IP cover (the host has
NO VPN); under `--egress off` on a non-loopback run it is skipped (never a bare
-IP fetch), the same rule the JS-catalog miner uses. Fail-open: any error ->
None, and the hunt proceeds on the live surface. Clones are cached + reused.
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path


def _dest_for(cache_dir, org_repo: str, ref: str) -> Path:
    slug = org_repo.replace("/", "-") + "-" + ref.replace("/", "-")
    return Path(cache_dir) / slug


def _ref_variants(ref: str) -> list[str]:
    """The templated ref first, then the v-prefix toggle (the common tag
    mismatch: `v9.5.5` vs `9.5.5`). A fuller nearest-tag recovery via
    `git ls-remote` is a documented extension."""
    out = [ref]
    alt = ref[1:] if ref.startswith("v") else "v" + ref
    if alt not in out:
        out.append(alt)
    return out


def clone_analog(ref: dict, *, cache_dir, run_fn=subprocess.run, egress: str = "proxy",
                 loopback_fn=None, env: dict | None = None) -> Path | None:
    """Shallow-clone `ref={org_repo, ref}` into `cache_dir`, over egress. Returns
    the local path, or None (skip / fail-open). Reuses an existing clone."""
    if not ref or not ref.get("org_repo") or not ref.get("ref"):
        return None
    loopback = (loopback_fn() if loopback_fn is not None else False)
    if egress == "off" and not loopback:
        return None                       # no bare-IP fetch to github

    org_repo, want = ref["org_repo"], ref["ref"]
    dest = _dest_for(cache_dir, org_repo, want)
    if (dest / ".git").exists():
        return dest                       # cached from a prior run

    _env = dict(env if env is not None else os.environ)
    # git honors http(s)_proxy; the egress proxy is a CONNECT proxy so github's
    # TLS + DNS tunnel through it (no host-side pre-resolution leak).
    url = f"https://github.com/{org_repo}"
    for cand in _ref_variants(want):
        cand_dest = _dest_for(cache_dir, org_repo, cand)
        argv = ["git", "clone", "--depth", "1", "--branch", cand, url, str(cand_dest)]
        try:
            res = run_fn(argv, env=_env, capture_output=True, text=True, timeout=600)
        except Exception:
            continue
        if getattr(res, "returncode", 1) == 0:
            return cand_dest
    return None
