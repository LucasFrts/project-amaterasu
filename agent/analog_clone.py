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

    _env = dict(env if env is not None else os.environ)
    # CRITICAL IP-COVER: the host has NO VPN, so a host-side `git clone` to
    # github.com would go out on the operator's real IP. The only host cover is
    # the published haproxy CONNECT proxy (same one js_api_miner uses). Inject it
    # into git's env for any non-off egress; git/libcurl tunnels TLS+DNS through
    # CONNECT, so github never sees the host IP and no DNS pre-resolves on the
    # host. Without this the analog clone silently leaks (see memory
    # project_burp_egress_ip_leak / project_strix_egress_ip_leak).
    if egress != "off":
        proxy = os.environ.get("AMATERASU_BROWSER_PROXY", "http://127.0.0.1:8888")
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                  "http_proxy", "https_proxy", "all_proxy"):
            _env[k] = proxy

    variants = _ref_variants(want)
    # Cache check across ALL ref variants FIRST — a prior run may have recovered
    # the v-prefix alternate, so the templated ref's dir is absent but the alt's
    # is present. Checking only the templated dir re-triggered a clone into an
    # existing dir (git aborts -> None, analog silently lost).
    for cand in variants:
        cand_dest = _dest_for(cache_dir, org_repo, cand)
        if (cand_dest / ".git").exists():
            return cand_dest

    url = f"https://github.com/{org_repo}"
    for cand in variants:
        cand_dest = _dest_for(cache_dir, org_repo, cand)
        argv = ["git", "clone", "--depth", "1", "--branch", cand, url, str(cand_dest)]
        try:
            res = run_fn(argv, env=_env, capture_output=True, text=True, timeout=600)
        except Exception:
            continue
        if getattr(res, "returncode", 1) == 0:
            return cand_dest
    return None
