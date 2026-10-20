"""Deterministic product -> upstream GitHub repo + git ref map (Phase 2).

The fingerprint names the product + version (`fp["server"]["versions"]`); this
table turns a `(product, version)` into the exact `org/repo` and git tag to
clone, so the analog miner reads the SAME code the target runs. Pure + table
-driven — adding a product is one entry. Unknown product or missing version ->
None (a precise analog must pin a ref; without a version we cannot).
"""
from __future__ import annotations

# product (normalized lower) -> (org/repo, ref template). `{v}` is the raw
# version string from the fingerprint. Seeded with bug-bounty-common OSS; the
# builder extends. Kibana/Elastic first (the grounding SSRF case).
_CATALOG: dict[str, tuple[str, str]] = {
    "kibana": ("elastic/kibana", "v{v}"),
    "elasticsearch": ("elastic/elasticsearch", "v{v}"),
    "grafana": ("grafana/grafana", "v{v}"),
    "gitlab": ("gitlabhq/gitlabhq", "v{v}"),
    "jenkins": ("jenkinsci/jenkins", "jenkins-{v}"),
    "keycloak": ("keycloak/keycloak", "{v}"),
    "discourse": ("discourse/discourse", "v{v}"),
    "wordpress": ("WordPress/WordPress", "{v}"),
    "nextcloud": ("nextcloud/server", "v{v}"),
    "gitea": ("go-gitea/gitea", "v{v}"),
}


def resolve_repo(product: str, version: str | None) -> dict | None:
    """`(product, version)` -> {"org_repo", "ref"} or None.

    None when the product is not in the catalog, or when `version` is falsy (a
    precise analog must pin an exact ref — an unpinned default-branch clone would
    mine code the target does not run). `clone_analog` handles a templated ref
    that does not exist (near-miss recovery via ls-remote)."""
    key = (product or "").strip().lower()
    if not version or key not in _CATALOG:
        return None
    org_repo, template = _CATALOG[key]
    return {"org_repo": org_repo, "ref": template.format(v=str(version).strip())}
