"""Deterministic concretization of templated `{id}` hunt leads (FIX 5).

The JS-catalog miner collapses every path-param placeholder to a literal `{id}`
(`js_api_miner.normalize_path`), and the hunter does NOT resolve that template:
`rest/basket/{id}` capped at 11 turns without ever reaching the surface, while
the concrete `rest/basket/2` confirmed in 11. So a templated lead is rewritten
here, in code, before dispatch: substitute a real id the capture already saw
(`known_ids_for`), or fall back to a small micro-range (`concretize`).

Pure and injectable: no network, no LLM, never raises (fail-open). The module
does NOT call `crawl.normalize_path` on a templated path: that helper only folds
CONCRETE digit/UUID/hex segments to `:id` and leaves a literal `{id}` untouched.
Instead the lead's placeholder segments are translated to the same `:id`
sentinel here, and then compared against captured instances' normalized paths.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from amaterasu.agent import config

# Same shape as api_version._norm_suffix's placeholder regex: any `{...}` token.
_PLACEHOLDER = re.compile(r"\{[^}]*\}")
_SENTINEL = ":id"


def has_placeholder(url: str) -> bool:
    """True iff `url` still carries a literal `{...}` path placeholder."""
    return isinstance(url, str) and bool(_PLACEHOLDER.search(url))


def _template_path(url: str) -> str:
    """The lead url's path with every placeholder segment folded to `:id`."""
    path = urlsplit(url).path or ""
    return "/".join(_PLACEHOLDER.sub(_SENTINEL, seg) for seg in path.split("/"))


def known_ids_for(url: str, instances: list[dict] | None, *,
                  method: str | None = None, params=None) -> list[str]:
    """Distinct concrete id(s) observed at `url`'s template, most-recent first,
    capped to KNOWN_ID_MAX_PER_LEAD.

    `instances` is the `crawl.instances_to_endpoints()` shape: `{method, path,
    url, params}`. Matching is on the normalized path template (and on method /
    params when the caller supplies them). The id itself is read from the
    captured `url` field, never from the normalized `path`, which only carries
    `:id`. Fail-open: malformed input yields `[]`."""
    try:
        if not has_placeholder(url):
            return []
        tmpl = _template_path(url)
        tmpl_segs = tmpl.split("/")
        ph_idx = [i for i, seg in enumerate(tmpl_segs) if seg == _SENTINEL]
        if not ph_idx:
            return []
        want_method = method.upper() if isinstance(method, str) else None
        want_params = tuple(sorted(params)) if params is not None else None
        ids: list[str] = []
        for inst in reversed(list(instances or [])):      # most recent first
            if not isinstance(inst, dict):
                continue
            if inst.get("path") != tmpl:
                continue
            if want_method is not None and str(inst.get("method", "")).upper() != want_method:
                continue
            if want_params is not None and tuple(sorted(inst.get("params") or [])) != want_params:
                continue
            url_segs = urlsplit(str(inst.get("url", ""))).path.split("/")
            if len(url_segs) != len(tmpl_segs):
                continue
            cand = url_segs[ph_idx[0]]
            if not cand or _PLACEHOLDER.search(cand) or cand in ids:
                continue
            ids.append(cand)
            if len(ids) >= config.KNOWN_ID_MAX_PER_LEAD:
                break
        return ids
    except Exception:
        return []


def concretize_with_ids(url: str, *, known_ids: list[str] | None = None,
                        micro_range: int = config.JS_CATALOG_ID_FALLBACK_RANGE
                        ) -> list[tuple[str, str]]:
    """Same selection/substitution logic as `concretize`, returning `(variant_url,
    id_value)` pairs instead of bare urls — the id the cluster key needs to keep
    concretized variants distinct. An un-templated url yields `(url, None)` (no id).
    `concretize()` is `[u for u, _ in concretize_with_ids(...)]`; this is the one
    implementation.

    Pure string substitution; never raises. A non-string / empty url -> `[]`."""
    try:
        if not isinstance(url, str) or not url:
            return []
        if not has_placeholder(url):
            return [(url, None)]
        if known_ids:
            ids = list(known_ids)[:config.KNOWN_ID_MAX_PER_LEAD]
        else:
            ids = [str(i) for i in range(1, int(micro_range) + 1)]
        out: list[tuple[str, str]] = []
        seen: set[str] = set()
        for idv in ids:
            variant = _PLACEHOLDER.sub(lambda _m, _v=str(idv): _v, url)
            if variant not in seen:
                seen.add(variant)
                out.append((variant, str(idv)))
        return out
    except Exception:
        return []


def concretize(url: str, *, known_ids: list[str] | None = None,
               micro_range: int = config.JS_CATALOG_ID_FALLBACK_RANGE) -> list[str]:
    """Expand a templated url into concrete variants.

    - no placeholder -> `[url]` unchanged (byte-identical fast path)
    - placeholder, known ids -> one url per known id (capped to KNOWN_ID_MAX_PER_LEAD),
      every placeholder occurrence substituted with that same id
    - placeholder, no known ids -> one url per id in `1..micro_range`

    Pure string substitution; never raises. A non-string / empty url -> `[]`."""
    return [u for u, _ in concretize_with_ids(url, known_ids=known_ids,
                                              micro_range=micro_range)]


def diff_id(template_url: str, concrete_url: str) -> str | None:
    """Best-effort: the id segment that replaced `template_url`'s FIRST `{...}`
    placeholder in `concrete_url`. None on any shape mismatch (fail-open — the
    caller's cluster key then falls back to the collapsed template, never raises)."""
    try:
        t_segs = urlsplit(template_url).path.split("/")
        c_segs = urlsplit(concrete_url).path.split("/")
        if len(t_segs) != len(c_segs):
            return None
        for ts, cs in zip(t_segs, c_segs):
            if _PLACEHOLDER.fullmatch(ts):
                return cs
        return None
    except Exception:
        return None
