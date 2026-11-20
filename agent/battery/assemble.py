"""Assemble a host's battery scenarios from two sources behind one executor:

  1. the seed template library (matched by tech + param/path profile), and
  2. payload_forge, but only for suspected/endpoint-classified classes the
     library did NOT cover, and only while the forge budget admits.

Seed-only (forge_ctx=None) is the zero-LLM path. Forge output is already
mutate/gate/scope-processed upstream, so it is adapted straight to a Scenario
(the executor skips re-gating a forge-sourced scenario).
"""

from __future__ import annotations

import itertools
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable
from urllib.parse import urlparse

from amaterasu.agent import config
from amaterasu.agent import payload_forge as pf
from amaterasu.agent.endpoint_matrix import (
    _CMD_NET_PARAMS,
    _CMD_PARAMS,
    _FILE_PARAMS,
    _REDIRECT_PARAMS,
    _REFLECT_PARAMS,
    _UPLOAD_PARAMS,
    _is_id_param,
    endpoint_vuln_classes,
)
from amaterasu.agent.vuln_catalog import normalize_vuln_class

from . import loader
from .executor import Scenario, to_scenarios

# Reused from endpoint_matrix (not redefined here): the id-prone check
# (`_is_id_param`) plus every injection-prone param-name set it already
# maintains for the crawl/js-catalog matrix. `authz_leads._ID_PARAMS` is a
# narrower subset of the same id-prone idea (no injection-prone names), so
# endpoint_matrix is the one copy we fold `rank_scenarios`'s param-name
# signal onto.
_SIGNAL_PARAMS = (_REDIRECT_PARAMS | _REFLECT_PARAMS | _FILE_PARAMS
                   | _CMD_PARAMS | _CMD_NET_PARAMS | _UPLOAD_PARAMS)


@dataclass
class ForgeCtx:
    provider: object
    ledger: object  # ForgeLedger (needs .admit())
    model: str
    run_agent: Callable
    forge_fn: Callable = pf.forge
    thinking: object | None = None
    # Telemetry identity (additive) — forwarded to forge_fn so a payload_smith
    # dispatch run through the battery path (not yet wired live; _run_battery in
    # orchestrator.py always passes forge_ctx=None today) still carries identity
    # the moment it is. elog is optional: forge_fn already no-ops its own
    # telemetry when elog is None.
    elog: object | None = None
    agent_id: str | None = None


def _base_url(host: str) -> str:
    return host if "://" in host else f"https://{host}"


def scenario_key(s: Scenario, *, host: str, tech_sig: str) -> tuple:
    """Identity for dedup/ranking. Must separate scenarios that hit different
    endpoints/params/injection points even when they share a template+payload
    (a literal-payload template like sqli/error-quote is otherwise identical
    across every endpoint it matches) — url/param/inject_at are the fields
    that actually distinguish one endpoint's probe from another's.
    """
    return (host, normalize_vuln_class(s.vuln_class), s.template_id, s.url,
            s.param or "", s.inject_at, s.payload, tech_sig)


def _has_signal_param(param: str | None) -> bool:
    if not param:
        return False
    p = param.lower()
    return _is_id_param(p) or p in _SIGNAL_PARAMS


def _has_endpoint_params(s: Scenario) -> bool:
    """True if the scenario's own param, or its url's query string, carries at
    least one param — a bare, param-less endpoint (inject_at=path/header with
    no query) ranks below one that actually has something to attack."""
    return bool(s.param) or bool(urlparse(s.url).query)


def rank_scenarios(scenarios: list[Scenario], *, host_tech: dict | None = None) -> list[Scenario]:
    """Rank then round-robin-by-url, highest-value first — a pure, deterministic
    reordering (no truncation here; the caller slices to budget).

    Sort precedence, best first:
      1. template tier (strong before weak)
      2. endpoint value (a scenario whose url/param carries ≥1 param beats one
         that doesn't)
      3. param-name signal (the param is id-prone or injection-prone per
         endpoint_matrix's existing sets)
      4. stable tiebreak on (url, param, template_id) so two runs over the same
         input always produce the same order.

    `host_tech` is accepted for interface symmetry with the rest of the
    battery pipeline (loader/endpoint_matrix all thread it) and as a forward
    extension point; it is not consulted by the sort key itself today — tier
    already reflects the host-tech-aware template match that produced each
    scenario.

    The round-robin-by-url pass (grouping by url in rank order, then taking
    one item per group per round) only helps WITHIN a url: without it, one
    endpoint with many matched templates could spend its own whole share of
    the budget on its weakest templates before trying every strong one.

    Cross-url tail sampling for a corpus-sourced scenario is NOT this
    function's job to re-derive -- `agent/corpus_rank.py`'s `rank_corpus`
    already computed it (bucket tier, param_echo, the §1.5 interleaved
    generic tail), and stamped it onto each corpus-sourced `Scenario` as
    `corpus_rank` (R5, request-corpus-pipeline plan). A scenario with
    `corpus_rank is not None` is therefore pulled OUT of this function's own
    sort/round-robin entirely and placed first, in corpus_rank order --
    re-sorting it by the tuple below would discard that ordering and make
    the bucket priority / param_echo signal / tail reservation it encodes
    have zero effect on what the executor actually sends (precision audit
    P4). Mined-surface scenarios (`corpus_rank is None`) still get the
    tier/signal/round-robin treatment below, unchanged.
    """
    del host_tech  # intentionally unused today — see docstring above

    corpus_scenarios = sorted(
        (s for s in scenarios if s.corpus_rank is not None),
        key=lambda s: s.corpus_rank)
    mined = [s for s in scenarios if s.corpus_rank is None]

    # D8/F6 (Stage-5 correction round): `corpus_scenarios + mined_result`
    # (below) put EVERY corpus-sourced scenario ahead of EVERY mined one --
    # on any host whose corpus produces >=100 scenarios (near-universal with
    # a corpus), the 100-scenario assembly budget (K2: never raised here)
    # is spent entirely on corpus before a single mined scenario is even
    # considered. The mined strong-tier PATH templates (info-disclosure/
    # {actuator-env,git-config,api-docs} -- disclosure classes that fire on
    # a known PATH alone, needing no endpoint/param match at all) are the
    # cheapest, highest-severity deterministic probes in the whole battery,
    # and together with `--content-discovery` defaulting off this removed
    # EVERY live path to them -- a strict regression vs `main`, where they
    # were probed first (tier-strong-first ordering). Reserved ahead of
    # corpus entirely, rather than competing with it for a budget slot or
    # raising the budget (K2): there are at most a handful of them per host
    # (one per path-profile strong template that actually matched), so this
    # costs corpus a negligible, bounded number of slots. Param-bound
    # strong-tier templates (sqli/xss/lfi/...) are NOT reserved here -- they
    # genuinely compete with corpus's own ranked param-based findings for
    # the same endpoints, which is the intended trade-off, not a regression.
    # Reserve at most ONE scenario per path-profile template (its own
    # path_profile may list several fragments, e.g. api-docs' four
    # swagger/openapi paths -- one representative hit is enough signal that
    # the class is worth a human look; the reservation's whole point is
    # "never literally zero", not "send every path_profile variant").
    _path_strong_by_template: dict[str, Scenario] = {}
    for s in sorted(mined, key=lambda s: (s.template_id, s.url)):
        if s.tier == "strong" and s.inject_at == "path":
            _path_strong_by_template.setdefault(s.template_id, s)
    path_strong = sorted(_path_strong_by_template.values(),
                         key=lambda s: (s.template_id, s.url))
    _path_strong_ids = {id(s) for s in path_strong}
    mined = [s for s in mined if id(s) not in _path_strong_ids]

    def key(s: Scenario) -> tuple:
        return (
            0 if s.tier == "strong" else 1,
            0 if _has_endpoint_params(s) else 1,
            0 if _has_signal_param(s.param) else 1,
            s.url, s.param or "", s.template_id,
        )

    ordered = sorted(mined, key=key)
    groups: dict[str, list[Scenario]] = {}
    group_order: list[str] = []
    for s in ordered:
        bucket = groups.setdefault(s.url, [])
        if not bucket:
            group_order.append(s.url)
        bucket.append(s)

    mined_result: list[Scenario] = []
    for round_items in itertools.zip_longest(*(groups[u] for u in group_order)):
        mined_result.extend(item for item in round_items if item is not None)
    return path_strong + corpus_scenarios + mined_result


def _effective_budget(*, budget: int | None, cap: int | None, forge_ctx: ForgeCtx | None) -> int:
    """budget wins when given; else cap when a caller passed it explicitly
    (cap is not None); else the config per-host default (the smaller forge
    variant when a forge_ctx is wired, since each forged scenario costs LLM
    budget, not just send-traffic budget)."""
    if budget is not None:
        return budget
    if cap is not None:
        return cap
    return (config.BATTERY_SCENARIO_BUDGET_FORGE if forge_ctx is not None
            else config.BATTERY_SCENARIO_BUDGET)


def account_enum_scenarios(endpoints: list[dict], *, base_url: str,
                           valid_identifier: str | None,
                           cap: int = 4) -> list[Scenario]:
    """Account/username-enumeration scenarios for auth-adjacent endpoints that
    expose an identifier param, bound to a KNOWN-VALID identifier.

    Produced OUTSIDE the template/loader system (like `authz_leads.detect`): the
    account-enum oracle is a paired valid/invalid existence probe, not a single
    payload the template matcher expresses. READ-ONLY -- every scenario is a GET
    with the identifier swapped into the param, so no password-reset email / state
    change is ever triggered. No valid_identifier -> [] (the executor would
    self-skip anyway; this just avoids assembling dead scenarios -- never
    fabricates an account). Capped to the first `cap` matching endpoints."""
    from .account_enum import is_auth_adjacent_param, is_auth_adjacent_path
    from .oracle import OracleSpec
    if not valid_identifier:
        return []
    out: list[Scenario] = []
    seen: set[tuple] = set()
    for ep in endpoints or []:
        url = ep.get("url")
        path = ep.get("path") or url or ""
        if not url or not is_auth_adjacent_path(path):
            continue
        params = [str(p) for p in (ep.get("params") or [])]
        id_param = next((p for p in params if is_auth_adjacent_param(p)), None)
        if not id_param:
            continue
        key = (url, id_param)
        if key in seen:
            continue
        seen.add(key)
        out.append(Scenario(
            template_id="acct-enum", vuln_class="account-enumeration", tier="weak",
            method="GET", url=url, inject_at="param", param=id_param,
            oracle=OracleSpec(type="account-enum"), valid_identifier=valid_identifier,
            source="library"))
        if len(out) >= cap:
            break
    return out


def assemble(*, host: str, fingerprint: dict, endpoints: list[dict],
             suspected: list[str], in_scope: list[str],
             forge_ctx: ForgeCtx | None = None,
             template_root: Path | None = None,
             budget: int | None = None, cap: int | None = None,
             valid_identifier: str | None = None,
             stats: dict | None = None) -> list[Scenario]:
    base_url = _base_url(host)
    ht = loader.host_tech(fingerprint)
    templates = loader.load_templates(template_root)
    matched = loader.match_templates(templates, host_tech=ht, endpoints=endpoints)
    lib = to_scenarios(matched, base_url=base_url)
    # Account-enumeration scenarios (outside the template system; read-only paired
    # existence probe). Only produced when an operator-controlled valid identifier
    # was plumbed in from the captured session.
    lib = lib + account_enum_scenarios(endpoints, base_url=base_url,
                                       valid_identifier=valid_identifier)
    covered = {normalize_vuln_class(t.vuln_class) for (t, _) in matched}

    # candidate classes for forge gap-fill: suspected ∪ endpoint-classified
    want: list[str] = [normalize_vuln_class(c) for c in (suspected or [])]
    for ep in endpoints:
        for cls, _param, _tier, _rank in endpoint_vuln_classes(ep, ht):
            want.append(normalize_vuln_class(cls))

    forged: list[Scenario] = []
    if forge_ctx is not None:
        seen_classes: set[str] = set()
        for cls in want:
            if cls in covered or cls in seen_classes or cls == "generic":
                continue
            seen_classes.add(cls)
            if not forge_ctx.ledger.admit():
                break
            item = {"vuln_class": cls, "host": host,
                    "url": (endpoints[0].get("url") if endpoints else base_url)}
            try:
                out = forge_ctx.forge_fn(
                    item, fingerprint, host=host, provider=forge_ctx.provider,
                    in_scope=in_scope, ledger=forge_ctx.ledger, model=forge_ctx.model,
                    thinking=forge_ctx.thinking, run_agent=forge_ctx.run_agent,
                    elog=forge_ctx.elog, agent_id=forge_ctx.agent_id,
                )
            except Exception:
                out = []
            for d in out or []:
                forged.append(Scenario.from_forge(d, base_url=base_url))

    # dedup by (host, class, template_id, url, param, inject_at, payload, tech_sig)
    # — url/param/inject_at keep distinct endpoints as distinct scenarios even when
    # they share a literal payload; strong-tier library first (so a collision
    # between a strong and weak scenario sharing a key keeps the strong one).
    sig = pf.tech_sig(fingerprint)
    candidates = sorted(lib, key=lambda s: 0 if s.tier == "strong" else 1) + forged
    deduped: list[Scenario] = []
    seen: set[tuple] = set()
    for s in candidates:
        key = scenario_key(s, host=host, tech_sig=sig)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(s)

    # Rank + round-robin-by-url BEFORE truncation (Task 2): a blunt insertion-order
    # cap would let one dense endpoint's whole template fan-out eat the entire
    # budget while a strong-tier hit two endpoints over never gets sent.
    eff_budget = _effective_budget(budget=budget, cap=cap, forge_ctx=forge_ctx)
    out = rank_scenarios(deduped, host_tech=ht)[:eff_budget]

    if stats is not None:
        stats["matched_total"] = len(lib)      # library-matched, pre-dedup
        stats["forged_total"] = len(forged)    # forge-sourced, pre-dedup
        stats["deduped_total"] = len(deduped)  # candidates after dedup, pre-budget
        stats["budget"] = eff_budget
        stats["assembled_total"] = len(out)    # what assemble() actually returns
        stats["dropped_total"] = len(deduped) - len(out)  # cut by the budget
        # R7: the one pair of numbers that would have surfaced R5/R6 being
        # broken on the first real run (bound>0, sent==0 reads as "we
        # harvested/ranked/probed real surface and then sent none of it"),
        # instead of `ranked=1200` alone reading as a triumph.
        # `corpus_bound` -- distinct corpus-sourced endpoints (by their own
        # `corpus_rank`) that bound AT LEAST ONE template, pre-dedup/budget.
        stats["corpus_bound"] = len({
            ep.get("corpus_rank") for (_t, ep) in matched
            if ep.get("corpus_rank") is not None
        })
        # `corpus_sent` -- corpus-sourced scenarios that survived dedup AND
        # the budget truncation into assemble()'s actual output -- what the
        # executor will really attempt, not merely what matched.
        stats["corpus_sent"] = sum(1 for s in out if s.corpus_rank is not None)

    return out
