"""Assemble a host's battery scenarios from two sources behind one executor:

  1. the seed template library (matched by tech + param/path profile), and
  2. payload_forge, but only for suspected/endpoint-classified classes the
     library did NOT cover, and only while the forge budget admits.

Seed-only (forge_ctx=None) is the zero-LLM path. Forge output is already
mutate/gate/scope-processed upstream, so it is adapted straight to a Scenario
(the executor skips re-gating a forge-sourced scenario).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from amaterasu.agent import payload_forge as pf
from amaterasu.agent.endpoint_matrix import endpoint_vuln_classes
from amaterasu.agent.vuln_catalog import normalize_vuln_class

from . import loader
from .executor import Scenario, to_scenarios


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


def assemble(*, host: str, fingerprint: dict, endpoints: list[dict],
             suspected: list[str], in_scope: list[str],
             forge_ctx: ForgeCtx | None = None,
             template_root: Path | None = None, cap: int = 24) -> list[Scenario]:
    base_url = _base_url(host)
    ht = loader.host_tech(fingerprint)
    templates = loader.load_templates(template_root)
    matched = loader.match_templates(templates, host_tech=ht, endpoints=endpoints)
    lib = to_scenarios(matched, base_url=base_url)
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
    # they share a literal payload; strong-tier library first.
    sig = pf.tech_sig(fingerprint)
    ranked = sorted(lib, key=lambda s: 0 if s.tier == "strong" else 1) + forged
    out: list[Scenario] = []
    seen: set[tuple] = set()
    for s in ranked:
        key = scenario_key(s, host=host, tech_sig=sig)
        if key in seen:
            continue
        seen.add(key)
        out.append(s)
        if len(out) >= cap:
            break
    return out
