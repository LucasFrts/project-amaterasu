"""Runtime KB feeder (Spec 2, part 2b).

One bounded rag_search + LLM call per host: retrieve documented vuln vectors for
the target's stack from the knowledge base, then propose catalog classes the
deterministic rules missed. The only LLM judgment in Spec 2; sits on the margin.
"""
from __future__ import annotations

from amaterasu.agent.config import DEFAULT_MODEL
from amaterasu.agent.dispatch import extract_json
from amaterasu.agent.personas import skill_dir_for
from amaterasu.agent.vuln_catalog import CATALOG


def _stack_tokens(fingerprint: dict) -> str:
    server = fingerprint.get("server", {}) or fingerprint
    toks = list(server.get("tech", []) or [])
    client = fingerprint.get("client", {}) or {}
    toks += [f.get("name", "") for f in client.get("frameworks", [])]
    return ", ".join(str(t) for t in toks if t) or "web application"


def propose_classes(host, fingerprint, endpoints, *, provider, rag_query_fn,
                    existing_classes, max_extra=3, cache=None):
    """<=max_extra suspected-shaped signals for classes not already suspected."""
    if provider is None:                      # --mock / no LLM: skip entirely
        return []
    if cache is not None and host in cache:
        return cache[host]

    stack = _stack_tokens(fingerprint)
    hits = rag_query_fn(f"documented vulnerability classes and attack vectors for {stack}", k=6)
    kb_classes: dict[str, str] = {}           # class -> evidence ref
    for h in hits or []:
        for vc in (getattr(h, "vuln_class", []) or []):
            kb_classes.setdefault(vc, getattr(h, "ref", "") or getattr(h, "title", ""))

    catalog_kb = {c: ref for c, ref in kb_classes.items()
                  if c in CATALOG and c not in existing_classes and skill_dir_for(c)}
    if not catalog_kb:
        result: list[dict] = []
    else:
        prompt = (
            f"Target stack: {stack}. Host: {host}.\n"
            f"KB-documented candidate classes (with refs): {catalog_kb}.\n"
            f"Endpoints sample: {endpoints[:15]}.\n"
            "Return a fenced ```json``` array of the classes actually worth testing "
            "on THIS target, each {\"vuln_class\": str, \"confidence\": 0..1}. "
            "Only choose from the candidate classes above."
        )
        try:
            reply = provider.complete(prompt, model=DEFAULT_MODEL,
                                      max_turns=1, tools_on=False) or ""
        except Exception:
            # A provider-level failure (timeout, connection drop) must not crash
            # the whole orchestrator run -- degrade to no KB-proposed classes for
            # this host, same as the "nothing in the catalog" branch above.
            reply = ""
        data = extract_json(reply)
        result = []
        seen = set()
        for row in (data or []):
            vc = (row or {}).get("vuln_class")
            if vc in catalog_kb and vc not in existing_classes and vc not in seen:
                seen.add(vc)
                result.append({
                    "vuln_class": vc,
                    "signal": f"KB-grounded vector for {stack}",
                    "confidence": round(min(1.0, max(0.0, float(row.get("confidence", CATALOG[vc]["base_conf"])))), 2),
                    "evidence": catalog_kb[vc],
                })
        result = result[:max_extra]

    if cache is not None:
        cache[host] = result
    return result
