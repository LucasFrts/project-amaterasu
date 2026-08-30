"""CVE-Analyst phase: turn deterministic match_cves candidates + a tool playbook
into reviewed, PoC-backed definitive CVEs. Tool-enabled LLM agent (the only LLM in
the CVE path); safety gates inherited from run_agent + the persona ROE. Also the
staleness fallback: runs (with empty candidates) when the fingerprint names a
product/version match_cves found nothing for, so the persona can search live.
(spec: 2026-06-28-cve-lead-intelligence-design.md §4,
 2026-08-29-groupB-cve-mcp-design.md)
"""
from __future__ import annotations

import json

from amaterasu.agent.config import MODEL_MID
from amaterasu.agent.dispatch import run_agent

CVE_ANALYST_MAX_TURNS = 30

_CONFIRM_LINE = {
    False: "Aggressive tools (sqlmap, metasploit) are NOT permitted on this run "
           "(no --confirm). Confirm CVEs with non-destructive checks only.",
    True:  "Aggressive tools (sqlmap, metasploit) are permitted (--confirm given), "
           "but destructive actions remain forbidden.",
}


def _body(host: str, candidates: list[dict], playbook: str, confirm: bool,
          fp_products: list[tuple]) -> str:
    payload = json.dumps({
        "cve_candidates": candidates,
        "tool_playbook": playbook,
        "fp_products": [{"product": p, "version": v} for p, v in fp_products],
    })
    return (f"Analyse the CVE candidates for in-scope host https://{host}/.\n"
            f"PAYLOAD (cve_candidates + tool_playbook + fp_products): {payload}\n"
            f"{_CONFIRM_LINE[bool(confirm)]}\n"
            "Confirm each candidate ACTIVELY but NON-DESTRUCTIVELY, attach a PoC, "
            "and return the definitive-CVE JSON array described in your persona.")


def run_cve_analyst(host: str, candidates: list[dict], playbook: str, *,
                    in_scope: list[str], provider, model: str = MODEL_MID,
                    confirm: bool = False,
                    fp_products: list[tuple] | None = None) -> list[dict]:
    """Definitive CVEs for a host. [] when there are no local candidates AND
    no fingerprinted product to search for (nothing to do). Non-array reply
    -> [] (fail-soft). Tool-enabled dispatch under the persona ROE."""
    fp_products = fp_products or []
    if not candidates and not fp_products:
        return []
    res = run_agent("cve-analyst", _body(host, candidates, playbook, confirm, fp_products),
                    in_scope, provider=provider, model=model, tools_on=True,
                    max_turns=CVE_ANALYST_MAX_TURNS)
    data = res["data"] if isinstance(res["data"], list) else []
    return [c for c in data if isinstance(c, dict) and c.get("cve_id")]
