"""Dispatch a specialized agent through the LLM provider; parse its JSON reply."""
from __future__ import annotations

import json
import os
import re

from amaterasu.agent.config import DEFAULT_MODEL, HUNT_TIMEOUT
from amaterasu.agent.personas import build_context

_ROE = (
    "RULES OF ENGAGEMENT:\n"
    "- SCOPE: ONLY these hosts are in scope: {hosts}. NEVER send a request to any "
    "other host. Out-of-scope traffic invalidates the finding.\n"
    "- NO destructive actions: no writes/updates/deletes, no spam, no account "
    "creation, no DoS. If proof would require an out-of-scope or intrusive action, "
    "report the finding and set proof_note and DO NOT perform it.\n"
    "- CONTEXT DISCIPLINE: do NOT paste full HTTP response bodies / raw HTML / "
    "large JSON back into your reasoning. Pipe noisy output through a filter "
    "(`| head -c 800`, `grep`, `jq`) and keep only the bytes that matter (status, "
    "headers, the matched marker). Long verbatim dumps waste the context budget "
    "and degrade your own reasoning.\n"
    "- End your reply with a single fenced ```json``` block containing your "
    "structured result.\n"
)


def build_roe(in_scope: list[str]) -> str:
    roe = _ROE.format(hosts=", ".join(in_scope))
    base = os.environ.get("AMATERASU_TARGET_BASE")
    if base:
        roe += (f"- TARGET ORIGIN: {base} — hunt this exact origin (scheme+port); "
                "do not assume https or default ports.\n")
    return roe


def extract_json(text: str):
    """Pull the last valid JSON array/object out of an agent reply."""
    if not text:
        return None
    blocks = re.findall(r"```json\s*(.*?)```", text, re.S)
    blocks += re.findall(r"```\s*(\[.*?\]|\{.*?\})\s*```", text, re.S)
    for b in reversed(blocks):
        try:
            return json.loads(b.strip())
        except Exception:
            pass
    for b in reversed(re.findall(r"(\[.*\]|\{.*\})", text, re.S)):
        try:
            return json.loads(b)
        except Exception:
            pass
    return None


def _assemble_prompt(context: str, in_scope: list[str], role: str, body: str) -> str:
    """Assemble the full prompt with the STATIC part (context + ROE) as a
    byte-identical leading prefix, so an upstream prompt-cache can reuse it
    across calls that share role/vuln_class/in_scope. role+body is the
    variable tail."""
    static_part = ((context + "\n\n") if context else "") + build_roe(in_scope)
    variable_part = "\n# ROLE: " + role + "\n" + body
    return static_part + variable_part


def run_agent(role: str, body: str, in_scope: list[str], *, provider,
              model: str = DEFAULT_MODEL, max_turns: int = 40,
              timeout: int = HUNT_TIMEOUT, vuln_class=None, thinking=None,
              tools_on: bool = False, dedicated: bool = False,
              skill_budget: int | None = None,
              agent_id: str | None = None) -> dict:
    # Inject the specialized persona + matching A2 skill so the agent hunts with
    # its full role context, not just a one-word label.
    context = build_context(role, vuln_class, dedicated=dedicated,
                            skill_budget=skill_budget)
    prompt = _assemble_prompt(context, in_scope, role, body)
    # Prefer complete_ex so the provider's num_turns reaches the verdict as
    # `turns_used`. A provider with only complete() (e.g. an inline test double)
    # still works — turns_used degrades to None.
    complete_ex = getattr(provider, "complete_ex", None)
    if complete_ex is not None:
        text, turns_used = complete_ex(prompt, model=model, max_turns=max_turns,
                                       timeout=timeout, tools_on=tools_on,
                                       thinking=thinking)
    else:
        text = provider.complete(prompt, model=model, max_turns=max_turns,
                                 timeout=timeout, tools_on=tools_on, thinking=thinking)
        turns_used = None
    return {"role": role, "raw": text, "data": extract_json(text),
            "turns_used": turns_used, "agent_id": agent_id}
