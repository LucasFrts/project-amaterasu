"""Program Rules-of-Engagement enforcement, layered on top of (never a
replacement for) the fail-closed host scope_gate.py. A program's ROE
(00-scope.md "Regras de Engajamento" table, free text) can explicitly ban a
technique amaterasu would otherwise happily run — this gate makes that
denial machine-enforced instead of relying on a human reading the file.

Fail-OPEN by design: silence in the ROE means allowed. This is a denylist,
not a permission system — a program that says nothing about port scanning
is not thereby forbidding it."""
from __future__ import annotations

from dataclasses import dataclass, field

from amaterasu.agent.config import MODEL_CHEAP
from amaterasu.agent.dispatch import run_agent as _default_run_agent


@dataclass
class PolicyGate:
    deny_tools: set[str] = field(default_factory=set)
    deny_categories: set[str] = field(default_factory=set)

    def allows_tool(self, tool_name: str, category: str = "") -> bool:
        if tool_name in self.deny_tools:
            return False
        if category and category in self.deny_categories:
            return False
        return True

    @classmethod
    def from_reply(cls, data) -> "PolicyGate":
        """Fail-open on any malformed shape — never let a parse failure
        block otherwise-allowed tools."""
        if not isinstance(data, dict):
            return cls()
        deny_tools = data.get("deny_tools")
        deny_categories = data.get("deny_categories")
        return cls(
            deny_tools=set(deny_tools) if isinstance(deny_tools, list) else set(),
            deny_categories=set(deny_categories) if isinstance(deny_categories, list) else set(),
        )

    @classmethod
    def from_roe_text(cls, roe_text: str, *, provider, in_scope: list[str],
                      model: str = MODEL_CHEAP,
                      run_agent_fn=_default_run_agent) -> "PolicyGate":
        """One cheap structured-extraction LLM call turning ROE prose into a
        deny-list. Any provider/parse failure degrades to an empty (fully
        permissive) gate — the caller (orchestrator) is expected to cache the
        result so this runs once per program, not once per tool call."""
        if not (roe_text or "").strip():
            return cls()
        body = (
            "Extract tool/technique restrictions from this bug-bounty "
            "program's Rules of Engagement. Return ONLY a JSON object "
            '{"deny_tools": [str], "deny_categories": [str]} — tool names '
            "and categories from the arsenal catalog "
            "(e.g. tool 'nmap'/'naabu'/'google-dork'; category "
            "'probe'/'osint'/'fuzz'/'vuln-scan'). List a tool/category ONLY "
            "if the ROE text explicitly forbids it (e.g. 'no port "
            "scanning', 'no automated dorking'). If nothing is explicitly "
            "forbidden, return empty lists.\n\n"
            f"ROE TEXT:\n{roe_text}"
        )
        try:
            res = run_agent_fn("policy_gate", body, in_scope, provider=provider,
                               model=model, tools_on=False)
            return cls.from_reply(res.get("data") if isinstance(res, dict) else None)
        except Exception as exc:
            print(f"policy_gate: ROE extraction failed ({exc}) — fail-open, no tools denied")
            return cls()
