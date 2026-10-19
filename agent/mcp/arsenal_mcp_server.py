"""MCP server exposing a CURATED subset of the arsenal to the hunt agent.

Every tool routes back through arsenal.runner.run_tool (the ONLY exec path), so
the fail-closed scope gate and egress threading are preserved by construction.
Aggressive tools are on by default but railed (arg policy + required justification
+ audit + runner confirm). Output is bounded HERE (not in the agent loop) so a big
scan cannot balloon the transcript on either provider."""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone

from mcp.server.fastmcp import FastMCP

from amaterasu.arsenal.runner import ToolResult, run_tool, resolve_egress
from amaterasu.agent.deepseek.tools import cap_observation

mcp = FastMCP("amaterasu-arsenal")

# Scanners that emit one finding per stdout line — parse a count + a few top lines.
_LINE_SCANNERS = {"nuclei", "dalfox", "ffuf"}


def _summarize(name: str, res: ToolResult) -> dict:
    """Bounded, structured view of a ToolResult. Small + more useful as evidence
    than the raw dump; the true stdout length is kept in `raw_len` for telemetry."""
    raw_src = res.stdout or res.stderr or ""
    finding_count = None
    top: list[str] = []
    if name in _LINE_SCANNERS and res.stdout:
        nonempty = [ln for ln in res.stdout.splitlines() if ln.strip()]
        finding_count = len(nonempty)
        top = nonempty[:5]
    return {
        "tool": name,
        "exit_code": res.exit_code,
        "ran": res.ran,
        "scope_ok": res.scope_ok,
        "duration_s": res.duration_s,
        "finding_count": finding_count,
        "top": top,
        "raw": cap_observation(raw_src),
        "raw_len": len(raw_src),
    }


# --- curated exposure table (explicit, deterministic data — auditable at a glance) ---
# Chosen for "would a hunt agent drive this to confirm/expand a SPECIFIC lead?"
# Recon/surface + post-exploit + file-write tools are deliberately ABSENT.
# `aggressive` tools are on by default but railed: safe_args are injected, deny_flags
# are refused, a justification is required, and each accepted call is audited.
_SQLMAP_SAFE = ["--batch", "--level=1", "--risk=1"]
_SQLMAP_DENY = ["--os-shell", "--os-pwn", "--os-cmd", "--file-write", "--file-dest",
                "--file-read", "--dump-all", "--all", "--sql-shell", "--priv-esc",
                "--reg-add", "--reg-del"]
# Enumeration-safe flag allowlist for sqlmap (default-deny: any flag NOT here is
# refused). Confirm-a-lead + schema enumeration only — NO row-dump, NO arbitrary
# SQL/OS/file/eval. Values (non-flag tokens like `id` after `-p`) pass through.
# NOTE: matching is CASE-SENSITIVE (sqlmap's own argparse is). Enumeration
# targeting shorts are UPPERCASE (-D/-T/-C/-U); the lowercase forms are the
# dangerous ones and are deliberately absent: -a(--all mass dump), -c(load
# arbitrary config INI = total bypass), -d(direct DB connect), -t(log HTTP
# traffic to file = write). --tamper(load arbitrary Python) and --proxy(egress
# bypass) are also absent.
_SQLMAP_ALLOW = {
    # targeting / request shaping
    "-p", "--param-del", "--skip", "--skip-static", "--data", "--cookie",
    "--headers", "--header", "--user-agent", "--random-agent",
    "--referer", "--host", "--method", "--csrf-token", "--csrf-url",
    # dbms hints / technique / tuning
    "--dbms", "--technique", "--level", "--risk", "--batch", "--threads",
    "--delay", "--timeout", "--retries", "--time-sec", "--union-cols",
    "--union-char", "--prefix", "--suffix", "--string",
    "--not-string", "--code", "--text-only", "--titles",
    # enumeration (confirm impact WITHOUT dumping row data)
    "--current-user", "--current-db", "--hostname", "--is-dba", "--banner",
    "-b", "--users", "--privileges", "--roles", "--dbs", "--tables",
    "--columns", "--schema", "--count", "-D", "-T", "-C", "-U", "--search",
    # session / verbosity
    "-v", "--flush-session", "--fresh-queries", "--parse-errors",
}

EXPOSED: dict[str, dict] = {
    # confirm-a-lead (non-aggressive: active/passive scanners, no rails needed)
    "nuclei":            {"description": "Run targeted nuclei templates against ONE url to confirm a fingerprinted CVE/misconfig lead; returns matched-template lines as proof.", "aggressive": False, "safe_args": [], "deny_flags": []},
    "dalfox":            {"description": "Confirm XSS on a specific param/url — returns the reflected context/PoC.", "aggressive": False, "safe_args": [], "deny_flags": []},
    "xsstrike":          {"description": "Alternate XSS fuzzer for WAF/context cases dalfox misses.", "aggressive": False, "safe_args": [], "deny_flags": []},
    "byp4xx":            {"description": "Attempt 403/401 bypass techniques on ONE forbidden path (auth-bypass lead confirmation).", "aggressive": False, "safe_args": [], "deny_flags": []},
    "jwt_tool":          {"description": "Analyze/attack a captured JWT (alg confusion, weak key) for auth-bypass/ATO.", "aggressive": False, "safe_args": [], "deny_flags": []},
    "interactsh-client": {"description": "Start an OOB callback listener — the canonical deterministic proof for BLIND ssrf/rce/xxe (did my payload call back).", "aggressive": False, "safe_args": [], "deny_flags": []},
    "response-differ":   {"description": "Compare a baseline vs a payload response (status/len/time/similarity) — deterministic diff proof.", "aggressive": False, "safe_args": [], "deny_flags": []},
    "sspp-probe":        {"description": "Probe for server-side prototype pollution (status-510/behavioral tell) on ONE endpoint.", "aggressive": False, "safe_args": [], "deny_flags": []},
    "cspt-finder":       {"description": "Find client-side path-traversal reflection on ONE url.", "aggressive": False, "safe_args": [], "deny_flags": []},
    # confirm-a-lead (non-aggressive): cataloged in arsenal/tools.yaml but had no
    # MCP exposure at all — telemetry-verified ZERO calls across every past run,
    # a dead capability, not a deliberate opt-out. Read-mostly, requires_confirmation
    # is false in the catalog for all three.
    "h1-idor-scanner":   {"description": "Test an authenticated, ID-bearing endpoint for IDOR/BOLA by replaying it across user contexts. Needs a second account's session for the cross-account check.", "aggressive": False, "safe_args": [], "deny_flags": []},
    "h1-oauth-tester":   {"description": "Test an OAuth/OIDC login flow for redirect_uri validation, state/CSRF, and token leakage.", "aggressive": False, "safe_args": [], "deny_flags": []},
    "origin-ip-unmask":  {"description": "Find a target's true origin IP behind a CDN/WAF via crt.sh + passive DNS + favicon-hash correlation. Passive only — verify any candidate with curl --resolve before claiming exposure.", "aggressive": False, "safe_args": [], "deny_flags": []},
    # expand-a-lead
    "ffuf":              {"description": "Content/endpoint discovery on a promising path (NOT bulk recon — one lead).", "aggressive": False, "safe_args": [], "deny_flags": []},
    "katana":            {"description": "Crawl ONE app to enumerate endpoints/params for a lead.", "aggressive": False, "safe_args": [], "deny_flags": []},
    "arjun":             {"description": "Discover hidden parameters on a specific endpoint (feeds IDOR/injection).", "aggressive": False, "safe_args": [], "deny_flags": []},
    "linkfinder":        {"description": "Extract endpoints from a specific JS file the agent found.", "aggressive": False, "safe_args": [], "deny_flags": []},
    # aggressive: exploit-class. On by default, railed. `justification` REQUIRED.
    "sqlmap":            {"description": "Confirm/exploit SQLi on a specific injectable param. Aggressive: pass a `justification` (why this lead needs it). Runs enumeration-safe (--batch --level=1 --risk=1); only flags on the enumeration-safe allowlist are permitted (default-deny) — no row-dump, no arbitrary SQL/OS/file/eval.", "aggressive": True, "safe_args": _SQLMAP_SAFE, "deny_flags": _SQLMAP_DENY, "allow_flags": _SQLMAP_ALLOW},
    # msf-check runs ONLY `use <module>; check; exit` (no free-form args — the
    # invocation is fixed in arsenal/tools.yaml) — metasploit's own non-destructive
    # verification mode, never fires the exploit payload. Safe to default-on.
    # Full msfconsole (payload execution) is deliberately ABSENT from this table —
    # arbitrary exploit modules can crash a live service; that stays a manual,
    # human-run call (`arsenal/runner.py run msfconsole --confirm`), not
    # something the hunt agent dispatches on its own.
    "msf-check":         {"description": "Non-destructive verification of a specific metasploit-cataloged module against ONE target (`use <module>; check; exit`) — confirms a msf_match.py 'safe-verify' candidate WITHOUT firing its exploit payload. Pass `target` as `module_path|target_url` style per msf_match.py's candidate.", "aggressive": True, "safe_args": [], "deny_flags": []},
    # h1-race, fuxploider, multipart-mutator, zero-day-fuzzer are DELIBERATELY
    # ABSENT, same as msfconsole: arsenal/tools.yaml marks requires_confirmation
    # false for all four, but that catalog flag is wrong for this table's purpose
    # — each one performs a real write or a flood/fuzz against the live target
    # (file-upload writes, concurrent state-changing request bursts, high-volume
    # fuzzing), which is exactly the "no writes/deletes/spam/DoS" ROE line in
    # CLAUDE.md's Safety section. "aggressive": True here only adds a
    # justification+audit requirement, it does NOT block the call (_confirm_allowed
    # auto-passes confirm=True for aggressive tools) — so putting these in this
    # table would let the hunt agent fire them unsupervised. They stay
    # catalog-only, run by a human via `arsenal/runner.py run <tool> --confirm`.
}


def _apply_arg_policy(name: str, args) -> tuple[list[str], str | None]:
    """For aggressive tools: if an `allow_flags` allowlist is present, refuse ANY
    flag not on it (default-deny); else fall back to refusing `deny_flags`
    (blocklist). Non-aggressive: pass args through.
    Returns (effective_args, denial_or_None)."""
    args = list(args or ())
    meta = EXPOSED.get(name, {})
    if not meta.get("aggressive"):
        return args, None
    allow = meta.get("allow_flags")
    deny = [d.lower() for d in meta.get("deny_flags", [])]
    for tok in args:
        low = tok.lower()
        if not (low.startswith("-") and len(low) > 1 and not low[1].isdigit()):
            continue  # value token, not a flag
        if allow is not None:
            # CASE-SENSITIVE: sqlmap's argparse is case-sensitive, so the safe
            # enumeration short -D/-T/-C must NOT match the dangerous -d/-t/-c.
            flag = tok.split("=", 1)[0]
            if flag not in allow:
                return args, (f"refused: flag '{tok}' is not on {name}'s "
                              "enumeration-safe allowlist — this wrapper runs "
                              f"{name} in confirm/enumeration mode only (no row-dump, "
                              "no arbitrary SQL/OS/file/eval)")
        else:
            flag = low.split("=", 1)[0]
            if any(flag == d or flag.startswith(d) for d in deny):
                return args, (f"refused: destructive flag '{tok}' is not permitted "
                              f"for {name} — confirm/enumeration mode only")
    eff = list(args)
    present = {a.lower() for a in args}
    for sa in meta.get("safe_args", []):
        key = sa.split("=", 1)[0].lower()
        if sa.lower() not in present and not any(t.split("=", 1)[0] == key for t in (a.lower() for a in args)):
            eff.append(sa)
    return eff, None


def _confirm_allowed(name: str) -> bool:
    """Whether _run passes confirm=True. Non-aggressive: always. Aggressive: True by
    default (vetted, railed); False only under AMATERASU_ARSENAL_SAFE_MODE=1, which
    reverts to human-in-the-loop (runner refuses with exit 125)."""
    if not EXPOSED.get(name, {}).get("aggressive"):
        return True
    return os.environ.get("AMATERASU_ARSENAL_SAFE_MODE") != "1"


def _audit_aggressive(name: str, target, justification: str) -> None:
    """Best-effort append of an audit record for a heavy call. Never fatal."""
    path = os.environ.get("AMATERASU_EVENTS_FILE")
    if not path:
        return
    rec = {"type": "arsenal_aggressive", "tool": name, "target": target,
           "justification": (justification or "")[:200],
           "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
    except OSError:
        pass


def _deny(name: str, reason: str) -> dict:
    """A structured refusal shaped like a _summarize dict so the agent sees why."""
    return {"tool": name, "exit_code": 126, "ran": False, "scope_ok": False,
            "duration_s": 0.0, "finding_count": None, "top": [], "raw": reason,
            "raw_len": len(reason)}


def _run(name: str, target, args, justification: str = "") -> dict:
    """The single runner call site for every exposed MCP tool. Fail-closed on scope;
    aggressive tools require a justification and pass the arg policy first."""
    scope_file = os.environ.get("AMATERASU_SCOPE_FILE")
    if not scope_file:
        return _deny(name, "refused: no scope file (AMATERASU_SCOPE_FILE unset) — "
                           "the wrapper will not run a tool without a scope gate")
    meta = EXPOSED.get(name, {})
    if meta.get("aggressive") and not (justification or "").strip():
        return _deny(name, f"refused: {name} is aggressive — pass a non-empty "
                           "`justification` describing the lead that needs it")
    eff_args, denial = _apply_arg_policy(name, args)
    if denial:
        return _deny(name, denial)
    if meta.get("aggressive"):
        _audit_aggressive(name, target, justification)
    res = run_tool(name, target, tuple(eff_args), scope_file=scope_file,
                   confirm=_confirm_allowed(name), egress=resolve_egress(None))
    return _summarize(name, res)


def _mcp_name(tool_name: str) -> str:
    return "arsenal_" + tool_name.replace("-", "_")


def _make_tool(tool_name: str, aggressive: bool):
    if aggressive:
        # justification is a required positional -> FastMCP marks it `required`, so
        # the LLM must state why the lead needs an exploit-class tool.
        def _tool(target: str, justification: str, args: list[str] | None = None) -> dict:
            return _run(tool_name, target, args, justification=justification)
        return _tool

    def _tool(target: str, args: list[str] | None = None) -> dict:
        return _run(tool_name, target, args)
    return _tool


def _register_all() -> None:
    for name, meta in EXPOSED.items():
        mcp.add_tool(_make_tool(name, bool(meta.get("aggressive"))),
                     name=_mcp_name(name), description=meta["description"])


_register_all()


def registered_tool_names() -> list[str]:
    """Names of registered MCP tools (tests; FastMCP API may vary)."""
    import asyncio
    return [t.name for t in asyncio.run(mcp.list_tools())]


if __name__ == "__main__":
    mcp.run()
