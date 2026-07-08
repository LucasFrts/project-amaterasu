"""MCP server exposing the SP3 replay engine to the hunt agent (operational-autonomy
path). Every tool routes through replay.replay/burst/cross_burst, so the scope +
destructive gates apply by construction; the transport is the leak-guarded egress
send_fn. Mutating requests are railed behind a required justification. Output is
bounded HERE so a big response can't balloon the transcript."""
from __future__ import annotations

import os

from mcp.server.fastmcp import FastMCP

from amaterasu.agent import replay as replay_mod
from amaterasu.agent import session as session_mod
from amaterasu.agent.config import NON_IDEMPOTENT_METHODS
from amaterasu.agent.scope_gate import ScopeGate

mcp = FastMCP("amaterasu-replay")


def _scope_gate() -> ScopeGate:
    pats = [p.strip() for p in os.environ.get("AMATERASU_SCOPE", "").split(",")
            if p.strip()]
    return ScopeGate(pats)          # empty -> denies everything (fail-closed)


def _apex_dir() -> str:
    return os.environ.get("AMATERASU_APEX_DIR", "")


def _identity(name: str):
    if not name or name == "none":
        return None
    return session_mod.load(_apex_dir(), name)


def _bounded(resp: dict) -> dict:
    body = str((resp or {}).get("body", "") or "")
    return {"status": (resp or {}).get("status"), "len": len(body),
            "body_snippet": body[:1000], "refused": (resp or {}).get("refused")}


# The tool LOGIC lives in plain _replay/_replay_race (always callable + unit-testable);
# the @mcp.tool wrappers below just expose them with the schema-bearing signature.

def _replay(url, method="GET", as_identity="none", headers=None, body=None,
            justification=""):
    mutating = method.upper() in NON_IDEMPOTENT_METHODS
    if mutating and not justification.strip():
        return {"refused": "mutating-needs-justification"}
    inst = {"method": method, "url": url, "headers": headers or {}, "body": body}
    send_fn = replay_mod.build_send_fn()
    resp = replay_mod.replay(inst, identity=_identity(as_identity),
                             scope_gate=_scope_gate(), send_fn=send_fn,
                             confirm=mutating)
    return _bounded(resp)


def _replay_race(url, method, justification, mode="burst", n=None,
                 as_identity="none", other_identity="none", headers=None, body=None):
    if not justification.strip():
        return {"refused": "race-needs-justification"}
    inst = {"method": method, "url": url, "headers": headers or {}, "body": body}
    gate = _scope_gate()
    send_fn = replay_mod.build_send_fn()
    if mode == "cross":
        v = replay_mod.cross_burst(inst, owner_identity=_identity(as_identity),
                                   other_identity=_identity(other_identity),
                                   scope_gate=gate, send_fn=send_fn, n=n, confirm=True)
    else:
        v = replay_mod.burst(inst, identity=_identity(as_identity), scope_gate=gate,
                             send_fn=send_fn, n=n, confirm=True)
    v.pop("statuses", None)          # bound output
    return v


@mcp.tool()
def replay(url: str, method: str = "GET", as_identity: str = "none",
           headers: dict | None = None, body: str | None = None,
           justification: str = "") -> dict:
    """Replay ONE request as a chosen AuthContext (as_identity = a saved session
    name, or "none" for unauth). Egress-proxied + scope-gated. A mutating method
    (POST/PUT/DELETE/PATCH) requires a justification (why this lead needs it)."""
    return _replay(url, method=method, as_identity=as_identity, headers=headers,
                   body=body, justification=justification)


@mcp.tool()
def replay_race(url: str, method: str, justification: str, mode: str = "burst",
                n: int | None = None, as_identity: str = "none",
                other_identity: str = "none", headers: dict | None = None,
                body: str | None = None) -> dict:
    """Fire a race: mode="burst" (N copies as one identity) or "cross" (alternating
    two identities). ALWAYS mutating — a justification is required. Signal = more
    successes than allowed (double-spend / limited-resource race)."""
    return _replay_race(url, method, justification, mode=mode, n=n,
                        as_identity=as_identity, other_identity=other_identity,
                        headers=headers, body=body)


def registered_tool_names() -> list[str]:
    import asyncio
    return [t.name for t in asyncio.run(mcp.list_tools())]


if __name__ == "__main__":
    mcp.run()
