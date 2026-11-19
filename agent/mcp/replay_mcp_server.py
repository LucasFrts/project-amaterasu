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
from amaterasu.agent.config import NON_IDEMPOTENT_METHODS, RACE_BURST_N
from amaterasu.agent.scope_gate import ScopeGate

mcp = FastMCP("amaterasu-replay")

_VALID_MODES = ("burst", "cross")


def _scope_gate() -> ScopeGate:
    # Read the SAME scope-file env the orchestrator sets (AMATERASU_SCOPE_FILE),
    # mirroring arsenal-mcp. Unset -> empty gate -> denies everything (fail-closed).
    # A comma-pattern env would have silently denied every host in a real run.
    scope_file = os.environ.get("AMATERASU_SCOPE_FILE")
    if not scope_file:
        return ScopeGate([])
    from amaterasu.agent.orchestrator import _read_scope, _read_out_scope
    return ScopeGate(_read_scope(scope_file), _read_out_scope(scope_file))


def _apex_dir() -> str:
    return os.environ.get("AMATERASU_APEX_DIR", "")


def _resolve_identity(name: str):
    """(ctx_or_None, refusal_or_None). "none"/empty -> explicit unauth (None, None).
    A NAMED identity that can't be loaded REFUSES rather than silently degrading to
    unauth — a cross-account test that quietly ran as nobody would misattribute its
    result (false IDOR negative / bogus baseline)."""
    if not name or name == "none":
        return None, None
    apex = _apex_dir()
    # Item 8: normalize the label to the canonical registered session name before
    # loading, so an abbreviated/misspelled identity (userA, eval_user_a) binds to
    # the real session (eval-user-a) and telemetry stays consistent, instead of
    # refusing. An unresolvable label falls through to the raw name -> the same
    # unknown-identity refusal as before (a wrong guess is never silently accepted).
    canon = session_mod.canonical_identity(name, session_mod.list_sessions(apex)) or name
    ctx = session_mod.load(apex, canon)
    if ctx is None:
        return None, {"refused": f"unknown-identity:{name}"}
    return ctx, None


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
    ident, err = _resolve_identity(as_identity)
    if err:
        return err
    inst = {"method": method, "url": url, "headers": headers or {}, "body": body}
    gate = _scope_gate()
    # Per-endpoint replay cap (item 6): a single endpoint can be replayed at most
    # REPLAY_PER_ENDPOINT_CAP times per run — this is what stops the 336x
    # same-endpoint hammer. Only an IN-SCOPE attempt consumes the budget (an
    # out-of-scope url is refused by the engine below and must not spend it), and
    # a refusal here is returned once, never retried.
    if gate.allows(url) and not _REPLAY_ENDPOINT_BUDGET.take(
            replay_mod.endpoint_budget_key(method, url)):
        return {"refused": "endpoint-budget-exhausted"}
    send_fn = replay_mod.build_send_fn()
    # confirm keys off the justification (not a re-derived method check), so the
    # replay engine's OWN destructive gate stays a real second line of defense:
    # a mutating request still refuses at the engine if no justification reached it.
    resp = replay_mod.replay(inst, identity=ident,
                             scope_gate=gate, send_fn=send_fn,
                             confirm=bool(justification.strip()))
    return _bounded(resp)


def _replay_race(url, method, justification, mode="burst", n=None,
                 as_identity="none", other_identity="none", headers=None, body=None):
    if not justification.strip():
        return {"refused": "race-needs-justification"}
    if mode not in _VALID_MODES:
        return {"refused": f"bad-mode:{mode}"}   # else an invalid mode silently ran a burst
    if n is not None:
        n = max(1, min(int(n), RACE_BURST_N))    # bound the burst -> no unbounded-N DoS
    owner, err = _resolve_identity(as_identity)
    if err:
        return err
    inst = {"method": method, "url": url, "headers": headers or {}, "body": body}
    gate = _scope_gate()
    send_fn = replay_mod.build_send_fn()
    if mode == "cross":
        other, err = _resolve_identity(other_identity)
        if err:
            return err
        v = replay_mod.cross_burst(inst, owner_identity=owner,
                                   other_identity=other,
                                   scope_gate=gate, send_fn=send_fn, n=n, confirm=True)
    else:
        v = replay_mod.burst(inst, identity=owner, scope_gate=gate,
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


# D4 (Stage-5 correction round): process-wide pacer + per-run call budget for
# probe_many. One replay_mcp_server process serves exactly one orchestrator
# run, so a module-level instance IS the per-run scope these seams need —
# every call from every hunt-wave turn in this run shares the same clock and
# the same budget. This is the local stopgap the real cross-cutting Pacer
# (sibling `corpus` branch) replaces at rebase time: swap these two
# constructions for ones backed by the real Pacer, same `.acquire()`/
# `.take()` shape, no other call-site change needed.
_PROBE_MANY_PACER = replay_mod.ProcessMinIntervalPacer()
_PROBE_MANY_BUDGET = replay_mod.RunBudget()
# Per-endpoint replay ceiling (item 6), SHARED across the `replay` and `probe_many`
# tools in this run-scoped process so neither path can be used to evade the other's
# count. Module-level == per-run, same reasoning as the pacer/run-budget above.
_REPLAY_ENDPOINT_BUDGET = replay_mod.PerEndpointBudget()


def _probe_many(requests: list) -> list[dict]:
    send_fn = replay_mod.build_send_fn()
    return replay_mod.probe_many(requests or [], scope_gate=_scope_gate(), send_fn=send_fn,
                                 pacer=_PROBE_MANY_PACER, budget=_PROBE_MANY_BUDGET,
                                 endpoint_budget=_REPLAY_ENDPOINT_BUDGET)


@mcp.tool()
def probe_many(requests: list[dict]) -> list[dict]:
    """Bounded, READ-ONLY probe across MANY urls in one call (GET/HEAD/OPTIONS
    only -- any other method is refused per-entry). Each request is {"url",
    "method"?, "headers"?, "body"?}. Returns one row per request with status,
    length, and timing only -- NEVER a response body -- so use this to confirm
    or rule out a lead across many URLs in one call without flooding the
    transcript with raw responses. Capped at PROBE_MANY_MAX_REQUESTS; scope-gated
    per entry (fail-closed), egress-proxied."""
    return _probe_many(requests)


def registered_tool_names() -> list[str]:
    import asyncio
    return [t.name for t in asyncio.run(mcp.list_tools())]


if __name__ == "__main__":
    mcp.run()
