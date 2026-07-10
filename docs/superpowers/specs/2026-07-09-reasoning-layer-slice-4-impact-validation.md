# Reasoning Layer — Slice 4: Impact-bet in validation

**Date:** 2026-07-09
**Parent spec:** `docs/superpowers/specs/2026-07-08-amaterasu-reasoning-layer-design.md` §5
**Base:** `main` @ f7a4245 (slices 1 + 2 + 3a + 3b merged)
**Status:** design approved — ready for plan

---

## 1. Goal

Wire the theory's `impact_bet` into validation with a deterministic multi-identity
replay. The theory **proposes** impact (`impact_bet {claim, needs_to_confirm}`, already
produced by the Strategist since 3a/3b); a new deterministic own/cross/unauth replay
**confirms** access; the existing 7-Q LLM gate (`validate`) still **owns the final
promote**. This closes the last slice of the parent spec (§8: "Slice 4 — Impact-bet in
validation: wire `impact_bet` → `replay_matrix` → 7-Q gate").

Today the autonomous validate phase (`orchestrator.py:871` and the forced-consult
re-hunt at `:931`) is **pure LLM** — `run_agent("validate", _validate_body(cand))`.
`replay_matrix` (own/cross/unauth → `diff.classify`) already exists in `agent/replay.py`
but only the SP4 co-pilot (`copilot.py:340`) calls it. Slice 4 gives the **autonomous**
validate phase the same deterministic authorization diff, driven by the theory, as
evidence into the gate.

## 2. Determinism boundary

- **Code (new):** the entire impact check — build the replay instance, resolve
  identities, run `replay_matrix`, run `diff.classify`, shape the verdict. 100%
  deterministic. **Zero new LLM.**
- **LLM (unchanged):** the 7-Q gate still forms the final confirm/kill judgment. The
  deterministic verdict is injected as *evidence*, not an auto-promote.

## 3. New module — `agent/impact_validation.py`

One pure, fail-safe function:

```
impact_check(cand, *, theory, identities, scope_gate, send_fn) -> dict | None
```

### 3.1 When it runs (else → `None`)

Returns `None` (→ caller falls back to today's pure-LLM validate, byte-unchanged) when
ANY of:
- `cand.get("vuln_class")` (lowercased) NOT in the authz family
  (`_AUTHZ_CLASSES` = `{"idor", "bac", "broken-access-control", "access-control",
  "broken-object-level-authorization", "bola", "privilege-escalation"}`);
- `identities` is empty (need ≥1 to establish an authorized baseline);
- no replayable URL can be derived from the candidate;
- any exception (wrapped in try/except — fail-safe, never raises).

`theory` only **biases** (its `impact_bet.claim` is echoed into the returned evidence for
the gate) — it does NOT gate. A `None`/absent theory still runs the check on an
authz-class candidate. (Decision Q1: "authz-class + identities exist".)

### 3.2 What it does when it runs

1. **Build the instance** — `{"method": str(cand.get("method","GET")).upper(),
   "url": <object url>, "headers": {}, "body": cand.get("body")}`. The object url is
   `cand.get("url")` (fallback `cand.get("endpoint")` / the seed `item["url"]` passed by
   the caller). Neutral `headers: {}` — `replay_matrix` injects each identity's
   Cookie/auth headers via `session.header_args`.
2. **Resolve identities** deterministically from `identities` (a list of AuthContext
   dicts): `owner` = the context named on the candidate (`cand.get("identity")`/
   `cand.get("as_identity")`) if present, else the first; `other` = the next distinct
   context (or `None` when only one exists → own-vs-unauth partial, Decision Q5).
3. **Replay** — `replay_matrix(instance, owner_identity=owner, other_identity=other,
   scope_gate=scope_gate, send_fn=send_fn, confirm=False)` → `{own, cross, unauth}`.
   `confirm=False` is load-bearing safety (see §5).
4. **Classify** — when `own` is a non-refused response with a body:
   `diff.classify(instance=instance, baseline_body=own["body"], cross=matrix["cross"],
   unauth=matrix["unauth"])` → list of verdicts (`confidence != "none"`), most-severe
   first is the caller's concern. When `own` is refused/None (no baseline), verdicts = [].
5. **Shape** — return
   ```
   {"ran": True,
    "verdicts": [...],                       # possibly []
    "top": verdicts[0] if verdicts else None,
    "identities_used": {"owner": <name|None>, "other": <name|None>},
    "bet_claim": theory.impact_bet.get("claim","") if theory else "",
    "refused": <first refused slot reason or None>}
   ```
   Returned **whenever the check ran**, even with `verdicts: []` — an empty result is
   itself signal ("deterministic replay ran; no cross/unauth access observed") that helps
   the 7-Q gate **reject** a weak IDOR claim.

### 3.3 diff.classify contract (grounded)

`classify(*, instance, baseline_body, cross=None, unauth=None, own_other_body=None)
-> list[dict]`. `baseline_body` = owner's own response body. `cross`/`unauth` = response
records `{status, body}` (None = not run). Returns candidate verdicts with
`confidence != "none"`; `[]` when nothing conclusive. We pass `own_other_body=None`
(the other identity's own baseline at the same endpoint is not separately captured; the
cross==owner-body heuristic in `_score` still yields the idor verdict). This matches the
existing co-pilot usage.

## 4. Orchestrator wiring

### 4.1 De-duplicate the two validate sites

`orchestrator.py:871` (main loop) and `:931` (forced-consult re-hunt) run a
byte-similar validate block. Extract a single helper:

```
_validate_candidate(cand, *, sub, rid_or_parent, in_scope, gate, provider, pick,
                    think, elog, sd, strategist, identities, replay_send_fn) -> bool
```

that does: `impact_check(...)` → `_validate_body(cand, impact=iv)` →
`run_agent("validate", ...)` → `scope_audit` → `sd.confirm` + finding emit. Both sites
call it. This removes the existing duplication (a slice-3b review-noted smell) as part of
the work we're touching, not as unrelated refactoring.

### 4.2 The evidence injection

`_validate_body(cand, impact=None)` gains an optional `impact` kwarg. When present, a
compact deterministic block is prepended to the prompt, e.g.:

```
DETERMINISTIC REPLAY (authorization diff — this is ground truth, not a guess):
  identities: owner=<name>, cross=<name|none>
  verdict: <top.vuln_class> confidence=<top.confidence> — <top.why>   # or: no unauthorized access observed
  theory impact_bet: <bet_claim>
Confirm ONLY if this deterministic evidence supports it; a null/empty diff is a reason to REJECT.
```

The gate keeps final authority: it returns `confirmed`/`severity`; `scope_audit` still
runs on the combined poc; `sd.confirm` still promotes. The verdict is decisive evidence,
never an auto-promote.

### 4.3 Identity + transport sources

- **Identities** — the saved AuthContexts under `targets/<apex>/sessions/*.json`, resolved
  the same way the auth_hunt path builds `live_ctxs` (`AMATERASU_APEX_DIR` is already set;
  `session`/`live` modules already load them). Loaded once per host and passed in.
- **send_fn** — the egress-proxy-backed HTTP transport (the same one the replay-mcp /
  arsenal runner uses). **MUST** route through the egress proxy tier — the host runs no
  VPN, so this is the only IP cover. Injected (a fake in tests).

## 5. Safety — all three gates intact

1. **Scope gate** — `replay()` already fail-closed on the request URL AND any
   reconstructed `Host:` header; an out-of-scope replay returns `{"refused": ...}`.
   `scope_audit` still runs on the promoted poc.
2. **No destructive traffic** — `confirm=False` always. A non-idempotent method
   (POST/PUT/PATCH/DELETE) returns `{"refused": "destructive-needs-confirm"}` →
   `own` has no body → verdicts `[]` (or, when the whole candidate is non-idempotent and
   nothing replays, the check still returns a `ran` dict with `refused` set). No mutating
   traffic is ever sent from validation.
3. **7-Q gate owns promote** — the LLM validate still decides; deterministic verdict is
   evidence only.

**Fail-safe:** every path in `impact_check` is inside try/except → `None` on any error →
today's pure-LLM validate, byte-unchanged. A `None`/mock strategist, absent identities,
absent egress, or `--mock` all yield `None`.

## 6. Testing (all deps injectable + `--mock`)

**`agent/tests/test_impact_validation.py`** (unit, fake `send_fn`):
- idor verdict when `cross.body == own.body` (cross-user read).
- bac verdict when `unauth.body == own.body` (unauth access), single-identity partial.
- `verdicts: []` when own/cross/unauth all differ (weak claim → gate can reject).
- `None` on non-authz vuln_class.
- `None` on empty `identities`.
- non-idempotent method → refused slot, no destructive send (assert fake send_fn never
  called with a mutating method / or `confirm` never True).
- `send_fn` raises → `None` (fail-safe).
- owner/other resolution: `cand.identity` honored; single identity → `other=None`.

**`agent/tests/test_validate_impact_wiring.py`** (orchestrator wiring, fakes):
- `_validate_body` receives the impact block when `impact_check` returns a dict.
- a positive deterministic verdict + LLM `confirmed` still passes `scope_audit` before
  promote; an out-of-scope poc still blocked.
- `impact_check → None` → validate path byte-identical to today (pure-LLM fallback);
  test proves the fallback by asserting no replay event emitted.
- both validate sites (main + forced-consult) go through `_validate_candidate`.

**`--mock`** — no identities / no egress → `impact_check → None` → whole loop offline,
validate unchanged.

## 7. Files

| File | Change |
|---|---|
| `agent/impact_validation.py` | **new** — `impact_check` + `_AUTHZ_CLASSES` + identity/instance helpers |
| `agent/orchestrator.py` | extract `_validate_candidate` (both sites); load identities + egress `replay_send_fn` per host; `_validate_body(cand, impact=)` kwarg + evidence block; emit `impact_check` event |
| `agent/config.py` | (if needed) `_AUTHZ_CLASSES` constant, or keep it in the new module |
| `agent/tests/test_impact_validation.py` | **new** — unit |
| `agent/tests/test_validate_impact_wiring.py` | **new** — wiring |

## 8. Out of scope (YAGNI)

- The SP4 co-pilot validate path — already calls `replay_matrix` directly; no theory/
  impact_bet in co-pilot mode (Decision Q6: orchestrator-only).
- The carried slice-3b review finding #5 (resumed-run re-distill writes duplicate
  `target-theory` records) — orthogonal to validation; separate follow-up.
- Capturing the other identity's own baseline at the same endpoint (`own_other_body`) —
  the cross==owner-body heuristic is sufficient; matches co-pilot precedent.

## 9. Decisions locked (2026-07-09)

- **Q1 trigger:** authz-class candidate + ≥1 identity; `impact_bet` biases, doesn't gate.
- **Q2 verdict→gate:** inject as evidence; 7-Q gate promotes (never auto-promote).
- **Q3 placement:** new module `agent/impact_validation.py`.
- **Q5 one-identity:** run own-vs-unauth partial (catches unauth-access/BAC).
- **Q6 scope:** orchestrator autonomous validate only.
