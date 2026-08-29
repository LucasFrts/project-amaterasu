---
name: idor-replay
description: Use when hunting an authenticated surface and you hold a concrete object-scoped request (a captured or observed XHR/fetch with a real object id in the path/params). Replay it as a second account or unauthenticated to test IDOR/BAC, or fire a race to test double-spend / limited-resource abuse. Requires >=1 saved AuthContext for the apex.
capability_id: idor-replay
doc_id: idor-replay
category: web
vuln_class: null
---

# IDOR / BAC / race replay

You have a concrete request that references an object you own (e.g.
`GET /api/orders/8412`). Test whether another account — or nobody — can reach it,
and whether a state-changing action races.

## Tools (MCP `replay` server)

- **`replay(url, method, as_identity, headers, body, justification)`** — replay one
  request as `as_identity` (a saved AuthContext name, or `"none"` for unauth).
  Returns `{status, len, body_snippet, refused}`. A mutating method
  (POST/PUT/DELETE/PATCH) requires a `justification`.
- **`replay_race(url, method, justification, mode, n, as_identity, other_identity)`**
  — `mode="burst"` fires N copies as one identity (double-spend); `mode="cross"`
  alternates two identities (two-user race). Always requires a `justification`.

## Method

1. **Confirm you own it.** Note the object id and your account's baseline response.
2. **Cross-account read:** `replay(url, as_identity="userB")`. Compare its
   `body_snippet` to your own baseline. Same object + 200 = candidate IDOR. A
   different object or 401/403/404 = properly isolated.
3. **Missing-auth:** `replay(url, as_identity="none")`. 200 with the object = BAC.
4. **Race (state-changing only):** `replay_race(url, "POST", justification="…",
   mode="burst")`. `signal: true` = more successes than allowed (e.g. a coupon
   redeemed twice).

## Rules

- **Justify every mutating replay/race** — it sends real (railed) traffic.
- A **strong** IDOR needs the cross response to match YOUR object AND differ from the
  other account's own object. A single replay is a *lead*, not a confirmation — the
  deterministic dual-context sweep (auth_hunt) is what promotes it. Report what you
  observed; don't overclaim.
- Everything is scope-gated + egress-proxied by construction. A `refused` field means
  a gate blocked it (out-of-scope / mutating-without-justification / egress-leak) —
  read it, don't retry blindly.
