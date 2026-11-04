# Stage 5 — Correction Round (2026-10-31)

Closes the two Stage-4 reviews of the four-branch convergence. Companion to
`2026-10-31-four-branch-convergence.md` (rulings C1–C9 still bind).

Source reviews (authoritative detail — an implementer MUST read its own
findings in full):
- `<S>/review-hunter.md` — bug-bounty-hunter lens. 22 findings (5 P0, 6 P1, 8 P2, 3 P3).
  Verdict FIX-FIRST. Impact as merged ~+10–20% relative probability of a confirmed
  finding, *plausibly negative* on Cloudflare-fronted targets and on any app that
  reflects a param into a `<script>`; ~+40–60% with the five P0s fixed.
- `<S>/review-pentester.md` — ROE/safety lens. 10 findings (3 High, 4 Medium, 3 Low).
  Verdict FIX-FIRST, an autonomous run is NOT ROE-safe today.

`<S>` = `/tmp/claude-1000/-home-lucas-projects-bug-bounty-amaterasu/eeb8fefc-acb9-4c59-9bf8-03290886100b/scratchpad`

Both reviews independently reached the same shape: the mechanics that were built
are sound (the `Pacer` is correct, the two corpus seams are genuinely closed, the
tool-reach invariants hold on all four branches), and the damage is concentrated
in the **evidence path** — what the oracle accepts as proof, what it throws away,
and what the operator is told. Fix that and the work pays; ship it as-is and it
is a wash or worse on the most common target shape.

---

## Triage rulings

**D1 — In scope for this round:** every P0 and every High, plus the P1/Medium
items that sit on the evidence path, on the ROE bound, or on a strict regression
vs `main`. Everything else (P2, P3, Low) is deferred and must be listed, not
silently dropped — each owner appends its deferred set to its branch plan.

**D2 — The oracle is one unit, owned by `slice0` alone.** F1, F2 and F3 are three
faces of the same defect: the gate exemption and the breakout check disagree about
what counts as proof. `corpus` inherits `slice0`, so these are fixed ONCE, in
`slice0`, and `corpus` re-rebases afterwards (this is C1 again — it has already
bitten once this round and the corpus implementer handled it correctly).

**D3 — `evidence.is_waf_block_response` must stop matching a bare vendor string.**
C4 narrowed the statuses it is consulted at and left the helper itself alone;
review F3 shows that was not enough, because Cloudflare auto-injects its
analytics and email-decode scripts into ordinary HTML — so on a CF-fronted target
a real SQL-error 500 and a real 403 authz surface are refused by the oracle *and
deleted from the corpus*. The helper needs a block-page signature (status +
challenge/ray markers + body shape), not a substring. This is the single finding
most likely to make the whole convergence negative in the field.

**D4 — `probe_many` goes through the pacer.** It is new in `slice0`, it is in
`DEFAULT_ALLOWED`, and it sends 50 requests per call on a `random.uniform` jitter
with no per-run budget (~5,200 requests/wave at ~32 rps across a 4-wide wave).
`slice0`'s own T9 added that jitter as "minimal pacing"; it is not pacing. Route
it through `Pacer` and give it a per-run call budget.

**D5 — the unpaced content-discovery tools get the same gate as ffuf.**
`gobuster`/`dirsearch` are unpaced, uncapped and not behind any opt-in, and
`--recon-strategist` is default-ON, so a plain-defaults run fires 9,000–36,000
requests/host at 50–200 rps. This is pre-existing on `main` — but merging `corpus`
publishes a cross-cutting rate-ceiling claim that this path makes false, so it is
in scope here, not deferred to a future branch. Same treatment as ffuf: behind
`--content-discovery` (default off), paced, per-host budget.

**D6 — the wave wall must not outlive its own reservations.** The 300 s recon wave
wall is shorter than the pacer waits the ROE fix introduced, and
`shutdown(cancel_futures=True)` cancels only *queued* futures — a worker parked in
`acquire_many` wakes and launches its tool after the wave gave up, unaccounted and
outside the phase that reserved it. With `FFUF_DEST_HOST_CAP=5` the ffuf pass needs
375 s > 300 s, so this is the DEFAULT outcome. Either the wall accounts for the
reservation or the reservation is bounded by the wall; a tool must never fire after
its wave is dead.

**D7 — token accounting must match the wire.** The pacer under-charges 1.84×
(≈1,722 charged vs ≈3,160 real requests per core host; peak ~8 rps/host against a
declared 2.0, ~70 rps/apex against a declared 8.0). katana is charged 120 for 360
permitted and ffuf 600 for 1,800 — the ffuf comment gets the per-*dispatch* number
right and then divides it across dispatches. Fix the arithmetic and delete
`tools.yaml:318`'s contradictory `-rate 60 -t 30`. A declared ceiling that the code
exceeds by 1.84× is a dishonest ceiling.

**D8 — the corpus cap is the real throughput story; say so, don't paper over it.**
Only ~3–5% of the ranked corpus reaches the oracle (~8–15 endpoints/host), because
the 100-scenario assembly/send cap discards ~90%. The corpus is therefore a
re-prioritiser, not a throughput gain — which is a legitimate outcome and matches
K2 (do NOT raise the budget here). What is NOT acceptable is F6: corpus-first
ordering starves the strong-tier path templates, and together with
`--content-discovery` off it removes every live path to `/.git/config` and
`/actuator/env`. That is a strict regression vs `main` and must be closed by
reserving the path-template tier, not by raising the cap.

**D9 — wire the rooting shim, or make it fail loud. Not the middle.** The pentester
lens overrides the implementer's judgement and my earlier read: leaving
`agent/mcp/launch.py` built-but-unwired is NOT the safer state, because a stale
`AMATERASU_IMPORT_ROOT` from another worktree is a *silent wrong-checkout success*
— Claude Code imports a different branch's `arsenal` `EXPOSED` allowlist and
`replay` scope gate, inside a security tool. That is worse than a connection
error. The implementer stopped for a real reason (a cwd asymmetry between the
bridge's spawn path and Claude Code's project-root convention, written up in the
branch plan) — so resolve that asymmetry explicitly: settle the premise with a
read-only probe, then either wire the shim into the registries or restore a loud
`ModuleNotFoundError`-shaped failure. Validating the env var against the checkout
that uses it is required either way.

**D10 — merge order gets one cherry-pick.** `capabilities` stays live in `main`'s
`.mcp.json` until `mcproot` lands, and `mcproot` is last in the merge order. Land
the `capabilities` deletion first, as its own cherry-pick onto `main`, before the
other three merge. Everything else about the order stands: `slice0` → `corpus` →
`tuihome` → `mcproot`.

**D11 — the operator must not be told a target is untouched when it isn't.** An
unreadable `state.json` (a routine root-owned arsenal artifact) is currently
indistinguishable from an absent one, so the brief reports "nunca executado / sem
eventos / zero blockers" and invites a fresh hunt against a target that already
has a full run on disk. `scan_all` already classifies it `not_readable` — the brief
just ignores that. This is the same fabricated-confidence class the branch's own
Task 6/7 adjudications existed to kill.

---

## Assignment

Two implementers at most run concurrently; tests serially with `-n0`.

### Wave C (parallel)
- **C1 — `slice0`**: hunter F1, F2, F3 (per D2/D3), D4 (`probe_many` through the
  pacer), and the battery-budget question the hunter flags as half the total
  impact lift — verify its claim against the code before changing a number, and
  respect K2. Plus its own P1s from `review-hunter.md`.
- **C2 — `tuihome`**: hunter F11 (per D11), the pentester's folder-name-derived
  `--egress off` (decide from `program.txt`, not the directory name), the egress
  doc overclaim its own implementer left undone, and the runlock pid-liveness
  residual.

### Wave D (parallel, after Wave C)
- **D1 — `corpus`**: re-rebase onto `slice0`'s new tip FIRST (the oracle changed
  again), then D5, D6, D7, D8/F6.
- **D2 — `mcproot`**: D9, plus preparing D10's cherry-pick.

### Stage 6
One verification pass over the four branches — re-run each suite serially,
re-prove the launch-path and ROE properties the reviews proved, then merge in
order with D10's cherry-pick first. No new features.

---

## Global constraints (unchanged, plus two)

1. Work only in your assigned worktree. No merges. Commit by explicit path,
   never `git add -A`. Each commit message ends with
   `Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>`.
2. TDD: failing test first, confirm it fails for the stated reason, then
   implement. Mutation-proof every P0/High: revert the fix, show the test red.
3. Tests serially: `-n0`. Never `-n auto`. **A hook rewrites commands containing
   the literal word `pytest` into a fake "No tests collected" line** — run tests
   through a wrapper script in the scratchpad.
4. Deterministic code only; no LLM call; no new phase token.
5. No network traffic. No orchestrator run against a real host. `--mock` against
   a scratch scope dir only.
6. A finding that turns out to be wrong at the code: stop that item, append what
   you found and why to your branch plan, commit the note, move on. Do not
   improvise a redesign.
7. **Do not re-review.** Stage 6 verifies; your job is to fix.
