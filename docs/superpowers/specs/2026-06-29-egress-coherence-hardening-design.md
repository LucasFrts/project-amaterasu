# Egress Coherence Hardening — Design / Spec

**Date:** 2026-06-29
**Status:** Approved (brainstorming) — pending implementation plan

## Problem

Two egress remediation batches landed on `main` recently. They added the
deterministic *reachability* gates but left the egress layer **incoherent and
largely unexercised live**:

- **The leak check is dead code.** `agent/vpn_check.py` ships `egress_public_ip()`
  and `assert_not_real_ip()`; grep shows **zero callers** repo-wide. The gate only
  calls `check_connectivity` ("is `haproxy:8888` open"). The module's own docstring
  promises both (a) endpoint reachable **and** (b) public IP seen ≠ operator's real
  IP — only (a) is wired. If haproxy is up but its upstream VPN tunnel is down or
  fail-opens to direct, tools dispatch and **leak the real IP while the system
  reports "egress OK."** This contradicts the core model: the host has NO VPN, so
  the egress layer is the *only* IP cover.
- **The live autonomous path is unexercised.** The recently-found C1 bug
  (`check_connectivity(PROXY_URL)` couldn't parse a scheme-prefixed URL, so the
  default `--egress proxy` made the recon+fingerprint gates fail-closed **even when
  healthy** — the default pipeline discovered zero hosts) proves the primary
  entrypoint was inert since the gates landed. The test suite is green because it is
  **mocked** (`FakeProvider`, injected `runner_fn`/`vpn_check_fn`). Mock tests
  verify logic, not live seams.
- **Hunt-tool egress isn't code-enforced.** `dispatch.py` threads no egress. Recon
  and fingerprint are code-threaded (deterministic). Hunt tools rely on the LLM
  copying `--egress X` from `SKILL.md` text; a forgotten flag falls to `runner`'s
  `off` default → refuses → hunt silently does nothing. This is the one safety-layer
  knob left to LLM judgment, against the project's stated philosophy.
- **Coherence/drift debt.** `"rank"` is still a selectable phase though Task 2 made
  ranking unconditional (a silent no-op); `POOL_SIZE` must equal the `egress-N`
  service count by hand (no guard); the RAG index must be re-ingested after any
  skill edit by hand (no guard) — a stale index serves outdated guidance.

**Root cause:** egress was bolted on gate-by-gate, each unit-tested in isolation,
never run as a whole against a real or realistic network. The reachability gates
shipped; the actual IP-masking guarantee and the hunt-path enforcement did not.

## Goals

Make the egress layer actually safe and exercised end-to-end. Four workstreams in
one spec; each is an independently testable deliverable.

**Non-goals:** rebuilding the mesh, changing the VPNGate/Proton tiers themselves,
adding new tools, or any unrelated refactor.

## Global Constraints

- Tests run from INSIDE the repo (`python3 -m pytest agent/tests …` /
  `arsenal/tests …`); root `conftest.py` roots imports — no `PYTHONPATH`. Runtime
  `python3 -m amaterasu.…` runs from the PARENT dir.
- **All network primitives stay injectable** so WS-1/WS-2 are fully offline and
  deterministic. No test may touch a real network.
- **Fail-closed is preserved and strengthened, never loosened.** Any uncertainty
  (unknown real IP, unknown exit IP, exit == real, unreachable) → unsafe → the gate
  trips → no dispatch.
- `--egress off` keeps its current meaning: BARE real IP, debug only, hard-refuses a
  real target without `--i-know-this-leaks`.
- The three deterministic safety layers keep their shape; WS-1 strengthens layer-1
  (the gate), WS-3 strengthens the tool backstop.

---

## WS-1 — Wire the leak check (safety)

### New module: `agent/egress_guard.py`

Owns the real egress verdict, keeping `orchestrator.py` lean and the logic unit-
testable in isolation. All side-effecting calls are injected.

Interfaces:

```python
def bootstrap_real_ip(*, bare_fetch_fn) -> str | None:
    """One direct (un-proxied) GET to the IP-echo at startup to learn the operator's
    real public IP. Cached for the run. Any failure → None (treated as unsafe by
    egress_safe)."""

def egress_safe(tier: str, *, real_ip: str | None, connect_fn, proxy_fetch_fn) -> bool:
    """True IFF (a) check_connectivity(<tier endpoint>) succeeds AND
    (b) assert_not_real_ip(egress_public_ip(fetch_fn=proxy_fetch_fn), real_ip).
    Fail-closed: real_ip is None → False; exit IP None → False; exit == real → False.
    Result is cached per tier for the run."""

def build_vpn_check_fn(tier: str, *, bare_fetch_fn=None, proxy_fetch_fn=None,
                       connect_fn=None) -> callable:
    """Returns the zero-arg callable the orchestrator passes as vpn_check_fn.
    Bootstraps real_ip once (cached), then returns egress_safe(tier, ...) per call
    (cached per tier). Defaults wire real http/connectivity; tests inject fakes."""
```

- `vpn_check.py` keeps its primitives (`check_connectivity`, `egress_public_ip`,
  `assert_not_real_ip`) unchanged — now actually called.
- **IP-echo endpoint** is configurable in `arsenal/egress/config.py`:
  `EGRESS_IP_ECHO_URL` (default a plain-text public-IP echo, e.g.
  `https://api.ipify.org`). `bare_fetch_fn` GETs it directly; `proxy_fetch_fn` GETs
  it through the tier's proxy (`PROXY_URL` for `proxy`; the direct exit for
  `direct`).
- **Gate unchanged in shape.** `orchestrator.py` still does
  `if egress != "off" and not vpn_check_fn(): <skip, fail-closed>` for both recon
  and fingerprint. Only `vpn_check_fn` gets real teeth (built via
  `build_vpn_check_fn(args.egress)`).
- **Cost:** one bare fetch + one proxy fetch per tier per run (cached). The bare
  fetch is to a benign IP-echo, never the target.

### Accepted trade-off (confirmed)

If the startup bare-fetch cannot reach the IP-echo, `real_ip` is `None` → every tier
is unsafe → the run refuses to dispatch. This couples each run to one external echo
being reachable. Accepted as the safe default. (A future fallback — e.g. a second
echo URL — is out of scope here.)

### Tests — `agent/tests/test_egress_guard.py`
- `bootstrap_real_ip` returns the echoed IP; returns `None` when `bare_fetch_fn`
  raises.
- `egress_safe` truth table: reachable + exit≠real → True; unreachable → False;
  exit==real → False; real_ip None → False; exit None → False.
- Per-tier caching: `proxy_fetch_fn`/`connect_fn` invoked once per tier across
  repeated `vpn_check_fn()` calls.

---

## WS-2 — Live-wiring smoke harness (confidence)

### `agent/tests/test_smoke_pipeline.py`

Runs `run()` across the full phase machine (`recon → fingerprint → triage → hunt →
validate → report`; ranking is unconditional within-host per WS-4, not a phase
token) using the **real** default `vpn_check_fn` (built by WS-1),
`_build_runner_fn`, the phase machine, and the gates. Stubs **only** the lowest
primitives:

- `subprocess.run` — fake `nc` (egress reachability) and fake `docker exec` (tool
  output / `which`).
- The HTTP fetch_fns — fake IP-echo (bare → a "real" IP; proxy → a different "VPN"
  IP) and fake tool HTTP.
- The LLM provider — a scripted `FakeProvider` (the provider is not the wiring under
  test; the point is the egress/phase wiring).

**Crucially it does NOT inject `vpn_check_fn`** — it uses the real default, so a
C1-class URL-parse bug surfaces.

Assertions:
- **Healthy fakes** (nc success, proxy IP ≠ real IP) with `--egress proxy` → recon
  discovers hosts and the pipeline advances through the phases.
- **Failing-nc fake** → recon skipped (gate trips), no hosts.
- **Leak fake** (proxy IP == real IP) → gate trips even though nc succeeds (proves
  WS-1 is wired, not just reachability).

---

## WS-3 — Deterministic hunt-tool egress

- `agent/orchestrator.py` `main()`: set `os.environ["AMATERASU_EGRESS"] =
  args.egress` (the run tier) before dispatch.
- `arsenal/runner.py` `run()` / its argparse: when `--egress` is **omitted**,
  default to `os.environ.get("AMATERASU_EGRESS", "off")` (i.e. inherit the run's
  tier; fall back to `off` only when the env is unset, preserving today's behavior
  for standalone `runner` invocations).
- `--egress off` still hard-refuses a real target without `--i-know-this-leaks`.
  An explicit per-tool `--egress` still overrides.
- Effect: agent-dispatched hunt tools that forget the flag inherit the run's masked
  tier instead of silently refusing — deterministic cover, no caging of the agent's
  Bash.

### Tests — extend `arsenal/tests/test_runner_egress.py`
- env set, no `--egress` → effective tier == env value.
- env set, explicit `--egress direct` → explicit wins.
- env unset, no `--egress` → `off` (back-compat).

---

## WS-4 — Hygiene

### Drop the vestigial `rank` phase
- Remove `"rank"` from `config.PHASES`, the `--phases` help text, and any docs/CLAUDE
  references. Ranking remains unconditional (Task 2 behavior). `--phases` listing no
  longer advertises a no-op.
- Test: a phase run with `--phases recon,fingerprint` still ranks within-host
  worklists (unchanged), and `"rank"` is no longer an accepted phase token.

### `POOL_SIZE` invariant guard — `arsenal/tests/test_pool_size_invariant.py`
- Parse `arsenal/docker/docker-compose.yml`, count services matching `egress-\d+`,
  assert the count `== arsenal/egress/config.py POOL_SIZE`.

### RAG drift guard
- `rag.build ingest` writes a manifest beside the index:
  sorted `{skill_file_relpath: sha256}` for every ingested `arsenal/skills/*/SKILL.md`
  (and any other ingested source set the build already enumerates).
- `rag/tests/test_rag_drift.py` recomputes the hashes and asserts they match the
  manifest. **Skips when the manifest is absent** (index is gitignored/rebuildable —
  absence is "not yet ingested", not a failure), keeping the offline suite green.
- A drift → the test fails with "skills changed since last ingest — run
  `python3 -m amaterasu.rag.build ingest`".

---

## Architecture / units (summary)

| Unit | Responsibility | Depends on |
|---|---|---|
| `agent/egress_guard.py` (new) | real egress verdict: bootstrap real IP, per-tier safe check, build `vpn_check_fn` | `vpn_check.py` primitives, `egress/config` (echo URL, PROXY_URL) |
| `agent/vpn_check.py` | low-level primitives (now actually called) | stdlib |
| `agent/orchestrator.py` | uses `build_vpn_check_fn`; sets `AMATERASU_EGRESS`; drops `rank` from PHASES | egress_guard, config |
| `agent/config.py` | `PHASES` without `rank` | — |
| `arsenal/runner.py` | `run()` inherits `AMATERASU_EGRESS` default | os.environ |
| `arsenal/egress/config.py` | `EGRESS_IP_ECHO_URL` constant | — |
| tests | egress_guard unit, smoke pipeline, runner default-tier, pool-size invariant, rag drift | injected fakes |

## Error handling

- Every network op is injectable and wrapped; any failure → fail-closed (unsafe /
  gate trips / tool refuses), never fail-open.
- Unknown real IP and unknown exit IP are both "unsafe."
- The smoke harness exercises both the safe and the unsafe branches.

## Testing strategy

- WS-1, WS-3, WS-4 are pure unit tests (offline, injected fakes).
- WS-2 is an offline integration test over the real wiring with low-level fakes.
- Whole suite must stay green offline: `python3 -m pytest arsenal/tests rag/tests
  agent/tests plugin/tests -q`.

## Out of scope / deferred

- A live smoke against a real benign target through the real mesh (chose CI
  fake-network instead).
- A second IP-echo fallback for WS-1's bare-fetch coupling.
- The Proton direct-tier exit-IP live verification (separate, environment-gated).
- Orphaned `dependencies/` scripts left by the earlier prune-7 (dead, harmless).
