# Payload Forge — a dedicated payload-craft specialist for the hunt loop — Design Spec

**Date:** 2026-08-30
**Branch (proposed):** `feat/payload-forge` (off `main` @ a35aef4)
**Status:** approved-for-planning

## Context

A prior run exposed a concrete quality gap: the hunt agent's payloads are juvenile.
Classes whose proof depends on a **well-crafted, often encoded or obfuscated payload**
— RCE, deserialization, SSTI, XSS, XXE, SQLi behind a filter — are never reached,
because the hunter improvises its payload inline between HTTP requests. Today the hunt
prompt (`orchestrator.py:_hunt_body`) gives the hunter a single orientation step
(`mcp__rag__rag_search` once) and then tells it to "pick the highest-signal payloads
for this class and fire them". The result: canonical textbook payloads, no encoding
variants, no WAF/filter awareness, no explicit oracle. The skill
`skills/payloads-waf-bypass` exists but only reaches the hunter as persona text.

The senior-consult layer (`consult.py` + `_run_consult`) already proves the pattern we
want: a specialized model, invoked with a bounded budget and a disk cache, hands the
hunter an exact next move. This spec applies the same spine to payload craft — but
**proactively**, before the hunt spends its turns, and with the mechanical parts
(encoding variants, destructive-payload filtering, caching) implemented as
deterministic code rather than LLM judgment.

## Goals

- A payload specialist forges **ranked test scenarios** (payload + injection point +
  encoding + ready request + observable oracle) for payload-dependent vuln classes.
- The mechanical work — encoding/obfuscation variants, safety filtering, caching,
  ranking, capping — is deterministic code, per the repo's design philosophy.
- Cost stays bounded: one LLM forge per `(host, vuln_class, tech_sig)`, cached on disk,
  under a per-run budget.
- Every failure mode degrades to today's behaviour. The forge can never block, slow
  down, or crash a hunt.

## Non-goals

- No new phase in `config.py:PHASES`. The forge is a step inside hunt dispatch.
- The forge does **not** send traffic and does **not** confirm findings. It advises,
  exactly like the senior. The hunter executes; the 7-Q gate confirms.
- No reactive `needs_payloads` consult trigger in this spec (see Fast-follows).
- Nothing target-specific. Mutators and the safety gate are generic per class/stack.

## Design decisions (settled during brainstorming)

| Question | Decision |
|---|---|
| Trigger | **Proactive per class** — before hunt dispatch, when `vuln_class ∈ PAYLOAD_CLASSES` |
| Generation | **LLM + RAG + deterministic mutator** — LLM supplies context-aware base payloads; code expands encodings |
| Output | **Ranked test scenarios**, not bare payload strings |
| Granularity | **One forge per `(host, vuln_class, tech_sig)`**, disk-cached |
| Safety | **Non-destructive proof only, enforced by a code gate**, not by persona text alone |

## Architecture

Four new modules; all logic lives outside `orchestrator.py`.

| File | Responsibility |
|---|---|
| `agent/payload_forge.py` | `forge(item, fp, …) -> list[Scenario]`. Class gate, `ForgeLedger` (budget + disk cache), `run_agent("payload_smith", …)` dispatch, schema validation, mutate → gate → rank → cap. |
| `agent/payload_mutate.py` | Pure encoding/obfuscation functions + per-class registry. Zero LLM. |
| `agent/payload_gate.py` | Deterministic fail-closed filter that drops destructive payloads before they reach the hunter. |
| `agent/roles/payload_smith.md` | The specialist persona (inline skill `payloads-waf-bypass` + the class skill via `personas._ROLE_SKILL`). |

Config additions in `agent/config.py`:

- `PAYLOAD_CLASSES` — `rce`, `command-injection`, `deserialization`, `xss`, `ssti`,
  `sqli`, `xxe`, `ssrf`, `nosqli`, `prototype-pollution` (normalized via
  `vuln_catalog.normalize_vuln_class`).
- `PAYLOAD_MAX_SCENARIOS = 6`, `PAYLOAD_MAX_VARIANTS_PER_BASE = 3`,
  `PAYLOAD_MAX_BYTES = 4096`.
- `PHASE_MODELS["payload_smith"] = MODEL_MID`, plus a thinking tier entry.
- `forge_budget(live_hosts) = max(4, live_hosts * 2)`.

### Flow (per lead)

```
lead ─▶ vuln_class ∈ PAYLOAD_CLASSES? ──no──▶ hunt unchanged
          │yes
          ▼
     cache key = host | vuln_class | tech_sig(fingerprint)
       hit  ─▶ reuse cached scenarios (0 tokens)
       miss ─▶ payload_smith (LLM, RAG-grounded) ─▶ base payloads
                       ▼
              payload_mutate   (code: encoding variants, dedupe, cap)
                       ▼
              payload_gate     (code: drop destructive)  ──▶ rejected → `payload_rejected` event
                       ▼
              rank + cap 6 ─▶ state.json (auditable, replayable)
                       ▼
              "TEST SCENARIOS" block prepended to _hunt_body ─▶ hunter executes
```

The orchestrator gains one ~10-line helper (`_forge_scenarios`) called immediately
before `run_agent("hunt", …)`, mirroring the `_run_consult` pattern, plus an optional
`scenarios=` argument on `_hunt_body`. `_process_hunt_result` is untouched.

## Data contract

A `Scenario` (what the hunter receives):

```json
{
  "id": "s1",
  "vuln_class": "ssti",
  "payload": "${T(java.lang.Runtime)...}",
  "encoding": ["url", "unicode"],
  "inject_at": {"location": "param|header|body|path|cookie", "name": "q"},
  "request": "GET /search?q=%24%7B... HTTP/1.1\nHost: …",
  "oracle": {"type": "reflect|timing|callback|error|diff",
             "marker": "amt7f3x",
             "expect": "body contains 49 (result of 7*7)"},
  "why": "Thymeleaf in fingerprint; sandbox bypass via T()",
  "rank": 1
}
```

Schema validation is strict: an item missing `payload` or `oracle` is discarded — an
untestable hypothesis is not a scenario.

The injected hunt-body block is a compact numbered list plus the instruction: *execute
in order, stop at the first satisfied oracle, report `scenario_id` on the candidate; if
all fail, report what the filter did to each one (reflected-but-escaped / 403 WAF /
parser error) before killing the lead or consulting.* This feeds the existing consult
layer real evidence instead of "I got stuck".

## Deterministic layers

### `payload_mutate.py`

Each mutator is `str -> str | None` (`None` = not applicable to this payload). Per-class
registry:

| Class | Mutators |
|---|---|
| xss | url, double_url, html_entity, `fromCharCode`, unicode-escape, case-mix |
| sqli | comment-split `/**/`, case-mix, whitespace-alt (`%0a`/`%09`), url, double_url |
| ssti | unicode-escape, nested template, url |
| rce / command-injection | `$IFS`, quote-split (`w'h'oami`), `echo <b64>\|base64 -d` wrapper, url |
| deserialization | base64, gzip+base64, url (wire encoding — the gadget comes from the smith) |
| xxe | UTF-16, parameter-entity split |
| ssrf | decimal/octal/hex IP, IPv6-mapped, `@`-userinfo, redirect chain |
| nosqli | operator as JSON vs urlencoded, unicode |
| prototype-pollution | `__proto__` vs `constructor.prototype`, JSON vs querystring |

Rules: pure functions, hash dedupe, `PAYLOAD_MAX_VARIANTS_PER_BASE` cap, and the canary
marker must survive the transform (the oracle has to stay observable).

### `payload_gate.py`

Deny rules run over both `payload` and the full `request`:

- Destructive FS: `rm -rf`, `mkfs`, `dd of=/dev/`, `> /etc/`, `INTO OUTFILE/DUMPFILE`
- DB: `DROP TABLE|DATABASE`, `TRUNCATE`, `DELETE`/`UPDATE` without `WHERE`
- Availability: shutdown/reboot, fork bomb, `while(true)`, `sleep > 10`, `BENCHMARK`,
  unbounded entity expansion (billion laughs)
- Persistence / reverse shell: `nc -e`, `bash -i >& /dev/tcp`, `curl|sh`,
  `authorized_keys`, `crontab`
- Size: payload above `PAYLOAD_MAX_BYTES`

Allowed proof primitives: `sleep 5`, `7*7`, reflected marker, interactsh callback,
parser error. Non-string input is rejected (fail-closed). A rejected scenario never
reaches the hunter and emits a `payload_rejected` event naming the rule.

This gate is **additive** — it does not replace the scope gate or the ROE prefix, and it
runs after both.

## Budget, cache, degradation, telemetry

- **Cache key**: `host | vuln_class | tech_sig`, where `tech_sig` is a short hash of
  (server, products/framework, WAF) from the host fingerprint. Stored at
  `targets/<apex>/payload-cache.json`, same conventions as `consult-cache.json`
  (corrupt/unreadable → start empty, never crash; writes are best-effort).
- **Budget**: `forge_budget(live_hosts) = max(4, live_hosts * 2)` LLM forges per run.
  Cache hits do not consume budget. Exhausted → hunt proceeds unchanged.
- **Degradation is always fail-open for the pipeline**: LLM timeout, malformed output,
  invalid schema, gate emptied the set, budget exhausted → `forge` returns `[]` and the
  hunt runs exactly as it does today.
- **Telemetry**: a `payload_forge` event (key, `cache_hit`, `n_base`, `n_after_mutate`,
  `n_rejected`, class, model) and `scenario_id` carried on the candidate — enough for
  `cost_report.py` / the graph to report **confirmation rate per payload family**.
- **CLI**: `--payload-forge on|off` (default `on`), required for eval ablation.
- **`--mock`**: `FakeProvider` returns canned scenarios while mutate + gate run for
  real, so wiring is testable at $0.

## Testing (TDD — tests precede implementation for each module)

- `payload_mutate`: every mutator (applicable / `None`), dedupe, cap, registry covers
  **all** `PAYLOAD_CLASSES`, marker survives every transform.
- `payload_gate`: destructive→rejected table (rm -rf, DROP TABLE, fork bomb, `nc -e`,
  `sleep 60`, billion laughs) × legitimate-proof→allowed table (`sleep 5`, `7*7`,
  marker, interactsh); non-string → rejected.
- `payload_forge`: cache hit ⇒ zero provider calls; invalid schema discarded; budget
  exhausted ⇒ `[]`; gate empties everything ⇒ `[]`; rank order stable.
- `orchestrator`: a non-payload class does not forge; the TEST SCENARIOS block appears
  in the hunt body when it does; **a raising forge does not break the hunt** (explicit
  regression test).
- `eval`: Tier A mock wiring gate ($0); Tier B Juice Shop with and without
  `--payload-forge`. Acceptance criterion: injection/XSS candidates above the current
  baseline.

## Risks

- **Prompt bloat.** Six scenarios plus the instruction block grows the hunt prompt. The
  `PAYLOAD_MAX_SCENARIOS` cap and compact rendering bound it; measure hunt token cost in
  the Tier B ablation.
- **Hunter ignores the scenarios.** Mitigated by the ordered-execution instruction and
  the `scenario_id` requirement on candidates, which also makes ignoring it visible in
  telemetry.
- **Over-filtering.** An aggressive gate could drop legitimate proof payloads. The
  allowed-primitives test table is the guard; `payload_rejected` events make it
  auditable.
- **Cache staleness.** `tech_sig` changes when the fingerprint changes, so a re-fingerprinted
  host re-forges naturally.

## Fast-follows (out of scope here)

1. Reactive trigger: a `needs_payloads` consult reason so a blocked hunter can request a
   second, WAF-response-aware forge round.
2. Feed confirmed/dead payload families into two-tier memory so future runs skip families
   that died on the same stack.
