# amaterasu — Fingerprint → Triage → Specialized Hunt (design)

**Date:** 2026-06-17
**Status:** approved design, pending implementation plan
**Scope:** rework the engine's hunt pipeline so it fingerprints tech (server + client + JS),
triages each host into suspected vuln classes, then dispatches specialized agents driven by
those signals — with Burp used as the agents' request/response lens throughout (not a stage).

## Problem

First real run (Snapchat) exposed three gaps:

1. **No tech/version fingerprinting.** `recon.discover` only runs subfinder; `add_subdomain(host, live=True, tech=[])` always stores empty tech. The analyst RAG query is `vuln_class + tech` → with tech empty it returns generic, irrelevant intel.
2. **Burp unused / mis-modelled.** Runs used `--burp off`. Burp is the auditable request/response channel agents should use *while* probing (read reflections, diffs, timing, history) — not a final step.
3. **Hunt is undirected & generic.** The engine dispatched one generic `claude -p` per host root with empty `vuln_class`, so no specialized skill matched and findings came from the base model only. Better: a fast generic triage that finds *suspected* classes, then specialized agents (persona + matching skill) that go deep on what reacted, seeded by the triage signal.

## Architecture

New phase pipeline in `orchestrator.run()`:

```
recon ─► fingerprint ─► rank ─► triage ─► hunt(specialized) ─► validate ─► report
         (new)                  (new)     (now signal-driven)
```

`PHASES = ["recon", "fingerprint", "rank", "triage", "hunt", "validate", "report"]`

**Burp is cross-cutting, not a phase.** fingerprint/triage/hunt/validate route HTTP via `mcp__burp` to analyze real request/response traffic. Default `--burp auto` (enable if reachable on 9876, warn loudly and continue if not).

Budget: fingerprint cheap on all live hosts; triage = one fast agent per host; specialized hunt capped to N=2–3 classes/host (`--specialized-per-host`) plus the global `--max-hunts` cap.

## Components

### 1. fingerprint phase — `agent/fingerprint.py` (new, deterministic, no LLM)

Per live host, via the arsenal runner (container):

- **Server-side:** `httpx -tech-detect -title -status-code -ip -cdn`; raw headers (Server, X-Powered-By, Via, Set-Cookie flags); `nuclei -tags tech,cve` (passive) → versions + CVEs.
- **Client-side:** fetch root HTML + referenced JS (curl via Burp); regex/heuristics for framework+version (React/Angular/Vue/Next, jQuery, libs) and build hashes.
- **Deep JS:** `linkfinder` / `katana -jc` → endpoints/SPA routes; secrets regex (keys/tokens); source maps (`.map`) if exposed.

Writes to `Subdomain.state`:
```json
"fingerprint": {
  "server": {"tech": [...], "versions": {...}, "cve": [...], "waf": "...", "cdn": "..."},
  "client": {"frameworks": [{"name": "...", "version": "..."}], "libs": [...]},
  "js": {"endpoints": [...], "secrets": [...], "sourcemaps": [...]}
}
```
Also sets `subdomain.tech` = flat list (feeds the existing analyst query, today empty).

**Budget/scope:** server-side on all live; deep JS only on hosts returning `200/3xx` (`--deep-js-status 200,301,302`) to skip locked internal `403/401` hosts (e.g. the many `*.sc-corp.net`).

Feeds: (a) analyst RAG with real tech → relevant intel, (b) triage signals, (c) specialized skill selection.

### 2. triage stage — `agent/triage.py` (new) + `agent/roles/triage.md` (new persona)

Per host (after fingerprint), two steps:

- **2a. Deterministic (no LLM):** map `fingerprint` → candidate classes via rules (e.g. `Salesforce`→`[oauth-saml-sso, business-logic, idor]`; `nginx+proxy`→`[ssrf, request-smuggling, host-header]`; known CVE→its class; `graphql` endpoint in JS→`[graphql]`). nuclei cve/misconfig hits → high-confidence signals. → `det_signals: [{vuln_class, signal, confidence}]`.
- **2b. Fast generic agent (LLM, low `--max-turns` ~8, via Burp):** lean persona, no heavy inline skill. Receives host + fingerprint + `det_signals` + JS endpoints. Sends light, read-only exploratory requests via `mcp__burp`, reads request/response, decides which classes "reacted". Returns `suspected: [{vuln_class, signal, confidence, evidence}]`. **Does not attempt to confirm** — only sniffs and prioritizes.

**Merge:** final = union(det_signals, agent), dedup by `vuln_class`, confidence = max, sorted desc. Stored in `subdomain.state["suspected"]`.

### 3. specialized dispatch — `orchestrator.run()` hunt phase (reworked)

Per host (with `suspected` ordered):
- take **Top-N** classes (`--specialized-per-host`, default 2–3).
- for each `(host, vuln_class, signal)`:
  - `key = host|vuln_class`; `is_tested` skips repeats; `hunts >= max_hunts` (global) stops.
  - **analyst** runs with a strong query: `vuln_class + fingerprint.tech` → relevant RAG intel.
  - dispatch specialized: `run_agent("hunt", body, vuln_class=vuln_class)` → `build_context` injects hunt persona + matched `SKILL.md` (already implemented); **body includes the triage `signal/evidence` as seed** ("triage saw X in REQ Y, go deep on this class"); operates via `mcp__burp`, full turns (~40).
  - candidates → validate (persona + finding-validation) → `scope_audit` → confirm.

**Fallback:** host with no `suspected` (triage found nothing / pure root surface) → one generic root hunt (current behavior: hunt persona + default skills named for rag_search). No host wasted.

### 4. Burp wiring + bug #8

- `DEFAULT_ALLOWED` already includes `mcp__burp__*`. Personas (triage/hunt/validate) get explicit instruction: send every request via `mcp__burp`, read full request+response, analyze headers/body/timing/reflections — evidence comes from traffic, not assumption.
- `preflight` default `--burp auto`: enable if 9876 reachable, else WARN and continue. New doctor check: 9876 reachable **and** `BURP_MCP_JAR` set, else print setup hint.
- **Bug #8:** `agent/mcp/amaterasu-mcp.json` points `hackerone` and `caido` MCP servers at dead `claude-bug-bounty/mcp/...` paths (moved to `_old`). Fix: vendor those MCP servers into `amaterasu/dependencies/mcp/` and repoint the bundle (rag/burp already fine).

## Data model

`Subdomain.state` gains `tech` (real, was `[]`), `fingerprint` (§1), `suspected` (§2). New methods `set_fingerprint(fp)`, `set_suspected(list)`. `add_subdomain` accepts/stores real tech.

## Testing (TDD, repo style: FakeProvider + fake runner)

- **fingerprint:** fake runner returns canned httpx/nuclei output → correct parse; deep-JS only on 200/3xx; written to state.
- **triage:** det_signals from fingerprint (tech→class rules); FakeProvider for the agent → merge/dedup/confidence; never confirms.
- **dispatch:** suspected Top-N honored; seed present in body; global cap; root fallback when suspected empty.
- **personas:** tech→class map.
- **mcp bundle:** all paths resolve inside amaterasu (no `claude-bug-bounty`).
- **integration `run()`** with fakes: full recon→report pipeline, no real LLM, no crash (extends the phases test).

## Compatibility

- New phases are opt-out via `--phases` (e.g. run only `recon,fingerprint`).
- External `seed_surface` keeps working (skips triage-driven generation when provided).
- Builds on shipped fixes: personas/skill injection (#6), malformed-reply tolerance (#7), provider limit detection (#5), self-contained paths (#4).

## Out of scope

- Not changing the Claude Code subagent (`amaterasu:amaterasu-hunt` via Task tool) path — only the engine's `claude -p` role dispatch.
- No new vuln-class skills; reuse the existing 60 in `arsenal/skills/`.
- Vendoring the large audit corpora is already done; not revisited here.
