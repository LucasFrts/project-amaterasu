# Group A — recon/enum data quality: design

**Date:** 2026-08-29
**Status:** approved design — ready for implementation plan
**Parent:** `docs/superpowers/specs/2026-08-29-ecosystem-evolution-roadmap.md` (Group A)

## Context

Group A's roadmap items assumed a state that turned out to be wrong on
inspection:

- **aquatone** (screenshot categorization) is not in the repo — only a
  `tool-candidates.json` entry. It's also **archived upstream** (unmaintained
  since ~2019). `gowitness` already ships in `arsenal/tools.yaml` and is
  actively maintained, but its output is thrown away:
  `agent/recon_dispatch.py:dispatch_screenshot_stages` runs it and returns
  only the list of hosts that succeeded — no status code, no screenshot
  path, no title. The real gap is wiring, not a missing tool.
- **nmap** does not run today. `agent/tool_playbook.py` has effectiveness/
  param tables for it, but it's listed in `_KNOWN_ABSENT` and is not in
  `arsenal/tools.yaml` — the tables are dead config, filtered out at
  runtime. "Optimize nmap" presumed it already ran; it doesn't.
- **Google dorking** exists only as an LLM-readable skill
  (`arsenal/skills/google-dorks-catalog/SKILL.md`), referenced by one
  persona. There is no executable dork-search tool in the arsenal catalog.

This design closes all three gaps, plus a cross-cutting addition surfaced
during review: a policy-restriction gate so a program's stated Rules of
Engagement (free text in `00-scope.md`) can deny specific tools/tool-classes
instead of being silently ignored.

Two tool-selection checks happened during brainstorming:
- `michenriksen/aquatone`: archived, unmaintained → rejected in favor of
  `gowitness` (already shipped, active).
- `chr3st5an/Google-Dorking`: not a tool, a CC0 markdown cheat sheet of
  dork queries → used as a source to merge into the query catalog, not as
  an executable dependency.

## Goals

1. Structure gowitness's output (status code, screenshot path, title, tech)
   into per-host state, bucketed by HTTP status class, so triage/hunt can
   read it directly instead of re-deriving "what does this host look like."
2. Add nmap as a targeted service/version enrichment pass over ports naabu
   already found (not a blind full-range sweep), and chain its XML output
   into gowitness's native nmap-import scan mode so HTTP(S) services nmap
   discovers get screenshotted automatically.
3. Add an executable Google dorking capability (Custom Search API), scoped
   to the target apex, feeding candidate URLs into the recon surface.
4. Add a policy gate that reads a program's Rules-of-Engagement prose once
   per program and denies specific tools/categories it explicitly forbids —
   fail-open (silence = allowed), applied first to the three new tools
   above.

## Non-goals

- No blind `-p 0-65535 -A` nmap sweep and no default NSE script execution —
  too noisy/ToS-risky for bug-bounty scope; available later as an opt-in
  `requires_confirmation` tier, same pattern as `sqlmap`/`msfconsole`.
- No Google scraping fallback (ToS-fragile, CAPTCHA-prone through the
  rotating egress proxy) — Custom Search API only.
- The policy gate parses free-text ROE into a structured deny-list; it does
  not attempt to interpret ambiguous or conflicting policy language beyond
  what a single LLM pass extracts. It is a safety net, not a legal read.
- Extending the policy gate to the full 35-tool catalog is out of scope for
  this pass — it's wired for the three new tools; broadening it is a
  natural follow-on, not bundled here.

## Architecture

All four pieces plug into the existing triage-phase recon-dispatch flow
(`agent/orchestrator.py` around line 860-906), the same place
`dispatch_port_scan_stages`/`dispatch_screenshot_stages` already run off a
`RegconTheory`'s suggested stages. No new orchestrator phase.

```
naabu (existing) ──> open_ports [{host, port}]
                          │
                          ▼
              ┌─────────────────────┐
              │ nmap -sV -oX (NEW)  │──> enrich open_ports with
              │ scoped to naabu's   │    {service, product, version}
              │ ports only          │
              └──────────┬──────────┘
                         │ XML file
                         ▼
              ┌─────────────────────┐
              │ gowitness scan nmap │──> screenshots[] {host, status_code,
              │ --xml (NEW mode)    │    title, screenshot_path, tech}
              │ + gowitness --write-│    bucketed by status class
              │ jsonl (existing     │
              │ single-target path) │
              └─────────────────────┘

apex_host ──> google-dork (NEW tool) ──> candidate URLs ──> surface
              (Custom Search API, site:{apex}, query catalog)

Every tool call above ──> policy_gate.allows_tool(tool, category) (NEW)
                           checked alongside scope_gate.allows(host)
```

## Component 1 — structured gowitness capture

**Problem:** `dispatch_screenshot_stages` (`agent/recon_dispatch.py:159`)
discards the gowitness result entirely — `out.append(hosts[i])` is the only
data kept.

**Change:**
- `arsenal/tools.yaml`'s `gowitness` entry gains `--write-jsonl {resource}`
  (gowitness's built-in JSON-lines writer — confirmed fields: `url`,
  `response_code`, `title`, `screenshot` (filename), `technologies`,
  `headers`, per `pkg/models/models.go` upstream).
- `dispatch_screenshot_stages` parses the JSONL instead of discarding
  stdout, returns `list[dict]` with `{host, status_code, title,
  screenshot_path, tech}` instead of `list[str]`.
- Orchestrator caller stores this into `sd.state["screenshots"]`, mirroring
  the existing `sd.state["open_ports"]` pattern.
- A small deterministic bucketing helper (`agent/recon_dispatch.py` or a
  new `status_buckets(screenshots) -> dict[str, list]`) groups by status
  class (`2xx`/`3xx`/`4xx`/`5xx`/`failed`) per host — this is the
  "categorized picture" the roadmap item asked for, built from data already
  being captured today, not a new tool.

## Component 2 — nmap service/version enrichment

**Problem:** `open_ports` records `{host, port}` only — no service name,
product, or version, which starves CVE matching (`agent/cve_match.py`) of
the version strings it needs for non-HTTP services.

**Change:**
- `arsenal/tools.yaml` gains an `nmap` entry:
  `invoke: "nmap -Pn -n -sV -T4 -oX {resource} -p {ports} {target}"`,
  `safety: active`, `requires_confirmation: false` (targeted, not a sweep).
  Ports come from naabu's findings for that host — never a blind range.
- `agent/tool_playbook.py`'s existing `nmap` entries in
  `TOOL_EFFECTIVENESS`/`PARAM_PROFILES` stop being dead: `nmap` is removed
  from `_KNOWN_ABSENT`. The stealth/normal profiles already defined there
  (`-sS -T2 ...` / `-sS -sV -T4 ...`) are reused for the confirm-gated
  aggressive tier — `-A` and NSE scripts are NOT part of the default
  invoke (see Non-goals).
- New `dispatch_service_scan_stages` in `agent/recon_dispatch.py`, same
  shape as `dispatch_port_scan_stages`: takes `open_ports` entries per
  host, runs nmap scoped to just those ports, parses the XML for
  service/product/version, and merges them into the matching
  `state["open_ports"]` entries (keyed by `(host, port)`).
- The XML file nmap writes is also handed to `gowitness scan nmap --xml`
  (a distinct gowitness subcommand from `scan single` — confirmed present
  upstream, `cmd/scan_nmap.go`), which auto-detects and screenshots any
  HTTP(S) services nmap found. This replaces guessing "is this port a web
  service" with nmap's own service-name determination, and reuses
  Component 1's JSONL parsing path for the results.

## Component 3 — executable Google dorking

**Problem:** `google-dorks-catalog` is skill prose only; no code executes
a dork query.

**Change:**
- New `arsenal/tools.yaml` entry: `google-dork`, `engine: cbb-script`
  (new `dependencies/google_dork.py`), `category: recon`, `safety:
  passive`, `scope_required: true`.
- Auth: `GOOGLE_CSE_API_KEY` + `GOOGLE_CSE_ID` in the gitignored `.env`
  (documented in `.env.example`, same pattern as `DEEPSEEK_API_KEY`). Free
  tier is 100 queries/day — the tool must budget-cap itself per run (a
  fixed query count, not unbounded) and fail closed (skip, don't crash the
  recon phase) if the keys are absent.
- Query catalog: merge `arsenal/skills/google-dorks-catalog/SKILL.md`'s
  queries with the `chr3st5an/Google-Dorking` cheat sheet's, deduplicated,
  each query templated with `site:{apex}` so results never leave scope by
  construction (defense in depth on top of the policy/scope gates below).
- Output: candidate URLs from Custom Search results, scope-gated through
  `gate.allows`, appended to the recon surface the same way
  `dispatch_content_discovery_stages` does today (dedup by `(url, source)`).

## Component 4 — policy gate (Rules-of-Engagement enforcement)

**Problem:** `00-scope.md`'s "Regras de Engajamento" table is free text —
nothing machine-reads it. A program that explicitly bans a technique
(port scanning, automated dorking, etc.) is only protected by whoever
reads the file by hand.

**Change:**
- New `agent/policy_gate.py`, parallel to `scope_gate.py` but for
  tool-classes instead of hosts.
- One cheap LLM pass per program (cached into `targets/<apex>/state.json`,
  keyed by a hash of the ROE section so an edited scope file re-parses),
  extracting a structured `{"deny_tools": [...], "deny_categories": [...]}`
  from the ROE prose. Uses `MODEL_CHEAP` — this is a one-shot structured
  extraction, not a judgment call repeated per tool.
- `PolicyGate.allows_tool(tool_name, category) -> bool` — **fail-open**:
  absence of a mention means allowed. This is a denylist layered on top of
  the existing fail-closed `scope_gate`, not a replacement for it.
- Checked alongside `gate.allows(host)` at the same dispatch sites: first
  wired into the three new dispatch paths this spec adds (service-scan,
  screenshot's gowitness-nmap chain, google-dork), so nothing new ships
  without the check. Extending it to the other 32 existing tools is a
  follow-on, not bundled here (Non-goals).

## Data flow / state shape additions

```jsonc
// targets/<apex>/<subdomain>/state.json additions
"open_ports": [{"host": "...", "port": 8080, "service": "http",
                 "product": "nginx", "version": "1.18.0"}],   // service/product/version NEW
"screenshots": [{"host": "...", "status_code": 200, "title": "...",
                  "screenshot_path": "...", "tech": [...]}],  // NEW
"policy": {"deny_tools": [...], "deny_categories": [...],     // NEW, program-level
           "roe_hash": "..."}
```

## Error handling

- Every new dispatch function follows the existing pattern in
  `recon_dispatch.py`: a tool-call exception or wall-clock overrun yields
  `None` for that slot (via `wave.run_wave`) and is skipped — one bad host
  never blocks the batch.
- nmap absent from the host image (e.g. container rebuild lag): same
  `_KNOWN_ABSENT`/catalog-intersection fallback the rest of
  `tool_playbook.py` already uses — the stage is silently skipped, not a
  hard failure.
- google-dork with missing API keys: skip with a one-line log, never raise
  — matches `.env`-optional patterns elsewhere (`DEEPSEEK_API_KEY`).
- policy_gate parse failure (LLM returns unparseable JSON): fail-open
  (empty deny-lists) — never let a parsing bug block otherwise-allowed
  tools, but log loudly so a human notices the ROE wasn't actually parsed.

## Testing

- Unit tests per new/changed function, following the existing
  `agent/tests/` pattern (fake `runner_fn`, fake `gate`):
  - `dispatch_screenshot_stages` JSONL parsing (multi-line, malformed line,
    empty output).
  - `dispatch_service_scan_stages` XML parsing + `open_ports` merge
    (including the case where nmap finds a port naabu didn't report —
    should NOT be added, since nmap is scoped to naabu's ports only).
  - `status_buckets` grouping.
  - `google_dork.py`: mocked Custom Search response → scope-gated,
    deduped, budget-capped candidate list; missing-keys skip path.
  - `policy_gate.allows_tool`: mention/no-mention/malformed-cache cases,
    fail-open confirmed by test.
- No Tier B (paid, live-target) eval run is required to land this — the
  eval harness doesn't score recon-quality directly (per
  `project_eval_harness_baseline` memory, hunt scoring is the eval's
  focus). A manual live smoke-test against one real program's recon pass
  (`--phases recon,fingerprint,triage`) is the acceptance bar, checked for
  non-empty `open_ports[].service`, `screenshots[]`, and (if the program's
  ROE mentions a restriction) at least one denied tool call logged.
