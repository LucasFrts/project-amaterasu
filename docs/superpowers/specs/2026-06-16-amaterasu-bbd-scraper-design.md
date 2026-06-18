# amaterasu — BugBountyDaily Scraper (sub-project B)

**Date:** 2026-06-16
**Status:** Design approved, ready for implementation plan
**Project:** amaterasu (umbrella) → sub-project **B: knowledge-base scraper**

---

## 1. Context

`amaterasu` is the umbrella project that fuses every hacking capability in this
workspace into one bug-bounty weapon:

- **A — Arsenal:** fuse **all** workspace hacking assets into one skill/agent
  framework with defined flows — `claude-bug-bounty` (tools + agent loop +
  memory), `bug-reaper-main` (triage discipline + vuln refs), `Claude-Red` (58
  offensive skills), `.cursor/skills` (multi-agent / ctf / memory), `tooling/`
  (agent-browser, browser-use, XSStrike, docker toolkits), root `scripts/`
  (wide-scope + multi-agent recon), and the `data/` knowledge corpus. Full
  inventory in §11.
- **B — Knowledge base scraper:** this spec. Pulls high-quality posts from
  bugbountydaily.com into a local `.md` corpus.
- **C — RAG:** embed + retrieve over the corpus so agents reason from grounded
  context at low token cost.

**Data flow:** `B scrapes → knowledge-base → C indexes → A's agents query C as
grounding during recon/hunt/validate`.

**Build order:** B → C → A. Corpus first, then retrieval, then the consumer.
This spec covers **B only**. A and C get their own spec → plan → build cycles
(see §8 Roadmap).

### 1.1 Guiding principle — IMPACT-first (project north star)

amaterasu exists to find **real, significant impact**, not uncertain
"possibilities". Every component (the scraper's corpus, the RAG ranking, the
agent's flows and triage gates) is judged by whether it surfaces high-impact,
provable findings. Priority order:

1. **IMPACT** — demonstrable, weaponizable effect on confidentiality /
   integrity / availability. No theoretical or "could maybe" reports.
2. **Zero-days** — novel, previously-unknown vulns in the analyzed target.
3. **Existing CVEs applicable to the analyzed context** — known CVEs that
   actually fit the target's stack/version and are exploitable here.
4. **RCE prioritized** — remote code execution is the top-value class; weight
   the whole pipeline toward reaching it (and other critical-severity classes:
   auth bypass → account takeover, SSRF→internal RCE, deserialization, etc.).

**Implications carried into later specs (C, A):**
- **C (RAG):** rank/retrieve corpus by impact and exploit-chain value; bias
  toward zero-day techniques, RCE writeups, and CVE-to-context matching.
- **A (Arsenal):** flows and triage gates enforce impact-first — kill
  low-impact/uncertain findings fast, require a working PoC, and actively hunt
  CVE-applicability + RCE chains over breadth of low-severity noise.

**Implication for B (this spec):** none functional, but it is why we capture the
**full** article body (not excerpts) — the RAG layer needs the deep technical
detail of high-impact writeups (exploit steps, PoCs, CVE context), which an
excerpt cannot provide.

---

## 2. Source analysis (bugbountydaily.com)

Findings from live investigation:

- Google AI Studio **React 19 SPA**, custom Express server. No sitemap, no RSS,
  no static post links — content renders client-side.
- Backend is **Supabase**, exposed via REST with a public anon key shipped in
  the site bundle (`@/lib/supabase`):
  - URL: `https://pyqacwkytiyzciltgsal.supabase.co`
  - Table: `links`
  - Anon key: public, read-only (RLS-gated public data).
- Schema of `links`:

  | column | meaning |
  |---|---|
  | `id` | post id (→ `bbd_id`) |
  | `created_at` | when added to the aggregator (→ `added`) |
  | `url` | the **external** article link |
  | `title` | post title |
  | `description` | short excerpt |
  | `original_created_at` | original publish date (→ `published`) |

- **619 rows total** (≈62 pages × ~10). One paged REST pull retrieves all of
  them — no need to render the 62 SPA pages or use Playwright for the listing.
- Each post is a **link to an external article** (flatt.tech, nebusec.ai,
  zere.es, mbrancato.github.io, ...). "Rich content" = the full external
  article body, not the short excerpt.

---

## 3. Goals & non-goals

**Goals**
- Pull all 619 (and future) posts from Supabase.
- For each, fetch and extract the **full external article** as clean markdown.
- Write one `.md` per post with rich frontmatter (attribution + metadata).
- Be **resumable / idempotent** — re-runs only fetch new or previously-failed
  posts.
- Produce a manifest that the future RAG layer (C) can index directly.

**Non-goals (this sub-project)**
- No embeddings / vector DB / retrieval (that is C).
- No vuln-class tagging logic (frontmatter `tags: []` reserved for C).
- No redistribution of scraped content — local research/RAG grounding only.
- No design of A (arsenal fusion).

---

## 4. Project skeleton

```
amaterasu/
├── knowledge-base/
│   └── bugbountydaily/
│       ├── posts/              # <bbd_id>-<slug>.md  (one per post)
│       ├── _index.json         # manifest: bbd_id -> record (resume + RAG-ready)
│       └── _failures.jsonl     # posts where full-article extraction failed
└── tools/
    └── bbd_scraper/
        ├── __init__.py
        ├── config.py           # supabase url/key, paths, rate limits, thresholds
        ├── models.py           # Post dataclass + status enums
        ├── fetch_index.py      # Supabase REST -> list[Post]
        ├── fetch_article.py    # url -> (markdown, ExtractResult); static->Playwright
        ├── render_md.py        # pure: Post + body + status -> .md string
        ├── state.py            # manifest load/save, resume, dedupe
        ├── scrape.py           # CLI orchestrator
        └── tests/
            ├── test_render_md.py
            ├── test_state.py
            ├── test_fetch_index.py
            └── test_fetch_article.py
```

A (`amaterasu/arsenal/`) and C (`amaterasu/rag/`) are sibling dirs added later.

---

## 5. Architecture — isolated units

| Module | Input → Output | Responsibility / boundary |
|---|---|---|
| `models` | — | `Post` dataclass `{bbd_id, url, title, description, published, added}`; `ExtractResult {body, content_source, extracted_with, word_count}`; status enums. |
| `fetch_index` | config → `list[Post]` | Talks to Supabase REST **only**. Pages via `Range` header. Maps row → `Post`. No file/extraction knowledge. |
| `fetch_article` | `url` → `ExtractResult` | Owns static→Playwright fallback decision. No DB/markdown knowledge. |
| `render_md` | `Post + ExtractResult` → `str` | **Pure function, no I/O.** Builds YAML frontmatter + body. |
| `state` | manifest ↔ disk | Idempotency, resume, dedupe by `bbd_id`. Decides which posts need fetching. |
| `scrape` | CLI args | Orchestrates: load state → `fetch_index` → diff → for each needed post `fetch_article` → `render_md` → write file → update state. Owns politeness, concurrency, retries. |

Each unit is testable in isolation (`render_md` and `state` need no network).

---

## 6. Data model — per-post `.md`

```yaml
---
bbd_id: 131
title: "Remote Code Execution in Google Cloud Dataflow"
source_url: https://mbrancato.github.io/2021/12/28/rce-dataflow.html
source_domain: mbrancato.github.io
published: 2021-12-28          # original_created_at
added: 2025-06-26             # created_at
excerpt: "Earlier this year, I was debugging..."   # description
content_source: full | excerpt
extracted_with: static | playwright | none
word_count: 1234
fetched_at: 2026-06-16T12:00:00Z
tags: []                       # reserved for C (RAG) auto-tagging
---

<full article markdown, or the excerpt if extraction failed>
```

**Filename:** `<bbd_id>-<slug>.md`, where `slug` = title lowercased, non-alnum →
`-`, collapsed, trimmed, capped ~60 chars. `bbd_id` prefix guarantees
uniqueness and stable ordering.

**`_index.json` manifest:** map `bbd_id` → `{url, title, source_domain,
published, added, file, content_source, extracted_with, word_count, fetched_at,
status}`. Loaded on startup for resume; written incrementally (Ctrl-C safe).

**`_failures.jsonl`:** one line per post that fell back to excerpt, with `url`,
`bbd_id`, and reason (`thin_content`, `http_4xx`, `timeout`, `blocked`).

---

## 7. Extraction strategy

For each post `url`:

1. **Static fetch** — `httpx` GET with identifying UA, timeout (~20s), follow
   redirects. Run `trafilatura.extract(..., output_format='markdown',
   include_links=True, include_tables=True)`.
   - Accept as `full` / `static` if `word_count ≥ 120`.
2. **Playwright fallback** (unless `--no-browser`) — if static is thin/empty,
   render headless (Playwright-python), wait for network idle, take rendered
   HTML, re-run trafilatura.
   - Accept as `full` / `playwright` if `word_count ≥ 120`.
3. **Give up** — still thin/blocked → body = `excerpt`, `content_source:
   excerpt`, `extracted_with: none`, append to `_failures.jsonl`.

**Politeness & robustness**
- Global concurrency cap (default 5), per-domain throttle.
- Exponential backoff + limited retries on 429 / 5xx / timeout.
- Identifying User-Agent. Best-effort robots.txt respect.
- One Supabase pull for the whole index; external fetches are the bulk of work.

---

## 8. CLI / usage

```bash
python -m amaterasu.tools.bbd_scraper.scrape \
  [--limit N] [--refresh] [--no-browser] [--concurrency 5] [--out PATH]
```

- **Default:** incremental — skip `bbd_id`s already in manifest with
  `content_source: full`. Retry posts that are missing or `content_source:
  excerpt`.
- `--limit N` — process only N posts (dev runs / smoke test).
- `--refresh` — re-fetch every post, overwriting existing `.md`.
- `--no-browser` — disable Playwright fallback (static only).
- `--concurrency` — external-fetch parallelism (default 5).
- `--out` — override knowledge-base path.

Idempotent and resumable: manifest written as each post completes; Ctrl-C safe.

---

## 9. Dependencies

Add to `amaterasu/tools/bbd_scraper/requirements.txt` (or repo `requirements.txt`):

- `httpx` — async/static fetching
- `trafilatura` — article body extraction → markdown
- `playwright` (python) — JS-render fallback (`playwright install chromium`)
- `pyyaml` — frontmatter serialization (or hand-roll)

`tooling/browser-use/` already uses python + Playwright — reuse that setup.

---

## 10. Testing (TDD)

- `test_render_md` — pure: known `Post` + body → exact frontmatter + body;
  slug edge cases; excerpt-fallback variant.
- `test_state` — tmp dir: manifest round-trip, dedupe, resume diff (new /
  excerpt-retry / skip-full).
- `test_fetch_index` — mocked Supabase REST response → correct `Post` list,
  paging via `Range`/`content-range`.
- `test_fetch_article` — mocked httpx: full static; thin → Playwright path
  (mocked); thin everywhere → excerpt fallback + failure log.
- One **opt-in live smoke test** (`--limit 3`, marked) against real endpoints.

---

## 11. amaterasu roadmap (future specs — not designed here)

- **C — RAG layer** (`amaterasu/rag/`): embed `knowledge-base/` posts, vector
  store, retrieval API, vuln-class auto-tagging (fills frontmatter `tags`).
  Consumes B's `_index.json`. Goal: token-efficient grounding.
- **A — Arsenal** (`amaterasu/arsenal/`): fuse **every** bug-bounty asset in the
  workspace into one skill/agent framework with defined flows
  (recon→hunt→validate→report→chain) that query C for grounding. Full inventory
  to consider below.

Each is a separate spec → plan → build once its dependency (B, then C) exists.

### A — full asset inventory to fuse (mapped 2026-06-16)

This is the complete set of hacking capabilities in the workspace. The A spec
will decide which to merge, wrap, adapt, or drop. (Excludes per-program test
folders like `1win/`, `coinbase/`, and target-repo content such as
`spotify/recon/backstage-repo/...`.)

**Skill / methodology corpuses**

| Source | What | Role in fusion |
|---|---|---|
| `claude-bug-bounty/skills/` | 11 skills: bug-bounty, bb-methodology, web2-recon, web2-vuln-classes, security-arsenal, triage-validation, report-writing, web3-audit, meme-coin-audit, credential-attack, mobile-pentest | Core web2/web3 methodology + agent loop |
| `bug-reaper-main/references/` | 18 vuln-class refs, 4 platform guides (H1/Bugcrowd/Intigriti/YWH), chaining, severity, false-positive-elimination, waf-bypass, source-code-audit, audit-rules | Triage discipline, white-box review |
| `Claude-Red/Skills/` | 58 offensive skills across 13 categories — web (16: sqli, xss, ssrf, ssti, xxe, idor, rce, graphql, deserialization, file-upload, open-redirect, param-pollution, race-condition, request-smuggling, business-logic, waf-bypass), auth (jwt, oauth), active-directory, cloud, mobile, iot, wireless (14: wifi, wpa2/3, evil-twin, krack, bluetooth, zigbee, z-wave, lorawan, deauth, wps...), infrastructure/red-team (initial-access, edr-evasion, shellcode, keylogger-arch, windows-boundaries/mitigations, advanced-redteam), exploit-dev (6), fuzzing (4), recon (osint + methodology), ai-security, utility (reporting, fast-checking) | Breadth beyond bug bounty: AD, wireless, exploit-dev, cloud, IoT |
| `.cursor/skills/` | 3 skills not in any repo: `multi-agent-hunting`, `ctf-web`, `recon-memory` | Multi-agent orchestration + CTF + memory patterns |

**Executable tooling**

| Source | What | Role in fusion |
|---|---|---|
| `claude-bug-bounty/tools/` | ~35 Python/shell scanners (hunt.py orchestrator, recon_engine, vuln_scanner, validate.py, scope tools, secrets/takeover/cloud/param/403/cve scanners, spray, token_scanner...) + `external_arsenal.sh` registry (~50 external tools) | Primary scanner pipeline |
| `claude-bug-bounty/` core | `engine.py` (standalone multi-LLM CLI), `brain.py` (provider layer), `agent.py` (ReAct loop), `memory/` (pattern DB, audit log, rotation), `mcp/` (Burp + HackerOne), `web3/`, `wordlists/`, `hooks/`, `rules/` | Agent runtime + memory + integrations |
| `tooling/agent-browser/` | TypeScript headless browser agent (src + dist + examples + evidence) | Browser-driven exploitation |
| `tooling/browser-use/` | Python + Playwright AI browser agent (idor / oauth / xss / js-mining examples) | Browser-driven exploitation (py path) |
| `tooling/XSStrike/` | Mature XSS discovery + WAF-fingerprint scanner | XSS engine |
| `tooling/BugBountyToolkit/` | Dockerized toolkit + `joomscan.sh` | Containerized scanning |
| `tooling/bugbounty-docker/` | Docker recon environment (subfinder config, run.sh) | Reproducible recon env |
| `scripts/` (root) | `recon_pipeline.py`, `wide_scope_recon.sh`, `cluster_hunt.sh`, `multi_agent_dispatch.sh`, `subdomain_monitor.py`, `scope_parser.py`, `learn_app.py`, `new-program.sh` | Wide-scope + multi-agent recon orchestration, program scaffolding |
| `bug-reaper-main/scripts/` | `generate_report.py`, `analyze_scope.py` | Report + scope helpers |

**Static knowledge / data corpus** (candidate for C/RAG ingestion alongside B)

| Source | What |
|---|---|
| `data/methodology/` | injection-audit, recon-deep, cloud-audit, logic-audit |
| `data/templates/reports/` | 8 report templates (sqli, xss, ssrf, idor, oauth-bypass, business-logic, cloud-misconfig, generic) |
| `data/templates/program/` | 5 program-file templates (CONTEXT, HISTORY, ATTEMPTS, IDEAS, JS-MINING) |
| `data/docs/` | cvss-by-vuln, platforms, triage-communication, program-selection, playwright_agent_guidelines |
| `data/prompts/` | prompt-1 |
| `data/*.json/.txt` | enterprises.json, all-cnames, nuclei-takeovers data |

**Fusion notes for the A spec**
- Heavy web2 vuln-knowledge overlap across all 3 skill corpuses (xss/sqli/ssrf/
  idor...) → A must dedupe/merge into one authoritative skill set, not 3 copies.
- `claude-bug-bounty` owns tools + agent loop + memory; `bug-reaper` owns triage
  discipline; `Claude-Red` owns breadth (AD/wireless/exploit-dev/cloud/IoT) the
  others lack; `.cursor/skills` add multi-agent + CTF + memory patterns.
- Two browser agents (`agent-browser` TS, `browser-use` py) overlap — A picks
  one or unifies.
- `data/` corpus + B's scraped posts both feed C (RAG); A's flows retrieve from C.

---

## 12. Open considerations

- **Key rotation:** the Supabase anon key may rotate. Keep it in `config.py`
  with a clear comment + a fallback note to re-extract from the live bundle
  (`@/lib/supabase` data-URL in the homepage importmap). Optional future:
  auto-extract the key at runtime.
- **Licensing/attribution:** corpus is third-party; frontmatter preserves
  `source_url` + `source_domain`. For personal research/RAG grounding, not
  redistribution. Document this in `knowledge-base/README.md`.
