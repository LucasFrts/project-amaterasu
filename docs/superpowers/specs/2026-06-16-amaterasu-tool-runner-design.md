# amaterasu — Tool Arsenal & Scope-Safe Runner (sub-project A3)

**Date:** 2026-06-16
**Status:** Design approved, ready for implementation plan
**Project:** amaterasu (umbrella) → sub-project **A: Arsenal** → slice **A3**

---

## 1. Context

amaterasu fuses the workspace's hacking capabilities into one impact-first
bug-bounty agent. Build order **B → B2 → C → A**, with A as **A1 → A2/A3 → A4**.

- **C** — RAG (`amaterasu/rag/`): local embeddings + ChromaDB + impact-first
  `rag_search`. DONE.
- **A1** — capability manifest (`amaterasu/arsenal/manifest.yaml`). DONE.
- **A2** — materialized skill corpus (`amaterasu/arsenal/skills/`) indexed into C.
  DONE.
- **A3 (this spec)** — give the agent **real execution power**: a runner that
  runs the offensive tool arsenal inside the extended Kali container, always
  behind a deterministic scope gate, plus tool cards indexed into C so
  `rag_search` co-returns technique + tool.
- **A4** — orchestrator + specialized multi-agents (consumes A3's runner, A2's
  skills, C's `rag_search`, plus `bughunter/engine` + cbb agents + Burp/Caido/
  HackerOne MCP clients).

**North star — IMPACT-first.** A3 serves the chain IMPACT → zero-days →
context-applicable CVEs → RCE: nuclei/cbb scanners flag known CVEs, and
Metasploit's CVE exploit modules + `msfvenom` let the agent confirm a known CVE
is exploitable RIGHT NOW (demonstrable RCE) — gated hard so aggression never
causes out-of-scope harm.

---

## 2. Tool landscape (what A3 unifies)

The registry is **comprehensive**, not a short hand-picked list. It covers:

| Group | Count / examples | How A3 handles it |
|---|---|---|
| Kali / Go / pip binaries — the **full `external_arsenal.sh` registry** | **~70 tools** across recon, probe, crawl, fuzz, param, scan, xss, sqli, upload, cve, js, secrets, cloud, takeover, bypass, cred, jwt, scope, mobile, sast, osint, filter, oob, ai (subfinder, amass, bbot, httpx, dnsx, naabu, katana, gau, waybackurls, ffuf, feroxbuster, arjun, nuclei, dalfox, sqlmap, ghauri, trufflehog, gitleaks, s3scanner, scoutsuite, dnsreaper, kerbrute, jwt_tool, semgrep, interactsh-client, gf, qsreplace, anew, …) | run via `docker exec` in the container |
| cbb target-runners (`claude-bug-bounty/tools/`) | **~25** scanners/orchestrators: recon_engine.sh, vuln_scanner.sh, cve_scan.sh, takeover_scanner.sh, secrets_hunter.sh, cicd_scanner.sh, cloud_recon.sh, param_discovery.sh, osint_employees.sh, spray_orchestrator.sh, h1_idor_scanner.py, h1_oauth_tester.py, h1_race.py, zero_day_fuzzer.py, multipart_mutator.py, waf_encoder.py, bypass_403.sh, … | mounted at `/workspace`, run in container |
| root `scripts/` | recon_pipeline.py, wide_scope_recon.sh, subdomain_monitor.py, cluster_hunt.sh | mounted at `/workspace` |
| non-Kali extras | XSStrike (also a registry entry), BugBountyToolkit | added by the A3 overlay image |
| exploit/PoC | metasploit-framework (msfconsole, msfvenom) | added by overlay (default ON); `exploit` safety tier |

The **Kali docker is already mapped** (A1 manifest `external-tool-arsenal`
cluster). The deterministic scope gate **reuses `claude-bug-bounty/tools/
scope_checker.py`** (anchored-suffix domain matching).

**Out of scope for A3:** `browser-use` (multimodal/vision — A4), Burp/Caido/
HackerOne MCP clients (A4), `bughunter/engine` agent code (A4). A3 does not
re-run the A1 audit — its registry lists tools directly.

---

## 3. Deliverables

All under `amaterasu/arsenal/`:

1. **Overlay Docker** (`amaterasu/arsenal/docker/Dockerfile`) — `FROM
   bugbounty-toolkit:latest` + XSStrike + BugBountyToolkit + metasploit
   (default ON). Does not mutate the source `tooling/bugbounty-docker`.
1b. **`candidates.py`** — builds the candidate pool (`tool-candidates.json`) by
   parsing `external_arsenal.sh` + listing cbb runners + `scripts/`. Feeds the
   curation that produces `tools.yaml`.
2. **`tools.yaml`** — **curated** tool registry (~30-45 tools): each entry has an
   invoke template + scope/safety metadata **and usage context** (`when_to_use` /
   `what_for` / `avoid_when`). Curated from a candidate pool (`external_arsenal.sh`
   ~70 + cbb runners + `scripts/`) recorded with keep/drop rationale in
   `tool-candidates.json`. Quality over quantity — a tool is listed only if the
   agent can use it correctly.
3. **`runner.py`** — scope-gate + confirmation gate + command build + `docker
   exec` dispatch + structured `ToolResult` capture; container lifecycle helpers.
4. **`tool_cards.py`** — generate a thin `.md` card per registry tool into
   `amaterasu/arsenal/tool-cards/`, indexed into C as `source="tool"`.
5. **CLI** (`run` / `list` / `doctor`) + README.

---

## 4. Project skeleton

```
amaterasu/
├── arsenal/
│   ├── docker/
│   │   └── Dockerfile          # FROM bugbounty-toolkit + extras + metasploit
│   ├── candidates.py           # build candidate pool from external_arsenal.sh + cbb + scripts
│   ├── tool-candidates.json    # full pool + keep/drop rationale (committed, auditable)
│   ├── tools.yaml              # CURATED registry (kept tools + usage context)
│   ├── runner.py               # scope/confirm gate + docker exec + ToolResult + CLI
│   ├── tool_cards.py           # registry -> tool-cards/*.md (indexed into C)
│   ├── tool-cards/             # generated cards (committed)
│   └── tests/
│       ├── fixtures/
│       ├── test_candidates.py
│       ├── test_registry.py
│       ├── test_runner.py
│       └── test_tool_cards.py
└── rag/
    ├── config.py               # + TOOL_CARDS path
    └── ingest.py               # + "tool" source + frontmatter branch
```

---

## 5. Overlay Docker

```dockerfile
# amaterasu/arsenal/docker/Dockerfile
FROM bugbounty-toolkit:latest

# non-Kali extras
RUN git clone --depth 1 https://github.com/s0md3v/XSStrike /opt/XSStrike \
 && pip3 install --break-system-packages -r /opt/XSStrike/requirements.txt

# Metasploit (default ON; build with --build-arg WITH_METASPLOIT=false to skip)
ARG WITH_METASPLOIT=true
RUN if [ "$WITH_METASPLOIT" = "true" ]; then \
      apt-get update && apt-get install -y --no-install-recommends metasploit-framework \
      && rm -rf /var/lib/apt/lists/*; fi
```

Built as image `amaterasu-arsenal:latest`. The base `bugbounty-toolkit:latest`
must be built first (from `tooling/bugbounty-docker`). The A3 compose/run helper
uses the extended image, mounting the workspace as `/workspace` (same as the base
compose), host network + NET_RAW/NET_ADMIN for masscan/naabu.

**Image coverage vs the registry.** The registry catalogs all ~100 tools, but
the base image installs a *core web set* (ProjectDiscovery suite, tomnomnom,
ffuf, sqlmap, etc.), and the overlay adds XSStrike + metasploit. Heavy/niche
binaries (scoutsuite, mobsf, hashcat, jadx, noseyparker, …) are **not all
pre-installed** — `doctor` probes presence and reports which registry tools are
missing plus their `external_arsenal.sh` install hint, so the gap is visible
rather than a silent failure. The cbb runners and `scripts/` are available via
the `/workspace` mount with no install needed.

---

## 6. Tool registry (`tools.yaml`) — curated, not exhaustive

**Principle: a tool earns a registry slot only if the agent has a clear,
correct way to use it.** Dumping ~100 tools the agent can't wield well is noise
and a misuse risk. The registry is a **curated** set (target ~30-45 tools) where
**every entry carries `when_to_use`, `what_for`, `avoid_when`, and `safety`** —
enough context for the agent (and a human reviewer) to decide *whether*, *when*,
and *why* to run it.

**Curation process (build-time, then human-reviewed):**
1. **Candidate pool** — parse the `ARSENAL_TOOLS` array in
   `external_arsenal.sh` (~70) + list cbb target-runners (`claude-bug-bounty/
   tools/*_scanner*`, `*_engine*`, `cve_scan`, `h1_*`, `zero_day_fuzzer`, …) +
   `scripts/` runners. This is the *candidate pool*, written to
   `tool-candidates.json` (not the final registry).
2. **Curate (keep / drop), impact-first + agility.** Keep a candidate only if:
   - it has a clear single-shot CLI invocation the agent can template (drop
     interactive/REPL-only or expert-tuning tools the agent would misuse);
   - it adds firepower not already covered (drop redundant overlaps — pick the
     best per job: e.g. one subdomain enumerator + one as fallback, not nine);
   - it fits the web bug-bounty surface (drop niche/heavy/out-of-surface:
     wireless/mobile-heavy/SAST-IDE tools unless clearly useful).
   Dropped candidates are recorded in `tool-candidates.json` with a `keep:false`
   + reason (auditable, mirrors the A1 manifest discipline) — they stay
   *available* in the image but are **not** surfaced to the agent.
3. **Author usage context.** For each kept tool, write `when_to_use` (the trigger
   — what situation calls for it), `what_for` (what it produces / the win),
   `avoid_when` (preconditions / when NOT to use — e.g. "not for blind cases
   without OOB", "noisy: confirm scope tolerance"), `safety`, and a tuned
   `invoke` template.
4. **User-reviewed.** The curated `tools.yaml` is the A3 review gate — the user
   confirms the kept set + usage context before it ships.

`tools.yaml` is committed. `tool-candidates.json` (the full pool + keep/drop
rationale) is committed too, so the curation is auditable and re-runnable when
`external_arsenal.sh` changes.

Each kept entry describes how to invoke one tool, its safety posture, and its
usage context:

```yaml
tools:
  - name: nuclei
    category: vuln-scan
    engine: kali
    invoke: "nuclei -u {target} -severity critical,high -silent"
    target_arg: target
    scope_required: true
    safety: passive
    output: lines
    when_to_use: "After recon, to flag known CVEs / misconfigs on a live in-scope host or URL list."
    what_for: "Fast template-based detection of known-vuln signatures → leads to context CVEs."
    avoid_when: "Not for finding novel/business-logic bugs; templates only catch known patterns."

  - name: sqlmap
    category: vuln-scan
    engine: kali
    invoke: "sqlmap -u {target} --batch --level 2 --risk 2"
    target_arg: target
    scope_required: true
    safety: active
    output: lines
    when_to_use: "To confirm + exploit a SQLi point you already suspect (error/boolean/time signal seen)."
    what_for: "Proves SQLi exploitability and dumps proof (DB banner / current_user) for the report."
    avoid_when: "Don't fire blindly across a whole site (noisy, may trip WAF/lockouts); target one param."

  - name: recon-engine
    category: recon
    engine: cbb-script
    invoke: "bash /workspace/claude-bug-bounty/tools/recon_engine.sh {target}"
    target_arg: target
    scope_required: true
    safety: passive
    output: dir
    when_to_use: "First pass on a new in-scope apex domain — one command for subdomains+URLs+nuclei."
    what_for: "A populated recon/ dir (hosts, live URLs, nuclei hits) to seed hunting."
    avoid_when: "Skip if you already have fresh recon output for this target."

  - name: msfconsole
    category: exploit
    engine: extra
    invoke: "msfconsole -q -x {resource}"
    target_arg: null
    scope_required: true
    safety: exploit
    requires_confirmation: true
    output: lines
    when_to_use: "To confirm a matched context-CVE is actually exploitable (RCE) via its msf module."
    what_for: "Demonstrable RCE proof for the highest-impact tier of the report."
    avoid_when: "Never on scope alone — requires explicit confirmation; exploit modules can crash services."
```

(`tool-candidates.json` holds the full pool + keep/drop reasons for the dropped
ones — e.g. `mobsf: keep:false, reason: heavy GUI/server tool, not single-shot
CLI the agent can template`.)

- `engine` is documentation only — **everything runs via `docker exec` in the
  one extended container** (kali / cbb-script / extra coexist).
- `safety ∈ {passive, active, exploit}`.
- `scope_required` (default true) gates on the target's scope.
- `requires_confirmation` (default true for `exploit`) requires an explicit
  `--confirm` / agent approval beyond scope.

---

## 7. Runner (`runner.py`)

### `ToolResult` (dataclass)

```python
ToolResult(tool, target, command, exit_code, stdout, stderr,
           duration_s, output_files: list[str], scope_ok: bool, ran: bool)
```

### `run_tool` (dependency-injected, testable)

```python
def run_tool(tool_name, target, extra_args, scope_file, confirm=False, *,
             registry, scope_check, exec_fn) -> ToolResult
```

1. **Resolve** the tool in `registry` (clear error if unknown).
2. **Scope gate** (when `scope_required`): `scope_check(target, scope_file)`
   reuses the cbb anchored-suffix matcher. Out of scope → `ToolResult(scope_ok=
   False, ran=False, exit_code=126)`; `exec_fn` is **never called**.
3. **Confirmation gate** (when `requires_confirmation`): if not `confirm` →
   `ToolResult(ran=False, exit_code=125)` with a message; never executes.
4. **Build command** from the `invoke` template (`{target}` and other
   placeholders filled from validated args). Args are passed as a list — no raw
   `shell=True` at the boundary.
5. **`exec_fn`** = real `docker exec amaterasu-arsenal <cmd>`; in tests a fake
   that records the built command and returns canned output.
6. **Capture** stdout/stderr/exit/duration. `output_files` is a reserved
   best-effort field: because the container mounts the repo at `/workspace`, any
   files a `dir`/`file` tool writes land directly on the host (under the program
   dir), so the agent (A4) reads them from disk — the runner does not diff the
   filesystem (avoids a second `docker exec` per run).

### Container lifecycle

- `ensure_container()` — if `amaterasu-arsenal` is not running, bring it up via
  the A3 compose/run helper.
- `doctor()` — verify the container is up and probe tool presence
  (`docker exec ... which <tool>`); report missing tools + image build hint.

### Why it is safe

The gate is **deterministic code** (anchored-suffix, identical to cbb), run
**before any packet leaves**; nothing touches a target without `scope_ok`.
Aggressive/exploit tools also require explicit confirmation. Args never go
through raw `shell=True`. The container isolates execution from the host.

---

## 8. Tool cards → C (`tool_cards.py`)

For each **kept** registry tool, emit `amaterasu/arsenal/tool-cards/<name>.md`
carrying the curated usage context (so `rag_search` returns not just the tool
name but *when/why/whether* to use it):

```yaml
---
name: nuclei
doc_id: tool-nuclei
category: vuln-scan
safety: passive
scope_required: true
impact_tier: 2
tags: []
---

nuclei — fast CVE/template vulnerability scanner.

**When to use:** after recon, to flag known CVEs / misconfigs on a live in-scope
host or URL list.
**What for:** template-based detection of known-vuln signatures → leads to
context-applicable CVEs.
**Avoid when:** not for novel/business-logic bugs (templates only catch known
patterns).
**Invoke:** `nuclei -u <target> -severity critical,high`.
```

Indexed into C via a new `source="tool"` branch (mirrors the A2 `arsenal`
extension): add `TOOL_CARDS = Path("amaterasu/arsenal/tool-cards")` to C config
and a `tool` branch in `meta_from_frontmatter` (doc_id from `doc_id`, title from
`name`). `impact_tier` honored from frontmatter (already implemented in A2). Then
`rag_search` co-returns technique writeups (B) + the tool to run them.

---

## 9. CLI

```bash
python3 -m amaterasu.arsenal.runner list                         # registry catalog (name/category/safety)
python3 -m amaterasu.arsenal.runner doctor                       # container + tool health
python3 -m amaterasu.arsenal.runner run subfinder --target example.com --scope <program-dir>
python3 -m amaterasu.arsenal.runner run sqlmap --target "https://x/in-scope?id=1" --scope <dir> --confirm
python3 -m amaterasu.arsenal.tool_cards                          # (re)generate tool-cards/
python3 -m amaterasu.rag.build ingest                            # index tool cards into C
```

---

## 10. Testing (TDD)

- **`test_candidates`** — the `external_arsenal.sh` parser extracts
  `tool|category|install-hint|url` rows into candidate entries; cbb runners +
  `scripts/` are added; output shape matches `tool-candidates.json`.
- **`test_registry`** — `tools.yaml` parses; required fields present; `safety ∈
  {passive, active, exploit}`; `invoke` has a `{target}` placeholder when
  `target_arg` is set; **every kept tool has non-empty `when_to_use`, `what_for`,
  and `avoid_when`** (the curation contract — a tool with no usage context fails
  the test).
- **`test_runner`** —
  - out-of-scope target → `scope_ok=False`, `ran=False`, exit 126, `exec_fn`
    never called (fake records zero calls);
  - in-scope passive tool → command built correctly from the template, `exec_fn`
    invoked, `ToolResult` populated;
  - `requires_confirmation` tool without `--confirm` → `ran=False`, exit 125;
    with `confirm=True` and in scope → runs;
  - unknown tool → clear error.
  Uses a fake `scope_check` and a fake `exec_fn` (no Docker, offline).
- **`test_tool_cards`** — a registry entry renders a card with correct
  frontmatter (`doc_id`, `category`, `safety`) parseable by C's `parse_md`.
- **One opt-in live smoke** (needs Docker): build `amaterasu-arsenal`, `doctor`,
  `run subfinder --target <in-scope>` → non-empty result.

---

## 11. Non-goals (YAGNI)

- No `browser-use` / vision automation (A4).
- No Burp/Caido/HackerOne MCP clients (A4).
- No `bughunter/engine` agent orchestration (A4).
- No exploit execution without explicit confirmation.
- No mutation of the source `tooling/bugbounty-docker` (A3 layers on top).
- No re-running the A1 audit; the registry lists tools directly.
- No result auto-persistence pipeline beyond returning `ToolResult` (A4 decides
  what to store in `evidence/`).

---

## 12. Open considerations

- **Base image dependency.** `amaterasu-arsenal` builds `FROM
  bugbounty-toolkit:latest`; `doctor` reports a clear hint if the base image is
  missing (build `tooling/bugbounty-docker` first).
- **Scope source.** The runner takes `--scope <program-dir-or-file>` and reads
  the machine-readable `program.txt` (one pattern per line) for the cbb matcher
  (fail-closed: no patterns → denied). `00-scope.md` is human-readable and is not
  auto-parsed; `--allow <comma-separated patterns>` is the ad-hoc escape hatch.
- **Metasploit weight.** Default ON per decision; `--build-arg
  WITH_METASPLOIT=false` produces a lean image. Exploit modules are
  `safety: exploit` + `requires_confirmation`, so they never fire on scope alone.
- **CVE→RCE flow (north-star).** nuclei/cve_scan flag a CVE → `rag_search`
  surfaces the watchstack CVE record (B2) + matching tool card → agent (A4)
  selects the msf module → runner executes only after confirmation. A3 provides
  the execution substrate for this chain.
- **Tool-card impact_tier.** Cards carry a coarse tier (exploit/RCE tools tier 0,
  scanners tier 2, recon tier 3) so high-impact tooling ranks up in `rag_search`.
