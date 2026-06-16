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

| Group | Examples | How A3 handles it |
|---|---|---|
| Kali binaries (in `bugbounty-docker`) | nuclei, subfinder, naabu, httpx, ffuf, katana, gau, sqlmap, nmap, masscan, dnsx, dalfox | run via `docker exec` in the container |
| cbb orchestrators (`claude-bug-bounty/tools/`) | recon_engine.sh, vuln_scanner.sh, cve_scan.sh, takeover_scanner.sh, secrets_hunter.sh, cloud_recon.sh | mounted at `/workspace`, run in container |
| non-Kali extras | XSStrike, BugBountyToolkit | added by the A3 overlay image |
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
2. **`tools.yaml`** — unified tool registry (invoke template + target arg +
   scope/safety metadata).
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
│   ├── tools.yaml              # tool registry
│   ├── runner.py               # scope/confirm gate + docker exec + ToolResult + CLI
│   ├── tool_cards.py           # registry -> tool-cards/*.md (indexed into C)
│   ├── tool-cards/             # generated cards (committed)
│   └── tests/
│       ├── fixtures/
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

---

## 6. Tool registry (`tools.yaml`)

Each entry describes how to invoke one tool and its safety posture:

```yaml
tools:
  - name: subfinder
    category: recon
    engine: kali
    invoke: "subfinder -d {target} -silent"
    target_arg: target
    scope_required: true
    safety: passive
    output: lines
    when_to_use: "Enumerate subdomains of an in-scope apex domain."

  - name: nuclei
    category: vuln-scan
    engine: kali
    invoke: "nuclei -u {target} -severity critical,high -silent"
    target_arg: target
    scope_required: true
    safety: passive
    output: lines
    when_to_use: "Flag known CVEs / misconfigs on an in-scope host after recon."

  - name: sqlmap
    category: vuln-scan
    engine: kali
    invoke: "sqlmap -u {target} --batch --level 2 --risk 2"
    target_arg: target
    scope_required: true
    safety: active
    output: lines
    when_to_use: "Confirm and exploit a suspected SQL injection point."

  - name: recon-engine
    category: recon
    engine: cbb-script
    invoke: "bash /workspace/claude-bug-bounty/tools/recon_engine.sh {target}"
    target_arg: target
    scope_required: true
    safety: passive
    output: dir
    when_to_use: "Full cbb recon pipeline (subdomains + URLs + nuclei)."

  - name: xsstrike
    category: vuln-scan
    engine: extra
    invoke: "python3 /opt/XSStrike/xsstrike.py -u {target}"
    target_arg: target
    scope_required: true
    safety: active
    output: lines
    when_to_use: "Deep XSS fuzzing on a specific in-scope URL/param."

  - name: msfconsole
    category: exploit
    engine: extra
    invoke: "msfconsole -q -x {resource}"
    target_arg: null
    scope_required: true
    safety: exploit
    requires_confirmation: true
    output: lines
    when_to_use: "Run a CVE exploit module to confirm RCE on an in-scope host. Requires explicit confirmation."
```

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
6. **Capture** stdout/stderr/exit/duration; for `output ∈ {dir, file}`, list new
   files under `/workspace`.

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

For each registry tool, emit `amaterasu/arsenal/tool-cards/<name>.md`:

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

nuclei — fast CVE/template vulnerability scanner. Use after recon to flag known
CVEs and misconfigurations on in-scope hosts. Invoke: `nuclei -u <target>
-severity critical,high`.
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

- **`test_registry`** — `tools.yaml` parses; required fields present; `safety ∈
  {passive, active, exploit}`; `invoke` has a `{target}` placeholder when
  `target_arg` is set.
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
- **Scope source.** The runner takes `--scope <program-dir>` and reads the
  program's scope (`program.txt` / `00-scope.md`) for the cbb matcher; an
  explicit `--allow <pattern>` is supported for ad-hoc checks.
- **Metasploit weight.** Default ON per decision; `--build-arg
  WITH_METASPLOIT=false` produces a lean image. Exploit modules are
  `safety: exploit` + `requires_confirmation`, so they never fire on scope alone.
- **CVE→RCE flow (north-star).** nuclei/cve_scan flag a CVE → `rag_search`
  surfaces the watchstack CVE record (B2) + matching tool card → agent (A4)
  selects the msf module → runner executes only after confirmation. A3 provides
  the execution substrate for this chain.
- **Tool-card impact_tier.** Cards carry a coarse tier (exploit/RCE tools tier 0,
  scanners tier 2, recon tier 3) so high-impact tooling ranks up in `rag_search`.
