# Post-Integration Coherence Fixes — Design

**Date:** 2026-06-29
**Status:** approved (brainstorming) → next: implementation plan

## 1. Problem

After the external-projects integrations (leaklens, recon-skills, hexstrike CVE
layer, Arsenal value-extraction) and the egress/VPN rework, an audit of the live
wiring surfaced five coherence seams. The phase machine is logically intact and
the suite is green, but recently-added assets are not fully plugged into the
agent loop, and the egress tiers do not all do what they claim.

## 2. Findings (audit)

1. **The 4 new probes are orphaned from the agents.** `response_differ`,
   `sspp_probe`, `cspt_finder`, `origin_ip_unmask` are registered in
   `arsenal/tools.yaml`, runnable via `runner run`, and render tool-cards — but
   no agent-facing path names them. They are absent from
   `agent/tool_playbook.py` (`TOOL_EFFECTIVENESS`, `VULN_CLASS_TOOLS`, so
   `recommend_tools` never suggests them) and from every skill body, persona, and
   role. An agent would only fire them by inventing the name.
   - **Wider reality (found during planning):** 16 of 17 `engine: cbb-script`
     tools are unsurfaced — only `cloud-recon` is named (in a skill). Besides our
     4 probes, 12 pre-existing names (`recon-engine`, `vuln-scanner`, `cve-scan`,
     `secrets-hunter`, `cicd-scanner`, `h1-idor-scanner`, `h1-oauth-tester`,
     `h1-race`, `zero-day-fuzzer`, `multipart-mutator`, `scope-aggregator`,
     `spray-orchestrator`) are legacy `claude-bug-bounty` orchestrator carryovers
     that don't fit amaterasu's phase machine. **Decision:** surface the 4 probes
     now; quarantine the 12 in an explicit `LEGACY_UNSURFACED` allowlist (with a
     triage TODO) rather than silently ignoring them. Triaging/pruning the 12 is a
     separate follow-up, out of this spec.
2. **`external-tool-arsenal` skill is stale.** Its body describes the legacy
   `tools/external_arsenal.sh` + a ~50-tool list from the old `claude-bug-bounty`
   layer — not amaterasu's `arsenal/tools.yaml` (39 tools incl. leaklens + the 4
   probes). The skill an agent pulls to "see the arsenal" describes the wrong one.
3. **Egress incoherence (two bugs).**
   - **3a — start coupling.** `amaterasu-arsenal` `depends_on haproxy
     (service_started)` → `haproxy depends_on egress-1/2/3` (VPNGate pool). And
     `runner.ensure_container()` runs `docker compose up -d` with **no service
     arg**, starting the whole mesh. So `runner doctor`, `--egress off`, and
     `--egress direct` all drag up the VPNGate proxy pool (which needs
     `./egress/ovpn/relay-*.ovpn` + the Proton key present or compose errors).
   - **3b — direct-tier topology mismatch.** Only `amaterasu-arsenal-scan` joins
     the Proton netns (`network_mode: container:amaterasu-proton-egress`). The
     main `amaterasu-arsenal` does not — it runs behind the firewall entrypoint
     that DROPs egress except to haproxy. But `plan_egress(mode="direct")` for
     non-raw-SYN tools returns the **main** container with no proxy env
     (`wrapper.py:39`), on the false premise (comment `wrapper.py:34`) that main
     arsenal is Proton-tunneled. A `direct`-tier HTTP PoC (e.g. sqlmap) is
     therefore firewall-blocked — the trusted-PoC tier does not work for normal
     HTTP tools. Fail-closed, but broken.
4. **Model docs vs reality drift.** CLAUDE.md describes opus-4.8 senior consult +
   sonnet/haiku per-phase; `agent/config.py` is now DeepSeek
   (`MODEL_HEAVY == MODEL_MID == DS_PRO`, `MODEL_CHEAP == DS_FLASH`, provider
   default DeepSeek). Behaviour is fine; the docs lie.
5. **No drift-guard** that a newly-registered tool is agent-reachable — the root
   cause of finding 1.

## 3. Scope & decomposition

One spec, **two phases** with a hard boundary at the docker line:

- **Phase 1 (offline, fully testable):** findings 1, 2, 4, 5 — content + a test +
  doc edits. No docker, no network.
- **Phase 2 (docker + live gate):** finding 3 — compose + egress-wrapper +
  runner changes whose acceptance requires a live container build.

Phase 1 commits never touch egress/docker; Phase 2 commits never touch skills/docs.

## 4. Design

### Phase 1

**4.1 Probe → skill pointers (finding 1).** Append-only `## Probe (A3 runner)`
block to each probe's home skill (edit `arsenal/skills/<skill>/SKILL.md` — the
`skills/<skill>` entries are symlinks to these; RAG ingests `arsenal/skills`):

| Probe (catalog name) | Home skill | Rationale |
|---|---|---|
| `sspp-probe` | `prototype-pollution` | server-side PP is its class |
| `cspt-finder` | `lfi-path-traversal` | client-side path-traversal family |
| `origin-ip-unmask` | `recon-leak-hunting` | origin-behind-CDN = recon leak |
| `response-differ` | `finding-validation` | significant-change verdict for blind probes |

Each block: the exact `runner run <name> --target <url>` command + one line of
what/when (sourced from the tool-card `when_to_use`/`what_for`). Append-only;
preserve existing content (a pre-existing section marker must survive — the
drift-test for ENRICH skills asserts this pattern).

**4.2 Refresh `external-tool-arsenal` skill (finding 2).** Rewrite the
"What it covers" section of `arsenal/skills/external-tool-arsenal/SKILL.md` to
describe the real registry: source = `arsenal/tools.yaml` (not
`tools/external_arsenal.sh`); engines `kali | extra | cbb-script`; the live
inventory commands `python3 -m amaterasu.arsenal.runner list` and `… doctor`;
and an explicit mention of the cbb-script probes (incl. the 4) + leaklens. Keep
frontmatter intact.

**4.3 Drift-guard test (finding 5).** New `arsenal/tests` test
`test_every_cbb_probe_named_in_a_skill()`: load `tools.yaml`; for each tool with
`engine == "cbb-script"` whose name is **not** in the `LEGACY_UNSURFACED`
allowlist (the 12 legacy carryover names above, with a `# TODO: triage — prune
dead vs surface` comment), assert its `name` appears in the body of ≥1
`arsenal/skills/*/SKILL.md`. Passes once A1 lands (the 4 probes named,
`cloud-recon` already named); fails loudly when a FUTURE cbb-script tool is
registered without being surfaced or explicitly allowlisted.

**4.4 Docs drift (finding 4).** Edit CLAUDE.md's per-phase model section + the
senior-consult paragraph to state the DeepSeek reality: provider default
DeepSeek; `MODEL_HEAVY == MODEL_MID == DS_PRO` (pro + max thinking),
`MODEL_CHEAP == DS_FLASH`; `--provider claude-code` forces the legacy Claude
path. No code change.

**4.5 Re-ingest RAG** after 4.1/4.2 so `rag_search` surfaces the probe pointers
and the corrected arsenal inventory.

### Phase 2 — egress coherence (finding 3)

**4.6 Decouple container start from the VPNGate pool (3a).**
- Remove the hard `depends_on: { haproxy: { condition: service_started } }` from
  the `amaterasu-arsenal` service. The firewall entrypoint already fail-closes
  egress; haproxy is only required for `--egress proxy`.
- `runner.ensure_container()` → `docker compose up -d amaterasu-arsenal` (target
  the service explicitly) and pass `AMATERASU_DIR=<import-root>` in the env
  (belt-and-suspenders with the compose default already fixed to `../../..`).
- `--egress proxy` gains a preflight: if haproxy is not up, fail closed with a
  clear "run `arsenal/docker/egress-up.sh` first" message (no implicit heavy
  bring-up inside `runner run`).

Net: `runner doctor` and `--egress off` need only the main arsenal container;
`--egress proxy` keeps its documented `egress-up.sh` prerequisite.

**4.7 Fix the direct-tier topology (3b).**
- `plan_egress(mode="direct")` routes **all** direct tools (raw-SYN or not) to
  `SCAN_CONTAINER` (the only container on the Proton netns). Main
  `amaterasu-arsenal` is used only for `--egress off` (firewalled) and
  `--egress proxy` (via haproxy). This removes the false "main is Proton-joined"
  premise.
- Correct the misleading comment in `wrapper.py`.
- `ensure_container(mode)` becomes mode-aware: `off`/`proxy` ensure
  `amaterasu-arsenal`; `direct` additionally brings up `proton-egress` +
  `amaterasu-arsenal-scan` (which `depends_on proton-egress: service_healthy`,
  needing the Proton key). `doctor` uses the `off` path (main container only).
- Update the egress-wrapper unit tests: `direct` non-raw-SYN now expects
  `SCAN_CONTAINER` (previously `main_container`).

## 5. Interfaces touched

| Unit | File | Change |
|---|---|---|
| probe pointers | `arsenal/skills/{prototype-pollution,lfi-path-traversal,recon-leak-hunting,finding-validation}/SKILL.md` | append-only block |
| arsenal skill | `arsenal/skills/external-tool-arsenal/SKILL.md` | rewrite "What it covers" |
| drift guard | `arsenal/tests/test_*` | new test |
| docs | `CLAUDE.md` | model section rewrite |
| egress decouple | `arsenal/docker/docker-compose.yml`, `arsenal/runner.py` | drop depends_on; targeted `up`; proxy preflight |
| direct-tier | `arsenal/egress/wrapper.py`, `arsenal/runner.py`, `arsenal/egress/tests` | direct→SCAN_CONTAINER; mode-aware ensure; test flip |

## 6. Testing & acceptance

- **Phase 1 (offline):** full suite green (`arsenal/tests rag/tests agent/tests
  plugin/tests`); the new drift-guard passes; the ENRICH append-only tests still
  pass; RAG re-ingest count ≥ prior; a `rag_search` for each probe surfaces its
  home skill.
- **Phase 2 (live gate — the only non-offline part):** build the image;
  `docker compose up -d amaterasu-arsenal` alone (no pool) → `runner doctor`
  reports the arsenal container UP and runs the tool-presence checks; a
  `--egress direct` HTTP tool's egress IP equals the Proton exit IP, not the bare
  host IP; egress-wrapper unit tests green for the new routing.

## 7. Risks & invariants

- **Append-only discipline** on skills (don't disturb existing sections; the
  ENRICH guard tests assert pre-existing markers survive).
- **Fail-closed egress preserved** — removing `depends_on` must not let a tool
  egress before the firewall/Proton path is up; `--egress proxy` preflight and
  the firewall entrypoint together keep it closed.
- **`POOL_SIZE` ↔ egress-N service-count invariant** (`arsenal/egress/config.py`)
  is untouched.
- **GPL-clean / attribution** unaffected (no new external corpora).
- Phase-2 changes cannot be fully verified without a docker build; the live gate
  is the acceptance, and the firewall-path-bug fix (2026-06-29) is a prerequisite
  for the container to start at all.

## 8. Out of scope

- Adding the probes to the deterministic `recommend_tools` playbook (skill-text
  reachability was chosen as the single mechanism; revisit only if the
  cve-analyst path needs them).
- Any rework of the phase machine, consult budget, or scope gate.
- Provider/model changes (only the docs are corrected, not the config).
