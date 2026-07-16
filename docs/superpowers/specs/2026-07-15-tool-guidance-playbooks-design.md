# Tool-Guidance Playbooks + Push — Design

**Date:** 2026-07-15
**Status:** approved-for-planning
**Branch (proposed):** `feat/tool-guidance-playbooks`

## Problem

The 2026-07-15 Juice Shop eval scored 23% impact (63/312), with **XSS = 0**.
Root cause is not missing tooling — it is **tooling that never gets driven**.

Evidence (`targets/localhost/localhost/events.jsonl`, 768 tool_calls):

- `arsenal_dalfox` = **0 calls**, `arsenal_xsstrike` = **0 calls** the entire run —
  the two dedicated XSS-abuse tools never fired.
- `mcp__chrome__*` ≈ 39/768 (~5%), mostly `navigate`/`take_snapshot`; only 8
  `evaluate_script`. Nowhere near enough to confirm client-side XSS in an Angular SPA.
- `mcp__replay__replay` (313) + `shell`/curl (274) = 76% of all calls — budget
  poured into authz-replay + curl.
- Every XSS verdict = outcome `capped`, reason `budget_exhausted`.

Three mechanisms:

1. **Methodology gap** — `skills/xss-hunting/SKILL.md` is OOB-collaborator + curl
   reflection only; zero browser render→inject→observe-DOM playbook. curl on a SPA
   returns the shell HTML → the hunter can't confirm → no candidate.
2. **Routing gap** — a tool-selection engine EXISTS (`agent/tool_playbook.py`,
   ported from hexstrike: `recommend_tools`/`format_playbook`), but it is wired
   **only into `cve_analyst`** (`orchestrator.py:831`), never into the hunt agents
   (generic, dedicated S4, or auth_hunt). And it emits a bare line
   (`dalfox (0.93, normal):`) with no when/how/confirm methodology, and is called
   without `vuln_class` (no class bias).
3. **Budget gap** — replay/authz monopolizes the surface budget; playbook classes
   like XSS are capped before a real hunt lap runs.

## Goal

Give every abuse tool in the hunt flow a **per-tool playbook** — grounded in the
bugbountydaily RAG KB + hexstrike / recon-skills technical refs — and **push it to
the hunter** at dispatch, keyed by the suspected vuln class + fingerprint, with a
**minimum-execution guarantee** so an injected playbook actually gets spent.

Tools in scope (11): `dalfox`, `xsstrike`, `sqlmap`, `jwt_tool`, `byp4xx`, `arjun`,
`ffuf`, `katana`, `linkfinder`, `nuclei`, and `chrome` (chrome-devtools MCP, for
client-side DOM/XSS).

Non-goals: recon-phase tools (subfinder/httpx/gau — already run deterministically);
new LLM phases; rewriting the class skills. Generic-first per
`feedback_generic_over_juiceshop` — nothing JS/Juice-Shop-specific in pipeline logic.

## Architecture — five components

### C1. Per-tool playbook files

Location: `agent/playbooks/<tool>.md` (lives beside the loader in the `agent`
package; package-rooted). One file per in-scope tool (11 total).

Each file = YAML frontmatter + a fixed-section markdown body.

```markdown
---
tool: dalfox
vuln_classes: [xss]          # classes this tool serves (keys the push)
mcp: mcp__arsenal__arsenal_dalfox
tier: 2                       # impact tier of the class it confirms
profiles: [normal, stealth]  # which param profiles apply
---
## WHEN
<trigger signals: which suspected class + fingerprint/endpoint/param conditions
make this the right tool to reach for; when NOT to.>

## INVOKE
<exact MCP call name + args; normal vs stealth variants; flags that are banned
(DoS/aggressive); what NOT to pass.>

## READ
<how to interpret the output: success markers, the reflected-context line, what a
clean/negative run looks like.>

## CONFIRM
<what counts as a confirmed, in-scope finding vs noise — an explicit "NOT
confirmation" list (mirrors the xss-skill pattern), grounded in real reports.>

## PITFALLS
<false positives / traps seen in real bugbountydaily reports.>

## SOURCES
<bugbountydaily post ids + hexstrike / recon-skills refs used to author this.>
```

**Chrome uses the same section names but a browser-flavored INVOKE**: a sequence
(`navigate_page` → inject payload into route/param/field → `evaluate_script` to read
the DOM sink / observe `alert`/marker → `take_snapshot`), not a single CLI call.
Its `vuln_classes` = client-side set (`xss`, `dom-xss`, and client-side `csrf`).

Section set is fixed and required (schema-enforced by test): `WHEN, INVOKE, READ,
CONFIRM, PITFALLS, SOURCES`.

### C2. Loader / renderer (extends `agent/tool_playbook.py`)

Pure code, static-file read, no LLM, no network:

- `load_tool_playbook(tool) -> str` — read + cache `agent/playbooks/<tool>.md`
  body (frontmatter stripped). Missing file → `""` (fail-soft).
- `playbooks_for(vuln_class, fp) -> list[str]` — select tool names for the class
  via the existing `VULN_CLASS_TOOLS` map, intersected with the shipped catalog and
  `target_type(fp)` relevance; chrome added when `vuln_class` ∈ client-side set.
- `render_playbooks(vuln_class, fp, *, char_budget=...) -> str` — concatenate the
  selected tools' section bodies, section-aware, bounded by `char_budget` so a
  multi-tool class can't blow the prompt (drop PITFALLS/SOURCES first, keep
  WHEN/INVOKE/CONFIRM).

`VULN_CLASS_TOOLS` is extended so every in-scope tool maps from at least one class
(e.g. add `jwt_tool` under auth-bypass/ato, `byp4xx` under auth-bypass,
`linkfinder`/`katana` under recon-lead classes, chrome under xss/dom-xss).

The legacy `format_playbook` (bare line) stays for `cve_analyst`; `render_playbooks`
is the new rich path for the hunt.

### C3. Wiring — the push

Inject `render_playbooks(item.vuln_class, fp)` into the hunt prompt at dispatch, for
all three hunt surfaces:

- **Generic hunt** — via the `briefing` argument already threaded into
  `_hunt_body` (`orchestrator.py:72`) / `_hunt_body_with_advice`.
- **Dedicated hunt (S4)** — same injection, per dedicated class.
- **auth_hunt** — inject idor-replay + the auth-class tool playbooks (jwt_tool,
  byp4xx).

Keying uses the `vuln_class` already passed to `run_agent`/`build_context`. When
`vuln_class` is None (root-surface hunt) → inject nothing (no noise), same as today.
No new dispatch path, no new LLM call — the playbook rides the existing prompt.

### C4. Content build — authored NOW, one-time (not pipeline/runtime)

For each of the 11 tools, an authoring pass (this project, by hand + intelligent
mining — not a shipped script):

1. **Mine** — `rag_search` + grep across the 619 `knowledge-base/bugbountydaily/
   posts/*.md` for real uses of the tool / its vuln class; pull the relevant
   technical param tables from `../hexstrike-ai/hexstrike_server.py`
   (IntelligentDecisionEngine / ParameterOptimizer); pull technique excerpts from
   `../recon-skills/` (recon/, chains/, auth/, …).
2. **Analyze + curate** — select only the technically-load-bearing excerpts
   (when-to-reach, exact invocation, confirm-vs-noise, real false positives).
3. **Write** — the `agent/playbooks/<tool>.md` file with SOURCES cited.

Output = 11 committed files. Regeneration later is a manual re-run of the same pass,
not an automated pipeline step.

### C5. Minimum-execution guarantee (budget)

When a playbook class is suspected on a host, reserve it a floor in the
surface-budget / dispatch ranking so replay can't starve it:

- **Proportional reserve with a floor of ≥1**: each suspected playbook-class present
  on a host is guaranteed ≥1 real hunt lap before the run hits `budget_exhausted`,
  bounded by `HUNT_SURFACE_BUDGET_CAP` (config.py:101) so it never unbounds the run.
- Implemented deterministically in the existing ranking/budget code
  (`_lead_outcome` / surface-band computation), not as LLM judgment.

This closes the loop: an injected XSS playbook is guaranteed at least one dalfox /
chrome dispatch before the session ends.

## Data flow

```
triage → suspected[vuln_class] + fingerprint
                     │
        ranking/budget (C5: floor ≥1 per playbook-class)
                     │
        dispatch(hunt, vuln_class, fp)
                     │
        build prompt: persona + class-skill + render_playbooks(vuln_class, fp)  ← C2/C3
                     │
        hunter runs INVOKE (dalfox / chrome / sqlmap …) → READ → CONFIRM
                     │
        candidate → validate (7-Q gate)
```

## Testing

- **schema/reachability** (mirrors the existing skill reachability test): every
  shipped arsenal tool + chrome has a playbook file containing all six required
  sections; every `VULN_CLASS_TOOLS` entry resolves to a loadable playbook.
- **render**: `render_playbooks("xss", fp)` includes dalfox + chrome bodies;
  `render_playbooks("sqli", fp)` includes sqlmap; char_budget trimming keeps
  WHEN/INVOKE/CONFIRM, drops PITFALLS/SOURCES first.
- **wiring** (FakeProvider): the hunt prompt for a suspected-`xss` item contains the
  dalfox + chrome WHEN/INVOKE/CONFIRM text; a root-surface item (vuln_class None)
  contains none.
- **budget**: given replay-heavy leads + one xss lead on a host, the xss class still
  gets ≥1 dispatch (floor honored) before budget_exhausted.
- **Tier B eval** (paid, final gate): on Juice Shop, `arsenal_dalfox` and/or
  `mcp__chrome__evaluate_script` calls > 0 for XSS challenges; XSS category
  `impact_rate` > 0; overall impact_rate ≥ current 23% (no regression).

## Implementation phases (for the plan)

1. **Loader/renderer + VULN_CLASS_TOOLS extension** (C2) — TDD, pure code.
2. **Wiring into generic + dedicated + auth_hunt** (C3) — TDD with FakeProvider.
3. **Budget floor** (C5) — TDD against ranking/budget.
4. **Content authoring** (C4) — the 11 playbook files, mined + curated. Distinct
   phase; the code phases (1–3) can land first with placeholder files, then content
   fills in.
5. **Tier B eval** — verify dalfox/chrome fire on XSS + impact_rate lift.

## Open questions / risks

- **char_budget tuning** — multi-tool classes (auth-bypass → byp4xx+jwt_tool) must
  fit the prompt without crowding the class-skill. Start conservative; tune on eval.
- **Budget floor vs breadth** — the ≥1 floor competes with existing breadth quota
  (`project_vuln_class_breadth` S3). Reconcile in phase 3 so they don't double-count.
- **Chrome reliability under egress** — chrome-devtools proxy hardwired to
  127.0.0.1:8888 (`amaterasu-mcp.json`); confirm 8888 is up in the eval path
  (`--burp off`) or chrome INVOKE fails silently. Verify in phase 5.

## Related memory

`project_frontend_vision_xss_gap` (root finding), `project_pipeline_wiring_audit`,
`project_skill_injection_audit`, `project_vuln_class_breadth`,
`project_external_ref_skills_for_breadth`, `feedback_generic_over_juiceshop`.
