# TUI Home Screen Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use the `amaterasu-ship` skill (parallel sonnet implementers + four opus review lenses, max 2 fix loops per task). Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the bare no-arg target picker (`agent/tui/picker.py`'s `TargetPickerApp`, a six-column `DataTable` and nothing else) with a **Home screen**: the cockpit's analyst-first entry point. It reads the state the operator already has on disk, *says what it means* in a few derived sentences instead of handing over a grid to decode, and from there launches work three ways — a full hunt, **one segment of the pipeline**, or **one arsenal tool** — each behind a confirm card that shows the exact argv before anything spawns.

**Why now:** the cockpit redesign (merged `c9e52fe`, 19 tasks) deliberately left `picker.py` "untouched". The result is a split personality: attach to a run and you get computed liveness, derived prose and a causal tree; arrive with no apex and you get a table. The Home screen closes that, and it is also the only place an operator can start work from the TUI at all — today the TUI can only spawn the one hardcoded `launch_argv_for(apex)` invocation (`--scope targets/<apex>`, plus `--egress off` for a sandbox marker), with no way to pick phases, flags or a single tool.

**Direction agreed with the operator (2026-10-24):** lean **analyst/thinking**, not a wall of text — a short derived brief and a clear next move, a few tasteful animations, and launch actions for "start a run", "run part of the pipeline", "run one tool".

**Architecture:** a new `agent/tui/home/` package. Three pure modules land first and in parallel — `brief.py` (the derived analyst brief), `launch.py` (argv construction + a fail-closed preflight), `motion.py` (animation frame math) — none of which import Textual. Only then does `screen.py` compose them into the interactive screen, and only then is `__main__.py` rewired. The split exists so the judgment-free parts (what to say, what to spawn, what is refused) are unit-tested without a terminal, exactly as `picker.py` already separates `scan_targets`/`format_row`/`launch_argv_for` from its app class.

**Tech Stack:** Python 3, Textual (already a dep, same version the cockpit uses), pytest (+xdist), `Pilot` for interactive assertions (as `agent/tui/tests/test_shell.py` and `test_view_*_interaction.py` already do).

**Predecessor:** `docs/superpowers/plans/2026-10-23-tui-cockpit-redesign.md` (merged `c9e52fe`). This plan consumes its vocabulary — `theme.badge`/`breakpoint_for`, `liveness.compute_status`/`GLYPHS`, `aggregate.Aggregator`, `narrate`'s deterministic-prose discipline — and must not fork any of them.

## Global Constraints

- Tests run from INSIDE the repo: `python3 -m pytest agent/tui/tests agent/tests -q` — `conftest.py` roots imports, no `PYTHONPATH` prefix. The checkout dir must be named `amaterasu`.
- Every module is imported as `amaterasu.<sub>`; the repo dir itself is the package. No hardcoded absolute path anywhere — the import root is derived relatively (see `agent/tui/__main__.py`'s `_IMPORT_ROOT`).
- **Deterministic code only. No LLM call is added anywhere in this plan.** "Analyst" here means *derived*: every sentence in the brief traces to a field in `state.json` or a counted event. The existing LLM chat (`agent/tui/chat.py`) stays where it is — it needs an attached run and is out of scope.
- **No new state store.** Launching spawns the orchestrator / arsenal runner as a subprocess exactly as `__main__.py` already does; steering still goes through `copilot_control.py` and `directives.py`. The Home screen writes nothing into `targets/<apex>/` of its own.
- All external deps injectable (`spawn_fn`, `is_running_fn`, `targets_dir`, `clock`, `registry_fn`, `env`) so tests are hermetic. **No test spawns a real process, performs network I/O or sleeps for real.**
- Animation is optional, never load-bearing: a frame function is pure, and `NO_COLOR`, `TERM=dumb` and `AMATERASU_TUI_REDUCED_MOTION` each degrade it to a static glyph. Nothing animates on a timer faster than the cockpit's existing 300 ms poll tick, and no animation runs while the screen has no focus.
- Follow each file's existing comment density and naming. `theme.py` stays the only place a color decision is made — `badge()` is still the sole call site that styles text, and no module here introduces a hex color.
- Baseline to beat: the count recorded by `amaterasu-ship` at launch. No task may reduce it.
- **Existing code this plan must NOT duplicate:** `picker.scan_targets`, `picker.format_row`, `picker.is_sandbox_apex`, `picker.SANDBOX_APEX_MARKERS` and `picker.launch_argv_for` (extend/consume, keep them as the module-level helpers they are); `agent/runlock.py` for "is a run already going"; `agent/tui/liveness.py` for status and glyphs; `agent/tui/theme.py` for badges and breakpoints; `agent/config.py:PHASES` for the canonical phase list; `arsenal/registry.py:load_registry`/`index_by_name` for the tool catalog; `agent/tui/datasource.py` for reading a run's events.

### Task 8: Close the Task 5 adjudication (controller ruling, 2026-10-25)

Task 5 ran through the implementer and **both** permitted fix loops and still drew
blocking findings from the final review round. The loop cap is two, so these are ruled
here rather than looped a third time. Three of the four survivors are defects the fix
rounds themselves introduced — the standing "did the fix introduce the regression?"
check earning its keep.

**Blocking, each verified live by a reviewer and re-read by the controller:**

1. **The round-2 evidence-log fix can take down the whole TUI**
   (`agent/tui/home/screen.py:240-246`, duplicated in `agent/tui/__main__.py`; raised by
   3 lenses). `_default_spawn` now does
   `log_path.parent.mkdir(parents=True, exist_ok=True)` then `open(log_path, "wb")`
   **before** `Popen`, with no `except OSError` — and `_confirm_card` (screen.py:561)
   calls `self.spawn_fn(...)` unprotected, so the exception unwinds out of `on_key`.
   `mkdir` raises `FileExistsError` when `targets/<apex>/evidence` exists as a *file*,
   and `open` raises `PermissionError` when that dir is root-owned — a routine state,
   because arsenal tools run in the Kali container as root and write into the mounted
   scope dir. A Pilot run of `t` then `enter` died with `FileExistsError`, the app never
   exited cleanly, and `launched`/`selected_apex` stayed unset. Both copies are
   `# pragma: no cover`, so nothing tests either.
   > **Ruled:** wrap the log-path setup in `try/except OSError` and degrade to the
   > un-redirected `Popen` (`log_path=None`) with the reason surfaced on the card; and
   > catch spawn failures in `_confirm_card` so a failed launch renders as a refusal on
   > the open card instead of unwinding Textual. Drop the blanket `# pragma: no cover`
   > and unit-test both on-disk shapes (evidence-as-file, unwritable dir). Close the
   > file handle on the `Popen` failure path.

2. **A crashed run with a torn `state.json` is invisible on the only no-arg entry point**
   (`agent/tui/picker.py:137`; raised by 3 lenses, live-proven). `scan_never_run` skips a
   dir whose `state.json` merely **exists**, while `scan_targets` skips a dir whose
   `state.json` is **unreadable** — so a run killed mid-write appears in *neither* list.
   Verified: `targets/crashed.com/` with `state.json = '{"phase":"hunt","subdom'`, an
   `events.jsonl` carrying a `finding` line and a `program.txt` yields `_rows == []` and
   Home renders the empty state "nenhum alvo em targets/ ainda" — a synthesized claim the
   directory contradicts, while `picker.has_run_history()` returns True and
   `python3 -m amaterasu.agent.tui crashed.com` attaches fine. This is the loudest case
   the Review Focus rule exists for ("a stalled or crashed run must be visibly stalled on
   the Home screen — the operator must not have to attach to find out"), and
   `scan_never_run`'s own comment claiming it "can never double-list one" is false
   exactly here. `test_scan_never_run_excludes_a_dir_that_already_has_state_json` pins
   file presence, which is the wrong invariant, and so ships this green.
   > **Ruled:** gate on readability with the **same predicate** `scan_targets` uses —
   > `if picker._read_state(d / "state.json") is not None: continue`. The no-double-list
   > invariant then holds by construction (identical predicate), and the torn-state target
   > gets a row whose brief derives from `state=None` + `events`
   > (`build_brief` already has a `state_unreadable` branch to say so honestly). Also make
   > `scan_never_run` skip — never raise — on an unreadable target dir (`PermissionError`
   > today, called unguarded from `_rescan`). Rewrite the presence-based test as a
   > readability-based one and add the torn-`state.json` case asserting the apex appears
   > in `_rows` and `#empty-state` is hidden.

3. **The SANDBOX/live marker is gone from the entry point, and the helpers that carried
   it are dead** (`agent/tui/home/screen.py:129`, `agent/tui/picker.py:139`; raised by 4
   lenses). `render_list_text` emits glyph + apex + `fase:` + liveness only;
   `picker.format_row`/`_mode_cell`/`_subdomain_cell`/`_COLUMNS` have no caller from any
   entry point (5 green tests keep them looking alive). `_mode_cell`'s own comment records
   *why* the badge exists — "a text prefix on the apex column wasn't visible enough
   (operator feedback)" — and sandbox-ness is what decides whether `--egress off`
   (**bare real IP**) goes into the argv. Two docs assert the opposite of the code:
   `screen.py`'s module docstring claims it composes `picker.is_sandbox_apex` (it never
   references it) and `agent/tui/README.md` lists `format_row` among the helpers Home
   consumes.
   > **Ruled:** render the live/sandbox marker in `render_list_text` (reuse
   > `picker.is_sandbox_apex` + `theme.badge` — no new color decision), then delete
   > `format_row`/`_mode_cell`/`_subdomain_cell`/`_COLUMNS` and their tests. Correct
   > `screen.py`'s docstring and README's helper list either way.

4. **`is_sandbox_apex`'s prefix rule hands `--egress off` to live third-party hosts**
   (`agent/tui/picker.py:49`). `name.startswith("juiceshop.")` makes
   `juiceshop.acme.com` — a perfectly ordinary live FQDN, and the kind of demo host a
   real program's scope does include — read as a sandbox, and Task 5 is what routes that
   verdict into the launch argv. On this box the egress layer is the only IP cover (the
   host runs no VPN), so this is an IP-leak path, not a cosmetic mislabel. The reviewer
   filed it minor; the controller **escalates it to blocking** on that basis.
   > **Ruled:** a sandbox verdict may only come from an address that cannot be a third
   > party: exact `127.0.0.1`, exact `localhost` or a `.localhost` suffix, or the exact
   > names `juiceshop`/`juice-shop` (no dotted prefix match). Anything with a public
   > suffix is live, full stop. Test `juiceshop.acme.com` → live and
   > `juiceshop.localhost` → sandbox.

**Minors to fold in (no separate task):**
- `scan_never_run` rows carry `finding_count: 0` for a target nothing was read from — a
  fabricated measured zero, the exact conflation Task 6's ruling banned. Emit `None`.
- The read-only attach branch in `__main__.py` routes around `launch._is_safe_token`, so a
  traversal-shaped apex can attach the cockpit outside `targets/`. Validate the apex on
  that path with the same predicate.
- `launch._is_safe_token` permits `/`, so a CLI apex like `a.com/b.com` launches with the
  argv apex and `--scope` disagreeing in spelling. Refuse `/`.
- `plan_hunt` raises `OSError: [Errno 36] File name too long` on an over-long apex instead
  of returning a refusal, against its own "never raises on bad operator input" contract.
- `README.md` documents `q` as closing an open confirm card; `on_key` swallows it. Fix the
  doc or handle the key — pick one and make them agree.
- The two `_default_spawn`/`_IMPORT_ROOT` copies (`parents[3]` vs `parents[4]`) must stay
  in sync by comment alone; move the one implementation into a shared module.
- `_rescan`'s comment claims the two scans "can never double-list" — with ruling 2 applied
  that becomes true by construction, so correct the comment to say why rather than
  asserting it.

**Explicitly NOT acted on:** the lenses' repeated objection that the documented one-arg
`python3 -m amaterasu.agent.tui <apex>` path spawns a hunt with no confirm card. The plan
sanctions that path and CLAUDE.md now records it as a deliberate exception. What **is**
in scope here is the docstring on `_ensure_running` that claims parity with the Home card
gate — delete that claim; the code does not have it.

**Files:**
- Modify: `agent/tui/home/screen.py`, `agent/tui/picker.py`, `agent/tui/__main__.py`,
  `agent/tui/home/launch.py`, `agent/tui/README.md`
- Test: `agent/tui/tests/test_home_screen.py`, `agent/tui/tests/test_picker.py`,
  `agent/tui/tests/test_main_launcher.py`, `agent/tui/tests/test_home_launch.py`

**Interfaces: Consumes** everything Tasks 1-5 produced. **needs: []**

**Steps**
- [ ] **Step 1: Write the failing tests first** — the two spawn-failure on-disk shapes; a
  torn `state.json` target appearing in `_rows` with `#empty-state` hidden; the sandbox
  badge present in `render_list_text`; `juiceshop.acme.com` → live; `finding_count` is
  `None` on a never-run row; a traversal-shaped apex refused on the attach path.
- [ ] **Step 2: Run them; confirm each fails for the stated reason.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `python3 -m pytest agent/battery/tests agent/tests agent/tui/tests plugin/tests -q`.
  Keep `test_e2e_render.py` work cheap — it flakes against its 15s timeout under xdist.
- [ ] **Step 5: Commit** by explicit path — never `git add -A`.

---

## Review Focus

Spawning a hunt is **outward-facing**: the child process sends real attack traffic at a third party's production systems under a bug-bounty ROE. The picker's single hardcoded invocation hid that behind one code path; this plan opens the launcher up to operator-chosen phases, flags and tools, so the review lenses must treat the launcher as a **gate**, not a convenience:

- **Nothing spawns without an explicit confirm on a card that shows the exact argv.** One keypress must never start traffic. A refused preflight cannot be confirmed past.
- **Scope is fail-closed.** No scope file / no `program.txt` under `targets/<apex>/` → the launch is refused with the reason named, never "best effort" with a guessed scope.
- **Egress is fail-closed in the operator's favour, for exactly one claim: whether `--egress off` is SAFE TO REQUEST.** `--egress off` is offered only for a target `picker.is_sandbox_target()` calls sandbox (Stage 5 correction round, F16/F5: the apex name AND program.txt's own declared scope must BOTH read as sandbox — a folder merely named like the allowlist no longer passes alone). A live program can never be launched bare from the Home screen, not even through a free-text field (the host has no VPN — the egress layer is the only IP cover; see `docs/egress-bringup.md`). **This is not an egress-liveness check** — the launcher never calls `egress_guard`/`vpn_check`, and whether the egress mesh is actually up (and the operator's real IP actually covered) is verified later, inside the orchestrator itself (`orchestrator.py:1768`). The confirm card's egress clause is worded to match ("verificado pelo orquestrador no início da run"), not as a claim that this screen already proved the mesh is live.
- **No new tool reachability.** The tool launcher runs `arsenal/runner.py run <tool>` as the *human-run* path, which is exactly how `agent/playbooks/{fuxploider,multipart-mutator,h1-race,zero-day-fuzzer}.md` say those tools are to be run. It must NOT add anything to `agent/mcp/arsenal_mcp_server.py`'s `EXPOSED` dict, and it must not let the autonomous loop reach a tool it cannot reach today. A tool whose catalog entry is `safety: exploit` or `requires_confirmation: true` is labelled as such on the card and needs `--confirm` passed explicitly by the operator's confirmation, never defaulted on.
- **Phase selection cannot invent a phase.** Choices derive from `config.PHASES` (CLAUDE.md wiring-checklist item 5 is the same rule for the phase strip); an unknown token is refused, and a selection is passed through in canonical `PHASES` order, not in click order, so `--phases` never reorders the machine.
- **The brief may not synthesize.** No `or "?"`-style filler that reads as a fact, no estimated counts, no "probably". A field that is absent says so ("indisponível", matching the Findings popup's convention). A stalled or crashed run must be visibly stalled on the Home screen — the operator must not have to attach to find out (the roster's G1 rule, applied at the entry point).
- **Would the test fail if the behavior were removed?** Name the breakage each test catches; a test asserting on a constant is theatre.

## Wave plan (for `amaterasu-ship`)

Two tasks share a wave only if their write-sets are disjoint **and** neither needs the other's output.

| Wave | Tasks | Why parallel |
|---|---|---|
| 1 | T1, T2, T3 | three new pure modules, no shared file, no cross-import |
| 2 | T4 | sole writer of `screen.py`; imports T1+T2+T3 |
| 3 | T5 | rewires `__main__.py` + docs; imports T4 |

---

### Task 1: The derived analyst brief

**Files:**
- Create: `agent/tui/home/__init__.py` (empty), `agent/tui/home/brief.py`
- Test: `agent/tui/tests/test_home_brief.py`

**Interfaces:**
- Consumes: `picker.scan_targets` row dicts, `agent/tui/liveness.py` (`compute_status`, `GLYPHS`), `agent/runlock.is_running`, `agent/config.PHASES`.
- Produces:
  - `@dataclass(frozen=True) Brief` with `apex: str`, `headline: str`, `facts: tuple[str, ...]` (at most 4), `next_move: str`, `blockers: tuple[str, ...]`, `status: str` (a `liveness` status string), `glyph: str`.
  - `build_brief(row: dict, *, state: dict | None, events: list[dict] | None, running: bool, now: float) -> Brief` — pure, no I/O, no clock of its own.
  - `brief_for_target(apex: str, *, targets_dir, now: float, read_fn=None, is_running_fn=None) -> Brief` — the thin I/O wrapper (reads `state.json` + `events.jsonl` through injectable `read_fn`).
- **Reuse, do not rebuild:** status and glyph come from `liveness.compute_status`; "is it running" comes from `runlock`; the row shape comes from `scan_targets`.

**Steps**
- [ ] **Step 1: Write the failing tests** — `agent/tui/tests/test_home_brief.py`:
  - a target mid-`hunt` with live subdomains and 0 findings → headline names the phase and the host count; `next_move` points at attaching, not at starting a second run.
  - a target whose last event is older than the liveness stall threshold while `running=True` → `status` is the stalled status, the glyph is `liveness.GLYPHS[stalled]`, and a blocker says so. **This is the test that proves the operator sees a stall without attaching.**
  - a target with a `limit_hit` / `human_needed` event in its tail → that appears in `blockers`, verbatim-sourced, not paraphrased into a severity.
  - a target with `state.json` present but no events → facts state "sem eventos" explicitly; **no** fabricated count, no `0` that implies a measured zero where nothing was read.
  - a never-run target dir (no `state.json`, so `scan_targets` skips it) → `brief_for_target` returns a Brief whose `next_move` is "start a run", with `facts` saying the state is absent rather than empty.
  - `facts` never exceeds 4 entries; every string is non-empty; no entry contains `None`, `?` alone, or the word "probably"/"provavelmente".
  - `build_brief` is pure: called twice with the same inputs it returns an equal Brief, and it does not mutate `row`, `state` or `events`.
  - a `state.json` with a phase string that is not in `config.PHASES` (a corrupt or newer file) → the brief renders it as unknown and names it, and does not crash.
- [ ] **Step 2: Run them and confirm they fail** — `python3 -m pytest agent/tui/tests/test_home_brief.py -v`; expected: import error / names undefined.
- [ ] **Step 3: Implement `agent/tui/home/brief.py`.** Prose is assembled from counted facts only; the module has no default that could pass for evidence (no `or "strong"`, no `setdefault` on a count). PT-BR, matching `narrate.py`'s register — short declaratives, no hedging.
- [ ] **Step 4: Run tests — PASS**, then `python3 -m pytest agent/tui/tests agent/tests -q` for no regression.
- [ ] **Step 5: Commit** (`agent/tui/home/__init__.py`, `agent/tui/home/brief.py`, `agent/tui/tests/test_home_brief.py`).

---

### Task 2: The launcher — argv construction and a fail-closed preflight

**Files:**
- Create: `agent/tui/home/launch.py`
- Test: `agent/tui/tests/test_home_launch.py`

**Interfaces:**
- Consumes: `picker.launch_argv_for`, `picker.is_sandbox_apex`, `agent/config.PHASES`, `agent/config.TARGETS_DIR`, `arsenal/registry.load_registry`+`index_by_name`.
- Produces:
  - `@dataclass(frozen=True) LaunchPlan` with `kind: Literal["hunt","phases","tool"]`, `argv: tuple[str, ...]`, `summary: str`, `warnings: tuple[str, ...]`, `refusal: str | None`, `needs_confirm_flag: bool`.
  - `plan_hunt(apex, *, targets_dir, extra: dict | None = None) -> LaunchPlan`
  - `plan_phases(apex, phases: Sequence[str], *, targets_dir, extra: dict | None = None) -> LaunchPlan`
  - `plan_tool(tool: str, *, apex, target: str | None, targets_dir, registry_fn=None, egress: str | None = None) -> LaunchPlan`
  - `is_launchable(plan: LaunchPlan) -> bool` — `plan.refusal is None`; the single predicate the screen may consult before spawning.
  - `selectable_phases() -> tuple[str, ...]` — `tuple(config.PHASES)`, nothing else.
  - `launchable_tools(registry_fn=None) -> list[dict]` — catalog rows, each annotated with `safety` and whether it needs `--confirm`. Catalog-only tools are included (this is the human-run path) and labelled, never hidden and never auto-confirmed.
- A `refusal` is a sentence naming the missing precondition. A refused plan carries an **empty** `argv` — there must be nothing for a caller to spawn by mistake.

**Steps**
- [ ] **Step 1: Write the failing tests** — `agent/tui/tests/test_home_launch.py`:
  - `plan_hunt` for a target dir with `program.txt` → argv equals `picker.launch_argv_for(apex)` (no second source of truth for the base invocation), `refusal is None`.
  - `plan_hunt` for a target dir that does not exist, and for one with no `program.txt`/scope file → `refusal` names it, `argv == ()`, `is_launchable` False. **Fail-closed on scope.**
  - `plan_phases` with `["triage","recon"]` → `--phases recon,triage` (canonical `config.PHASES` order, not click order).
  - `plan_phases` with `["recon","nope"]` → refusal names `nope`; with `[]` → refusal; with a duplicate → deduped, no refusal.
  - every token in `selectable_phases()` is in `config.PHASES` and vice versa — the test derives both sides, so a phase added to `config.PHASES` later cannot silently miss the launcher (CLAUDE.md's wiring checklist).
  - a live (non-sandbox) apex: no plan may contain `--egress off`; passing `egress="off"` for it is a **refusal**, and the refusal text names the egress layer. A sandbox-marked apex (`juiceshop`, `localhost`, …) keeps `--egress off`, inherited from `launch_argv_for`, and a `plan_tool` for it may pass `--egress off` too.
  - `plan_tool` for an unknown tool name → refusal, `argv == ()`.
  - `plan_tool` for a `safety: exploit` / `requires_confirmation: true` tool → `needs_confirm_flag` True, `--confirm` present in argv **only** when the caller asked for it, and `warnings` says what the tool does; for a passive tool → `needs_confirm_flag` False and no `--confirm` anywhere.
  - `plan_tool` argv always carries `--scope <targets_dir>/<apex>` and never `--allow` (no ad-hoc scope pattern from a TUI field) and never `--i-know-this-leaks`. Assert on the whole argv, not on a substring.
  - a target or tool name containing a shell metacharacter, a space, `..`, a leading `-`, or a newline → refusal; argv is a list that is never passed through a shell. **Assert no element of any produced argv starts with `-` unless it is a flag this module itself emitted.**
  - `LaunchPlan` is frozen and `argv` is a tuple (a caller cannot mutate a plan between confirm and spawn).
- [ ] **Step 2: Run them and confirm they fail.**
- [ ] **Step 3: Implement `agent/tui/home/launch.py`.** Every path returns a `LaunchPlan`; nothing raises on operator input. `summary` is what the confirm card shows above the argv: one line naming the target, the mode, the scope file and the egress mode.
- [ ] **Step 4: Run tests — PASS**, then the wider suite.
- [ ] **Step 5: Commit.**

---

### Task 3: Animation primitives

**Files:**
- Create: `agent/tui/home/motion.py`
- Test: `agent/tui/tests/test_home_motion.py`

**Interfaces:**
- Consumes: `agent/tui/theme.py` (`colors_enabled`-style env handling; reuse its env predicate rather than re-reading `NO_COLOR`), `agent/tui/liveness.py:GLYPHS`.
- Produces:
  - `motion_enabled(env: Mapping[str,str] | None = None) -> bool` — False under `TERM=dumb`, `NO_COLOR`, or `AMATERASU_TUI_REDUCED_MOTION` (any non-empty value).
  - `breathe(t: float, *, period: float = 2.0) -> int` — a 0..N-1 index into a dim/bright ramp for a "live run" pulse; pure function of time, no state.
  - `spinner_frame(t: float, *, fps: float = 6.0) -> str` — frame from an ASCII-safe cycle (the cockpit's existing spinner vocabulary; do not invent a second set of glyphs).
  - `reveal_rows(n: int, t: float, *, stagger: float = 0.04) -> int` — how many of `n` rows are revealed at time `t`, monotonic, saturating at `n`.
  - When `motion_enabled()` is False, each function returns its **final/static** value — never a mid-animation frame — so a dumb terminal shows the finished state, not a frozen partial one.

**Steps**
- [ ] **Step 1: Write the failing tests** — `agent/tui/tests/test_home_motion.py`:
  - `breathe` is periodic, bounded, and never returns an out-of-range index for `t=0`, huge `t`, negative `t`, or `period<=0`.
  - `spinner_frame` cycles with the expected length and every frame is a single display column (no wide/emoji glyph that would shift the layout — the same rule `unicode-and-text` discipline applies elsewhere in the TUI).
  - `reveal_rows` is monotonic in `t`, equals `n` once `t >= n*stagger`, and is `n` immediately when motion is disabled.
  - all four functions are pure: same input → same output, no module-level mutable state (assert by calling interleaved with different `t` values and re-checking the first result).
  - with `TERM=dumb`, `NO_COLOR=1`, and `AMATERASU_TUI_REDUCED_MOTION=1` each in turn: `motion_enabled` False and every helper returns the static value.
- [ ] **Step 2: Run them and confirm they fail.**
- [ ] **Step 3: Implement `agent/tui/home/motion.py`.** Pure frame math only — no Textual import, no timer, no thread.
- [ ] **Step 4: Run tests — PASS**, then the wider suite.
- [ ] **Step 5: Commit.**

---

### Task 4: The Home screen

**Files:**
- Create: `agent/tui/home/screen.py`, `agent/tui/home/home.tcss`
- Test: `agent/tui/tests/test_home_screen.py`

**Interfaces: Consumes** `home.brief` (T1), `home.launch` (T2), `home.motion` (T3), `picker.scan_targets`/`format_row`, `theme.breakpoint_for`/`badge`, `agent/runlock.is_running`. **needs: [1, 2, 3]**

**Produces:** `HomeApp(App)` with
- `selected_apex: str | None` and `launched: LaunchPlan | None` — what `__main__` reads after the app exits (same contract shape as `TargetPickerApp.selected_apex`, so T5's rewire is small).
- injectable `targets_dir`, `spawn_fn`, `is_running_fn`, `clock`, `env`.
- Layout: a target list on the left (one row per target, glyph + apex + phase + liveness badge, revealed via `motion.reveal_rows`), the selected target's **brief** on the right (headline, ≤4 facts, next move, blockers), and a one-line action hint bar. Responsive through `theme.breakpoint_for`: at `tiny`/`narrow` the brief stacks under the list and the action hints collapse to keys only. Borders group, never surround (`theme.py`'s rule).
- Keys: `enter` attach-or-launch the selected target · `n` new/full hunt · `p` phase-segment launch · `t` tool launch · `r` rescan · `q`/`esc` quit. Every one of `enter`/`n`/`p`/`t` opens a **confirm card** (reuse `widgets/popup.py`'s layering convention) showing `plan.summary`, the exact argv, and any warnings; `enter` on the card confirms, `esc` cancels one layer.

**Steps**
- [ ] **Step 1: Write the failing tests** (Textual `Pilot`, as `test_shell.py` does) — `agent/tui/tests/test_home_screen.py`:
  - mounts with a tmp `targets_dir` holding two fake targets; both rows render, the first is selected, and its brief's headline is on screen.
  - moving the selection re-renders the brief for the newly selected apex (assert on the other apex's headline).
  - empty `targets_dir` → an explicit empty state that still offers `n` (start a run); the app does not crash and does not show a stale brief.
  - **`p` with no phase selected cannot spawn:** the confirm card for a refused plan shows the refusal and `enter` on it does **not** call `spawn_fn`. Assert `spawn_fn` call count is 0.
  - **one keypress never spawns:** pressing `n` alone leaves `spawn_fn` uncalled; only `n` then `enter` on the card calls it, exactly once, with `plan.argv` as the argv. Assert the argv the fake `spawn_fn` received equals the plan's.
  - `esc` on the card closes the card and does not spawn; a second `esc` quits.
  - a tool launch for a `requires_confirmation` tool shows the warning text on the card before confirm.
  - a target whose run is already live (`is_running_fn` True): `enter` attaches (sets `selected_apex`, exits) and never spawns a second orchestrator for the same apex.
  - a stalled target renders its stalled glyph in the list without any keypress.
  - with `TERM=dumb` in the injected `env`, the screen renders the full static state (all rows revealed) and no animation frame is scheduled.
  - rendering is markup-safe: a target dir named with Rich markup (`[bold]x`) does not break the render (the repo already has `test_markup_escaping.py` for this class of bug — reuse its escape helper, don't write a second one).
- [ ] **Step 2: Run them and confirm they fail.**
- [ ] **Step 3: Implement `screen.py` + `home.tcss`.** The screen holds no business logic: it selects, renders T1's Brief, builds a T2 plan, shows it, and on confirm hands `plan.argv` to `spawn_fn`. The only call that may start a process is behind `launch.is_launchable(plan)` **and** the card's confirm.
- [ ] **Step 4: Run tests — PASS**, then `python3 -m pytest agent/tui/tests agent/tests -q`.
- [ ] **Step 5: Commit.**

---

### Task 5: Rewire the entry point and retire the picker app

**Files:**
- Modify: `agent/tui/__main__.py`, `agent/tui/picker.py` (remove `TargetPickerApp` only — keep every module-level helper), `agent/tui/README.md`, `CLAUDE.md` (the `agent/tui/` layout note)
- Test: `agent/tui/tests/test_main_launcher.py` (extend), `agent/tui/tests/test_picker.py` (drop the app-class cases, keep the helper cases)

**Interfaces: Consumes** `home.screen.HomeApp` (T4). **needs: [4]**

**Steps**
- [ ] **Step 1: Write the failing tests** — extend `test_main_launcher.py`:
  - no-arg `main([])` runs `HomeApp`, not `TargetPickerApp`, with the real `config.TARGETS_DIR` (injected in the test).
  - Home exits with `selected_apex` set and no plan → `main` attaches: `_ensure_running` is consulted and `CockpitApp` is constructed for that apex.
  - Home exits with a `launched` plan → `main` spawns that plan's argv through the injected `spawn_fn` **and** then attaches the cockpit for that apex (a launch the operator confirmed should land them in the cockpit, not back at a shell prompt).
    - **[Annotated post-ship, 2026-10-31 convergence]** the code deliberately rejected this shape: `HomeApp` itself calls `self.spawn_fn(plan.argv)` inside `_confirm_card` (so the spawn gets `HomeApp`'s own injected `spawn_fn`/import-root, not a second one `main` would have to re-derive), and `main` only reads back `home_app.launched`/`.selected_apex` to decide whether to attach — it never spawns the confirmed argv a SECOND time. This is the better shape (no double-spawn risk) and is what shipped; this bullet is left as a record of what the plan asked for, not what runs.
  - Home exits with neither (cancel) → return code 0, nothing spawned, no cockpit.
  - `main(["<apex>"])` still bypasses Home entirely — the documented one-arg path does not change.
  - `agent/tui/tests/test_picker.py` still covers `scan_targets`/`format_row`/`launch_argv_for`/`is_sandbox_apex` (they are now consumed by `home.launch`, so they are load-bearing, not legacy).
- [ ] **Step 2: Run them and confirm they fail.**
- [ ] **Step 3: Implement.** Rewire `__main__.py`; delete `TargetPickerApp` and its now-unused Textual imports from `picker.py` (its docstring becomes "pure scan/format/argv helpers for the Home screen"); update `agent/tui/README.md` with a Home section (what it shows, the keys, the confirm-before-spawn rule) and CLAUDE.md's layout note so the entry point is documented where the next reader looks.
- [ ] **Step 4: Run tests — PASS**, then the full suite: `python3 -m pytest {agent,arsenal,rag,plugin}/tests -q`.
- [ ] **Step 5: Commit.**

---

### Task 6: Reconcile the stalled-anchor ruling (controller adjudication, 2026-10-24)

**Why this task exists.** Task 1's round-1 review raised "Finding 4": a run with a
live pidfile and zero events yet rendered the cockpit's loudest alarm
(`stalled`/"sem sinal") on a healthy run seconds old. The fix landed as an
unconditional `effective_spawned_ts = now` fallback in `build_brief`, plus
`test_running_with_no_events_is_not_reported_as_stalled`. Task 1's round-2 review
then rejected that fallback, correctly: `now` is recomputed on every render, so its
age can never advance, `liveness.STARTING_CEILING_S` (60s — the deliberate "a
no-event entity gets no benefit of the doubt past a minute of total silence" rule)
can never bite, and an orchestrator that wrote its pidfile and then wedged (egress
bring-up, a browser login, a stuck LLM call) renders as a healthy young run forever.
That is the cockpit's single worst failure mode: the G1 roster rule says a stalled run
must be visibly stalled.

Two review rounds disagreed, the two-loop cap is spent, so the controller rules:

> **The round-2 code change stands; the round-1 TEST is wrong and must be rewritten.**
> The fallback is removed. A real anchor must come from the caller, and
> `brief_for_target` already supplies one — `mtime(runlock.path(apex_dir))`, falling
> back to `mtime(state.json)`. `compute_status` already grants a no-event entity a
> `STARTING_CEILING_S` grace *when it has a `spawned_ts`*, so Finding 4's real
> scenario (a healthy run seconds old) is covered by the live call path with no
> fabricated anchor. Only the synthetic test — which passed `spawned_ts=None`, a state
> `brief_for_target` cannot produce for a running apex — goes red, and it goes red
> because it asserted the fabrication rather than the behavior.

**Files:**
- Modify: `agent/tui/home/brief.py` (currently holds this change UNCOMMITTED in the worktree — keep it, do not revert it)
- Modify: `agent/tui/tests/test_home_brief.py`

**Interfaces: Consumes** `agent/tui/liveness.py` (`compute_status`, `EntityState`, `STARTING_CEILING_S`) and `agent/runlock.py`. Produces nothing new. **needs: []** (T1–T4 have already landed)

**Steps**
- [ ] **Step 1: Read the uncommitted diff first** — `git -C . diff agent/tui/home/brief.py`. It carries THREE changes; all three stand:
  1. an absent or non-list `subdomains` key returns `None` ("no measurement taken") instead of collapsing to `(0, 0)` ("a real measured zero");
  2. `safe_events[-1].get("ts")` instead of a subscript, so a dict event line lacking a `ts` key degrades instead of raising (`_parse_ts`'s own docstring contract);
  3. removal of the `effective_spawned_ts = now` fallback (the ruling above).
- [ ] **Step 2: Rewrite the failing test.** `test_running_with_no_events_is_not_reported_as_stalled` must assert the behavior, not the fabrication: pass a **real, recent** `spawned_ts` (e.g. `now - 5.0`, the shape `brief_for_target` threads from the pidfile mtime) and assert `b.status != "stalled"` and no "travad" blocker. Run it; confirm it now passes for the right reason.
- [ ] **Step 3: Add the test that the round-1 fix made impossible** — the regression this ruling exists to protect. A RUNNING apex with zero events and an **old** anchor (`spawned_ts = now - (liveness.STARTING_CEILING_S + 30)`) MUST read `stalled`. Derive the offset from `liveness.STARTING_CEILING_S`, never a literal `90`. This test fails if anyone reintroduces a `now`-anchored fallback — name that breakage in the test docstring.
- [ ] **Step 4: Add the two tests for changes 1 and 2** if the uncommitted diff does not already carry them: an absent `subdomains` key must not render as "0 hosts mapped", and a dict event line with no `ts` key must not raise.
- [ ] **Step 5: Run the full suite** — `python3 -m pytest {agent,arsenal,rag,plugin}/tests -q`. Zero failures; count at or above the recorded baseline.
- [ ] **Step 6: Commit** `agent/tui/home/brief.py` and `agent/tui/tests/test_home_brief.py` by explicit path — never `git add -A`, this worktree holds unrelated untracked scratch.

---

### Task 7: Close the Task 6 adjudication — degrade, don't raise; and don't let a clock bypass the ruling

**Why this task exists.** Task 6 spent both fix loops (6 blocking on pass 1, 5 on pass 2)
and converged to one survivor, which the controller re-read and confirmed in source. Four
minors are folded in because each one defeats something this plan explicitly claims.

**Ruling 1 — the brief dies on a non-dict `detail`.** `agent/telemetry.py:274` reads
`detail = last.get("detail") or {}`, then calls `detail.get(...)`. A `detail` that is a
string or a list therefore raises `AttributeError` — **two lines above** the
`except (KeyError, ValueError, TypeError)` Task 6 widened, whose own new comment claims
the classifier must "never raise". Verified with a literal input: an `events.jsonl`
holding the single line
`{"ts":"2026-10-24T10:00:00Z","type":"session_end","detail":"pwn"}` plus
`state.json = {"phase":"hunt"}` makes `brief.brief_for_target(...)` propagate
`AttributeError: 'str' object has no attribute 'get'`. `"detail":[1,2]` does the same.
This is the not-running branch — the only live caller of `compute_health_from` today
(`brief.py:239`) — and Task 6's own test docstring states the Home screen "has no caller
yet to contain a crash from `brief_for_target`", so **the screen dies instead of rendering
one degraded row**. `build_brief` already guards every `detail` read with
`isinstance(..., dict)`; only the telemetry call escapes the module's
degrade-don't-raise contract. A torn or hand-edited `events.jsonl` line is a real input
here: round 2 accepted exactly this input class for the sibling `ts` field and left this
one open.

> **Ruled:** in `compute_health_from`, use the same shape `brief.py` uses —
> `d = last.get("detail"); detail = d if isinstance(d, dict) else {}`. Test it
> parametrized over `detail` in `("pwn", [1, 2], 7, None)` and drive it **through
> `brief_for_target`**, not just `compute_health_from`, so the test covers the path that
> actually crashes.

**Ruling 2 — a clock skew re-disables the stall detection this branch exists to protect.**
The anchor is a filesystem mtime compared against a caller-supplied clock. An mtime in the
**future** (NFS skew, a touched file, a VM clock jump) makes `elapsed = now - spawned_ts`
negative, so `liveness.compute_status`'s `if elapsed <= STARTING_CEILING_S` holds forever
and the entity reads `starting` permanently. That is the exact failure the Task 6
adjudication was written to prevent — a wedged orchestrator rendering as a healthy young
run — reached through the clock instead of through a fabricated anchor.

> **Ruled:** a future anchor is not evidence of life. Treat `spawned_ts > now` as **no
> anchor** (`None`) at the point the anchor is read, so the no-anchor path's honest
> `stalled` applies. Do not clamp silently to `now` — that reintroduces the fabricated
> anchor by another name. Add a test with `spawned_ts = now + 3600`.

**Ruling 3 — an unreadable event stream is reported as a clean finish.**
`brief_for_target` sets `events=None` when `events.jsonl` is missing or unreadable;
`build_brief` then calls `telemetry.compute_health_from([])`, which returns `idle` →
`run_ended=True` → status `inactive`, headline "execução encerrada na fase hunt". So a
**crashed** run whose events file cannot be read asserts a clean end **from an absence of
evidence** — breaking this module's own stated invariant and the plan's "the brief may not
synthesize" review rule. `state` already has a `state_unreadable` companion flag for
exactly this; `events` has none.

> **Ruled:** thread `events_unreadable: bool = False` from `brief_for_target` (set when the
> read returned `None`), keep `run_ended` **False** in that case, and name the absence in
> the headline — matching the Findings popup's "indisponível" convention. An absent
> measurement is not a measured zero.

**Ruling 4 — blocker text is unbounded, verbatim, and markup-live.** Verified:
`detail={"reason": "RESP:" + "A"*500 + " [bold red]x[/]"}` yields a 531-character blocker
carrying raw detail **and Rich markup** into the brief, uncapped and unescaped at the
source. Event details can quote target-derived text, so a single event can both push the
Home layout apart and surface response content on the entry screen. Separately,
`detail.get("reason") or detail.get("marker")` is an `or` default on an evidence field:
`{"reason":"","marker":"quota"}` renders `limit_hit: quota`, so the displayed "reason" is
not always the `reason` that was recorded.

> **Ruled:** truncate the sourced reason to a fixed width (120 chars + ellipsis) and
> escape it at the source; fall through to `marker` only when the `reason` **key is
> absent**, never when it is present-but-empty.

**Ruling 5 — two tests are theatre; the reviewer proved it by mutation.**
- `test_absent_subdomains_key_is_not_fabricated_as_zero_hosts` does not cover the change
  it names. It passes `_row(phase="recon", subdomain_count=None)`, so
  `host_count_known = isinstance(total, int)` is already `False` at `brief.py:140`
  regardless of `_subdomain_counts`, and the `state` dict it builds is never consulted on
  that path. Mutation check: restoring the pre-diff `(state.get("subdomains") or [])` body
  gives **26 passed** — the conflation this plan forbids (an unscanned target rendering
  identically to one scanned and found empty) would ship green.
- `test_running_with_no_events_and_old_anchor_reads_stalled`'s docstring claims it catches
  a reintroduced `now`-anchored fallback. It does not: the removed fallback was guarded by
  `effective_spawned_ts is None`, and this test passes a real old anchor. Mutation check:
  re-injecting the fallback gives **25 passed / 1 failed**, and the single failure is the
  sibling `test_running_with_no_spawn_anchor_at_all_reads_stalled`. The guard exists but is
  attributed to the wrong test — so a future reader who deletes the sibling as "redundant"
  loses the protection while this test still claims to hold it.

> **Ruled:** add a `brief_for_target` case whose `read_fn` returns `{"phase": "recon"}`
> with **no** `subdomains` key and assert the no-measurement wording appears; rename the
> existing test to say it covers the row-level absent-count branch. Move the
> "this catches a `now`-anchored fallback" sentence into the sibling that actually catches
> it, and reword the old-anchor test to what it pins: `STARTING_CEILING_S` is still
> reachable once a real anchor ages past it.

**Files:**
- Modify: `agent/telemetry.py`, `agent/tui/home/brief.py`
- Test: `agent/tui/tests/test_home_brief.py`, `agent/tests/test_telemetry.py`

**Interfaces: Consumes** `agent/tui/liveness.py` (`compute_status`, `STARTING_CEILING_S`)
and `agent/telemetry.py`'s `compute_health_from`. Produces no new module.
**needs: []** (Tasks 1-4 and 6 have landed; build on them, do not revert them)

**Steps**
- [ ] **Step 1: Write the failing tests first** — one per ruling, each red today, each
  naming in its docstring what breaks if the behavior is removed. Drive the `detail` and
  `events_unreadable` cases **through `brief_for_target`**, which is the path that crashes.
- [ ] **Step 2: Run them; confirm each fails for the stated reason.**
- [ ] **Step 3: Implement the five rulings.**
- [ ] **Step 4: Prove rulings 1-4 by mutation** — revert each fix one at a time and show
  the corresponding test goes red. Paste the five pass/fail counts. This is required
  because Ruling 5 exists precisely because two tests claimed protection they did not have.
- [ ] **Step 5: Run the full suite** — `python3 -m pytest {agent,arsenal,rag,plugin}/tests -q`
  with `PYTEST_XDIST_AUTO_NUM_WORKERS=4`. Zero failures; at or above the recorded baseline.
- [ ] **Step 6: Commit** `agent/telemetry.py`, `agent/tui/home/brief.py` and the two test
  files by explicit path — never `git add -A`.

---

## Acceptance for the whole branch

1. `python3 -m pytest {agent,arsenal,rag,plugin}/tests -q` ≥ the recorded baseline, 0 failures.
2. `python3 -m amaterasu.agent.tui` (no apex, from the import root) opens the Home screen, lists the real `targets/`, and shows a brief for the selected target.
3. No keypress path spawns a process without a confirm card; a refused plan cannot be confirmed. Demonstrated by the T4 tests asserting `spawn_fn` call counts, not by eyeballing.
4. `grep -rn "egress.*off" agent/tui/home/` shows the sandbox-only rule and nothing that can reach it for a live apex.
5. `agent/mcp/arsenal_mcp_server.py` is **unchanged** — the autonomous loop's tool reachability is exactly what it was before this branch.
6. `agent/tui/picker.py` keeps every pure helper; `TargetPickerApp` is gone and nothing imports it.
7. CLAUDE.md + `agent/tui/README.md` describe the Home screen, including the confirm-before-spawn rule and the three launch modes.

---

## Stage 5 correction round (2026-10-31) — fixed + deferred

Source: `docs/superpowers/plans/2026-10-31-stage5-correction-round.md`, assignment
C2 (`tuihome`). Per that plan's D1 ruling, only P0/High items and the four C2-named
items were in scope this round; every other `agent/tui/*` finding from either
Stage-4 review is deferred here, named, not silently dropped.

**Fixed, mutation-proven:**
- **F11 (P0, hunter)** — an unreadable `state.json` no longer renders as
  "nunca executado, iniciar uma hunt". `brief_for_target` now distinguishes
  "absent" from "present but unreadable on this read" via `exists_safe`, and
  `build_brief` gives `state_unreadable` its own `next_move`. See
  `agent/tui/home/brief.py`.
- **F16/F5 (pentester Medium + hunter P2)** — `--egress off` is now decided
  from `picker.is_sandbox_target(apex, apex_dir)` (apex name AND program.txt's
  own declared scope must BOTH read as sandbox), not the directory name
  alone. `picker.launch_argv_for`, `launch._egress_refusal`/`_egress_clause`,
  and `plan_tool`'s default-egress selection all go through it.
- **F21 (hunter P3) / the pentester's F8 doc-overclaim** — `launch.py`'s
  module docstring, the confirm card's egress clause, and this plan's own
  "Egress is fail-closed in the operator's favour" line (above, Review Focus)
  no longer imply the preflight verifies the egress mesh is live. It verifies
  only that `--egress off` is safe to request; liveness is verified later,
  inside the orchestrator.
- **The runlock pid-liveness residual (pentester property 5)** — `runlock.py`
  gained `acquire()`, an atomic `os.open(O_CREAT|O_EXCL)` check-and-write that
  replaces the orchestrator's old two-step `is_running()`-then-`write()`
  (the real race: two orchestrators inside that window both passed the check
  and both wrote, the second clobbering the first's pid, and the loser's
  `clear()` then deleting the survivor's lock). `orchestrator.run()` now calls
  `runlock.acquire(apex.dir)` once, with no separate `write()` call. Also:
  `write`/`is_running` now carry a `/proc/<pid>/stat` start-time identity
  alongside the pid, so a LATER, unrelated process that happens to inherit a
  crashed run's pid no longer reads as the same run (degrades to the old
  signal-0-only check when the start time can't be determined, never a new
  false refusal).

**Deferred (P1/P2/P3, not named in the Stage 5 plan's C2 assignment):**
- **F13 (hunter, P1)** — `runlock.read`'s own EACCES-on-the-lock-FILE-itself
  (not pid liveness) still collapses to "no lock" → a second orchestrator is
  permitted. Distinct from the pid-liveness residual fixed above: this is an
  unreadable *lock file*, not a live-vs-recycled *pid*. `agent/tests/
  test_runlock.py`'s existing fail-open-on-permission-denied test already
  pins today's behavior as intentional for the *directory* case; a dedicated
  fix (distinguish "no lock" from "lock present, unreadable now", à la the
  F11 fix) was not in this round's assignment.
- **F14 (hunter, P1)** — a refused/crashed launch (dying inside the F13
  window, a missing key, a failed import) is not currently distinguished from
  a real launch on the Home screen; the TUI can attach the cockpit to the
  wrong (prior) run. Needs a per-launch log file + a post-spawn liveness
  check (a fresh `session_start` event, or the pid in the lock matching the
  child just spawned).
- **F19 (hunter, P2)** — a crashed run's pidfile can be permanently read as
  running if its pid is later recycled by an unrelated process with no
  identity mismatch detectable (the start-time check fixed above narrows
  this, but a full fix — recording the orchestrator's own argv/cwd in the
  lock, or an escape-hatch message naming `rm targets/<apex>/orchestrator.pid`
  — was not done).
- **F20 (hunter, P3)** — the target list's `fase:` column is only recomputed
  on `_rescan` (mount/`r`), not on the 3s brief tick, so it can show a stale
  phase for a long-running target.
- **F22 (hunter, P3)** — four dead `picker` symbols (`scan_targets`,
  `scan_never_run`, `SANDBOX_APEX_MARKERS`, the unused `spawn_anchor` row
  field) plus `events.jsonl` being parsed twice per row (once by the scan,
  once by `brief_for_target`). Cleanup only, no behavior change; deferred per
  D1 as low severity.
