# Request Corpus Pipeline Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use the `amaterasu-ship` skill (parallel sonnet implementers + four opus review lenses, max 2 fix loops per task). Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Produce a real per-host corpus of parameterized HTTP *requests* and feed it to the deterministic battery, under a cross-cutting rate ceiling, so coverage stops depending on what the LLM guesses.

**Architecture:** Four new standalone modules land first and in parallel (`corpus.py`, `pacer.py`, `param_patterns.py`, then `corpus_probe.py`), each pure or `send_fn`-injected. Only after they exist do two wiring tasks touch the shared files (`recon_dispatch.py`, then `orchestrator.py`). The corpus primitive is a **request record**, not a URL string, because battery templates already support `inject_at: param|path|header|body` and a GET-query-only corpus cannot reach JSON bodies, headers or path segments.

**Tech Stack:** Python 3, pytest (+xdist), existing `amaterasu.agent` package, the arsenal runner for external tools (`gau`, `katana`, `waybackurls`, `ffuf`, `arjun`).

**Spec:** `docs/superpowers/specs/2026-10-23-deterministic-funnel-and-phase-control-design.md` (§1 steps 2–5, §9; Goals 1 and 8; the anti-goals)

**Predecessor:** `docs/superpowers/plans/2026-10-23-slice0-battery-preconditions.md` (landed on `feat/slice0-battery-preconditions`: scenario identity, per-host budget + `stats`, judgeability gate, reflection scoring, battery `refresh`, escalation leads, `probe_many`, battery telemetry). **This plan assumes that branch is in its base.**

## Global Constraints

- Tests run from INSIDE the repo: `python3 -m pytest agent/battery/tests agent/tests -q` — `conftest.py` roots imports, no `PYTHONPATH` prefix. The checkout dir must be named `amaterasu`.
- Every module is imported as `amaterasu.<sub>`; the repo dir itself is the package.
- Deterministic code only. No LLM call is added anywhere in this plan.
- All external deps injectable (`send_fn`, `runner_fn`, `scope_gate`, `clock`) so `--mock` works. **No test performs real network I/O or real sleeping.**
- No change to `agent/scope_gate.py`, the egress layer, ROE prefixing, or the post-PoC scope audit. Every new request routes through the existing scope gate and egress.
- The 7-Question Gate keeps sole ownership of promotion. Nothing here writes `confirmed`.
- Follow each file's existing comment density and naming.
- Baseline to beat: the predecessor branch's `2551 passed, 1 skipped`. No task may reduce it.
- **Existing code this plan must NOT duplicate:** `agent/recon_dispatch.py` already runs `waybackurls` (`CONTENT_DISCOVERY_TOOLS`) and `arjun` (`PARAM_DISCOVERY_TOOLS`, `_run_param_discovery`, `_parse_arjun_params`, caps `PARAM_DISCOVERY_ENDPOINT_CAP=20` / `PARAM_DISCOVERY_HOST_CAP=25`); `agent/js_api_miner.py` mines JS bundles; `agent/endpoint_matrix.py` has `url_to_endpoint`; `agent/crawl.py` and `agent/replay.py` capture full requests. Extend and consume these, do not rebuild them.

## Review Focus

Five conditions the spec implies that no happy path exercises; each has a test pinned to the task that owns it.

1. **An archive corpus that is mostly dead** — the liveness pass must mark dead URLs without letting them reach an oracle, and must not spend a probe per duplicate (Task 4).
2. **A param name no pattern recognizes** — bucketing must rank, never filter; an unbucketed request must still reach the budget via the sampled tail (Task 3).
3. **A request that is not a GET with a query string** — a JSON body field, a path segment and a header must each survive into the corpus and arrive at the battery with the right `inject_at` (Tasks 1 and 7).
4. **A host that answers slowly or not at all** — the pacer must bound total in-flight volume per host and per apex without deadlocking, and a dead host must not consume the whole budget (Task 2).
5. **A corpus larger than any budget** — the pipeline must report what it dropped at every stage; a stage that truncates silently is indistinguishable from a stage that found nothing (Task 8).

---

## Wave plan (for `amaterasu-ship`)

Two tasks share a wave only if their write-sets are disjoint **and** neither imports a module the other creates.

| Wave | Tasks | Why parallel |
|---|---|---|
| 1 | T1, T2, T3 | three new modules, no shared file, no cross-import |
| 2 | T4, T5 | T4 imports T1+T2; T5 imports T1+T3; different new files |
| 3 | T6 | sole writer of `recon_dispatch.py` |
| 4 | T7, T8 | both write `orchestrator.py` → **must run sequentially**, T7 then T8 |

---

### Task 1: The request record and the corpus

**Files:**
- Create: `agent/corpus.py`
- Test: `agent/tests/test_corpus.py`

**Interfaces:**
- Produces: `@dataclass RequestRecord` with fields `method: str`, `url: str`, `path_params: dict`, `query_params: dict`, `headers: dict`, `content_type: str | None`, `body_shape: dict | None`, `auth_level: str` (`"anon" | "authed"`), `source: str`, `last_seen: str | None`. Plus `record_key(r: RequestRecord) -> tuple`, `from_url(url: str, *, method: str = "GET", source: str) -> RequestRecord`, `from_capture(cap: dict, *, source: str) -> RequestRecord`, `merge(records: Iterable[RequestRecord]) -> list[RequestRecord]`, and `injection_points(r: RequestRecord) -> list[tuple[str, str]]` returning `(inject_at, name)` pairs where `inject_at` is one of `param|path|header|body` — the same vocabulary `agent/battery/schema.py`'s `Send` already uses.

- [ ] **Step 1: Write the failing tests**

```python
def test_from_url_splits_query_params():
    r = from_url("https://h/a?id=1&q=x", source="gau")
    assert r.method == "GET" and r.query_params == {"id": "1", "q": "x"}

def test_from_capture_keeps_body_and_content_type():
    r = from_capture({"method": "POST", "url": "https://h/api",
                      "headers": {"Content-Type": "application/json"},
                      "body": '{"uid": 7, "role": "user"}'}, source="crawl")
    assert r.content_type == "application/json"
    assert set(r.body_shape) == {"uid", "role"}        # shape, not values

def test_injection_points_cover_all_four_locations():
    r = from_capture({"method": "POST", "url": "https://h/u/42/edit?draft=1",
                      "headers": {"Content-Type": "application/json", "X-Tenant": "acme"},
                      "body": '{"uid": 7}'}, source="crawl")
    locs = {loc for loc, _ in injection_points(r)}
    assert locs == {"param", "path", "header", "body"}

def test_merge_dedups_by_shape_not_by_value():
    a = from_url("https://h/a?id=1", source="gau")
    b = from_url("https://h/a?id=999", source="katana")
    assert len(merge([a, b])) == 1                      # same endpoint+param shape

def test_merge_keeps_distinct_methods_and_auth_levels():
    g = from_url("https://h/a", source="gau")
    p = from_capture({"method": "POST", "url": "https://h/a"}, source="crawl")
    assert len(merge([g, p])) == 2
```

- [ ] **Step 2: Run them and confirm they fail** — `python3 -m pytest agent/tests/test_corpus.py -v`; expected: import error / names undefined.
- [ ] **Step 3: Implement `agent/corpus.py`.** `body_shape` records the *keys/types* of a JSON body, never the values — a corpus is a map of injection surface, not a store of captured user data. `record_key` keys on `(method, path-with-numeric-segments-normalized, sorted query param NAMES, content_type, sorted body_shape keys, auth_level)` so two hits on one endpoint with different values collapse. Path segments that look like ids normalize to a placeholder and become `path_params`.
- [ ] **Step 4: Run tests — PASS.**
- [ ] **Step 5: Commit** (`agent/corpus.py`, `agent/tests/test_corpus.py`).

---

### Task 2: The cross-cutting rate ceiling

Spec §9: there is no shared pacer today — `send_fn`, `arsenal/runner.py` and nuclei's own `-rl` pace independently, while this plan multiplies request volume. The ban anti-goal requires one.

**Files:**
- Create: `agent/pacer.py`
- Modify: `agent/config.py` (add the two defaults next to the other budget constants)
- Test: `agent/tests/test_pacer.py`

**Interfaces:**
- Produces: `class Pacer` with `__init__(self, *, per_host_rps: float, per_apex_rps: float, clock=time.monotonic, sleep_fn=time.sleep)`, `acquire(self, host: str) -> float` (returns seconds waited, 0.0 when immediate), `wrap(self, send_fn)` returning a `send_fn` of the same signature that paces by destination host, and `stats(self) -> dict` with `{"acquired": int, "total_wait_s": float, "per_host": {host: int}}`. `RATE_PER_HOST_RPS: float = 2.0` and `RATE_PER_APEX_RPS: float = 8.0` in `agent/config.py`.
- `clock` and `sleep_fn` are injected so **no test sleeps for real**.

- [ ] **Step 1: Write the failing tests**

```python
def test_acquire_is_immediate_under_the_limit():
    p = Pacer(per_host_rps=2.0, per_apex_rps=8.0, clock=fake.now, sleep_fn=fake.sleep)
    assert p.acquire("h") == 0.0

def test_second_immediate_request_to_same_host_waits():
    p = Pacer(per_host_rps=2.0, per_apex_rps=8.0, clock=fake.now, sleep_fn=fake.sleep)
    p.acquire("h"); assert p.acquire("h") > 0.0

def test_other_host_not_blocked_by_a_saturated_host():
    p = Pacer(per_host_rps=1.0, per_apex_rps=8.0, clock=fake.now, sleep_fn=fake.sleep)
    p.acquire("a"); p.acquire("a")
    assert p.acquire("b") == 0.0

def test_apex_ceiling_bounds_the_sum_across_hosts():
    p = Pacer(per_host_rps=99.0, per_apex_rps=2.0, clock=fake.now, sleep_fn=fake.sleep)
    p.acquire("a"); p.acquire("b")
    assert p.acquire("c") > 0.0

def test_wrap_paces_by_destination_and_passes_the_response_through():
    # wrapped send_fn returns exactly what the inner send_fn returned
    ...

def test_a_dead_host_does_not_stall_other_hosts():
    # inner send_fn raises/times out for host "dead"; "live" still acquires immediately
    ...
```

`fake` is a local deterministic clock/sleep pair: `sleep(n)` advances `now` by `n`. Write it in the test file.

- [ ] **Step 2: Run them and confirm they fail.**
- [ ] **Step 3: Implement `agent/pacer.py`** as a monotonic token bucket per host plus one for the apex, both consulted per `acquire`. A wait is computed and handed to `sleep_fn` — never a busy loop. `wrap` must not swallow the inner `send_fn`'s exceptions.
- [ ] **Step 4: Run tests — PASS.**
- [ ] **Step 5: Commit.**

---

### Task 3: Class bucketing — priority ordering, never a filter

**Files:**
- Create: `agent/param_patterns.py`, `agent/data/param_patterns.yaml` (tracked)
- Create: `tools/vendor_gf_patterns.py`
- Test: `agent/tests/test_param_patterns.py`

**Interfaces:**
- Produces: `load_patterns(path: Path | None = None) -> dict[str, list[str]]` (class → param-name patterns), `classify(param: str, *, url: str = "") -> list[str]` (ordered, best first; `[]` when nothing matches), `rank_key(param: str, *, url: str = "") -> tuple` for sorting, and `BUCKETS: tuple[str, ...] = ("xss", "sqli", "ssrf", "lfi", "open-redirect", "rce", "idor")`.
- Vuln-class strings must normalize through the existing `agent/vuln_catalog.py:normalize_vuln_class`.

Spec §1.5 is binding: GF patterns are a **priority ordering with a sampled tail, never a filter** — on a mature target the unusual param is the interesting one.

- [ ] **Step 1: Write the failing tests**

```python
def test_known_param_names_bucket_to_their_class():
    assert "open-redirect" in classify("redirect_uri")
    assert "ssrf" in classify("url")
    assert "lfi" in classify("file")
    assert "idor" in classify("user_id")

def test_unknown_param_returns_no_bucket_but_is_not_rejected():
    assert classify("zq7") == []          # unbucketed, NOT filtered out

def test_rank_key_orders_known_above_unknown_deterministically():
    ks = sorted(["zq7", "redirect_uri", "id"], key=lambda p: rank_key(p))
    assert ks[0] == "redirect_uri" and ks[-1] == "zq7"

def test_patterns_load_from_the_tracked_yaml_not_a_vendored_corpus():
    pats = load_patterns()
    assert set(pats) <= set(BUCKETS) and all(pats.values())
```

- [ ] **Step 2: Run them and confirm they fail.**
- [ ] **Step 3: Write `agent/data/param_patterns.yaml`** — the repo-native translation of the GF-pattern set, one list of param-name patterns per bucket in `BUCKETS`. It is **tracked in git** so tests never depend on a gitignored corpus. `tools/vendor_gf_patterns.py` regenerates/refreshes it from a local clone of the upstream pattern repo into `dependencies/audit-sources/` (gitignored); the script reads that clone as untrusted data, parses it, and writes the YAML — it never executes anything from it.
- [ ] **Step 4: Implement `agent/param_patterns.py`.** `rank_key` returns a total, deterministic order (bucket tier, then match specificity, then the param name) so two runs rank identically.
- [ ] **Step 5: Run tests — PASS.**
- [ ] **Step 6: Commit.**

---

### Task 4: Liveness + param-removed baseline pass

Archive-sourced URLs are mostly dead, and their error pages echo the injected param — the predecessor branch's oracle gate catches that at judging time, but probing dead URLs wastes the whole budget. This pass marks them *before* bucketing.

**Files:**
- Create: `agent/corpus_probe.py`
- Test: `agent/tests/test_corpus_probe.py`

**Interfaces:**
- Consumes: `RequestRecord`, `record_key`, `merge` (Task 1); `Pacer` (Task 2).
- Produces: `probe_corpus(records, *, send_fn, scope_gate, pacer=None, cap=None) -> list[dict]`, each row `{"record": RequestRecord, "live": bool, "status": int | None, "len": int | None, "baseline_status": int | None, "baseline_len": int | None, "param_echo": bool, "refused": str | None}`. Plus `is_probe_worthy(r: RequestRecord) -> bool` and the module-level default `PROBE_CAP_PER_HOST: int = 300` **in `agent/corpus_probe.py` itself** (not `config.py` — a sibling task owns that file this wave; the later wiring task may re-export it).
- `param_echo` is True when the response reflects a param *name or value* that the baseline (same request with the param removed) does not — the cheap pre-signal the bucketer ranks on.

- [ ] **Step 1: Write the failing tests**

```python
def test_dead_url_is_marked_not_live_and_sends_no_second_probe():
    rows = probe_corpus([rec_404], send_fn=recorder, scope_gate=allow, pacer=None)
    assert rows[0]["live"] is False and recorder.sent == ["https://h/dead"]

def test_live_url_gets_a_param_removed_baseline():
    rows = probe_corpus([rec_with_param], send_fn=recorder, scope_gate=allow)
    assert rows[0]["baseline_status"] is not None
    assert "id=" not in recorder.sent[-1]              # baseline drops the param

def test_param_echo_is_false_when_the_baseline_echoes_too():
    # an error page that echoes the param with AND without it set -> not a signal
    assert rows[0]["param_echo"] is False

def test_out_of_scope_record_is_refused_and_never_sent():
    rows = probe_corpus([rec_evil], send_fn=recorder, scope_gate=only_h)
    assert "scope" in rows[0]["refused"] and recorder.sent == []

def test_duplicate_records_are_probed_once():
    rows = probe_corpus([rec_a, rec_a_same_shape], send_fn=recorder, scope_gate=allow)
    assert len(recorder.sent) <= 2                      # one probe + one baseline

def test_every_send_goes_through_the_pacer_when_one_is_given():
    probe_corpus([rec_a], send_fn=recorder, scope_gate=allow, pacer=spy_pacer)
    assert spy_pacer.acquired >= 1
```

- [ ] **Step 2: Run them and confirm they fail.**
- [ ] **Step 3: Implement `agent/corpus_probe.py`.** Fail-closed on scope for every record (an unparseable URL is refused, never sent), dedup by `record_key` before probing, truncate at the per-host cap, and route every send through the pacer when one is supplied. A refused or failed record yields a row — it never raises and never aborts the batch.
- [ ] **Step 4: Run tests — PASS.**
- [ ] **Step 5: Commit.**

---

### Task 5: Assemble the ranked corpus

**Files:**
- Create: `agent/corpus_rank.py`
- Test: `agent/tests/test_corpus_rank.py`

**Interfaces:**
- Consumes: `RequestRecord`, `injection_points` (Task 1); `classify`, `rank_key`, `BUCKETS` (Task 3); the probe rows (Task 4's shape).
- Produces: `rank_corpus(rows, *, budget, tail_fraction=0.15) -> list[dict]`, each item `{"record": RequestRecord, "inject_at": str, "param": str, "vuln_class": str, "tier": int, "why": str}`; and the module-level default `CORPUS_BUDGET_PER_HOST: int = 1200` **in `agent/corpus_rank.py` itself** (not `config.py` — a sibling task owns that file this wave; the later wiring task may re-export it).

- [ ] **Step 1: Write the failing tests**

```python
def test_live_param_echo_outranks_a_live_plain_endpoint():
    out = rank_corpus([row_echo, row_plain], budget=10)
    assert out[0]["record"] is row_echo["record"]

def test_dead_rows_are_dropped_entirely():
    assert rank_corpus([row_dead], budget=10) == []

def test_unbucketed_params_keep_a_share_of_the_budget():
    # 100 bucketed + 100 unbucketed, budget 20, tail_fraction 0.15 -> >=3 unbucketed
    out = rank_corpus(rows, budget=20, tail_fraction=0.15)
    assert sum(1 for i in out if i["vuln_class"] == "generic") >= 3

def test_one_endpoint_cannot_consume_the_whole_budget():
    out = rank_corpus(rows_one_url_many_params, budget=10)
    assert len({i["record"].url for i in out}) > 1 or len(out) <= 10

def test_ranking_is_deterministic_across_runs():
    assert rank_corpus(rows, budget=50) == rank_corpus(rows, budget=50)

def test_body_and_header_injection_points_survive_ranking():
    locs = {i["inject_at"] for i in rank_corpus([row_json_post], budget=50)}
    assert "body" in locs
```

- [ ] **Step 2: Run them and confirm they fail.**
- [ ] **Step 3: Implement `agent/corpus_rank.py`.** Expand each live row into `(inject_at, param)` items, assign a bucket via `classify` (`"generic"` when unbucketed), order by `(tier, param_echo, rank_key, stable tiebreak)`, reserve `tail_fraction` of the budget for `generic` items (that reservation is what satisfies spec §1.5's "sampled, never dropped wholesale"), and round-robin by url before truncation.
- [ ] **Step 4: Run tests — PASS.**
- [ ] **Step 5: Commit.**

---

### Task 6: Harvest the three sources into one artifact

**Files:**
- Modify: `agent/recon_dispatch.py` (add the harvest stage next to the existing content/param-discovery stages)
- Modify: `agent/config.py` (harvest tool list + per-host page cap)
- Test: `agent/tests/test_recon_harvest.py`

**Interfaces:**
- Consumes: `RequestRecord`, `from_url`, `from_capture`, `merge` (Task 1).
- Produces: `harvest_requests(hosts, *, apex_dir, gate, runner_fn, capture_rows=None) -> list[RequestRecord]`, and `HARVEST_TOOLS = frozenset({"gau", "katana", "waybackurls"})` + `FFUF_PAGE_CAP: int = 25` in `agent/config.py`.
- **Reuse, do not rebuild:** `waybackurls` already runs via `CONTENT_DISCOVERY_TOOLS`; `arjun` already runs via `_run_param_discovery`/`_parse_arjun_params`; `agent/js_api_miner.py` already mines JS. This task adds `gau`/`katana` alongside them, pulls in crawl/replay captures via `capture_rows`, and merges everything into one deduped list of `RequestRecord`.

- [ ] **Step 1: Write the failing tests**

```python
def test_merges_all_three_sources_and_dedups():
    out = harvest_requests(["h"], apex_dir=tmp, gate=allow, runner_fn=fake_runner,
                           capture_rows=[json_post_capture])
    assert {r.source for r in out} >= {"gau", "katana", "crawl"}

def test_archive_source_contributes_paths_absent_from_the_live_crawl():
    assert any(r.url.endswith("/legacy/admin") for r in out)   # only wayback had it

def test_capture_rows_bring_method_body_and_auth_level():
    rec = next(r for r in out if r.method == "POST")
    assert rec.content_type == "application/json" and rec.auth_level == "authed"

def test_out_of_scope_tool_output_is_dropped():
    assert all("evil.com" not in r.url for r in out)

def test_a_failing_tool_degrades_without_losing_the_others():
    # fake_runner raises for katana -> gau + wayback results still returned
    assert out and all(r.source != "katana" for r in out)
```

- [ ] **Step 2: Run them and confirm they fail.**
- [ ] **Step 3: Implement `harvest_requests`** following this file's existing stage shape (`gate`, `runner_fn`, per-host caps, the established parse-stdout helpers). Every URL passes the scope gate before entering the corpus. A tool that fails or returns nothing is logged and skipped — never fatal. `ffuf` per-page discovery is bounded by `FFUF_PAGE_CAP` and runs only on paths the harvest already found.
- [ ] **Step 4: Run tests — PASS, plus the wider suite.**
- [ ] **Step 5: Commit.**

---

### Task 7: The battery consumes the corpus

**Files:**
- Modify: `agent/orchestrator.py` (`_battery_endpoints`, `_run_battery`)
- Test: `agent/tests/test_battery_corpus_wiring.py`

**Interfaces:**
- Consumes: everything above — `harvest_requests` (T6), `probe_corpus` (T4), `rank_corpus` (T5), `Pacer` (T2).
- Produces: `_corpus_endpoints(sd, base_url, *, corpus_items) -> list[dict]`; `_battery_endpoints` keeps its current signature and behavior as the fallback when no corpus exists.
- Today `_battery_endpoints` reads `sd.state["surface"]` and calls `endpoint_matrix.url_to_endpoint`. The corpus path must produce endpoint dicts carrying the `inject_at`/`param` the battery templates need, so `assemble()`'s `scenario_key` (which already keys on `url`, `param`, `inject_at`) separates them.

- [ ] **Step 1: Write the failing tests**

```python
def test_corpus_items_become_distinct_battery_scenarios():
    # two corpus items on the same url, different params -> 2 scenarios, not 1
    assert len({(s.url, s.param) for s in scenarios}) == 2

def test_a_body_injection_item_reaches_the_battery_as_inject_at_body():
    assert any(s.inject_at == "body" for s in scenarios)

def test_no_corpus_falls_back_to_the_existing_surface_path():
    # empty corpus -> _battery_endpoints behavior unchanged, root fallback intact
    assert eps == [{"method": "GET", "path": "/", "params": [], "url": base_url}]

def test_corpus_scenarios_respect_the_existing_per_host_budget():
    assert len(scenarios) <= config.BATTERY_SCENARIO_BUDGET

def test_every_battery_send_is_paced():
    assert spy_pacer.acquired >= len(scenarios)
```

- [ ] **Step 2: Run them and confirm they fail.**
- [ ] **Step 3: Implement the corpus path.** Thread the pacer into the battery's `send_fn` (the same `send_fn` seam `probe_corpus` uses). Do NOT raise `BATTERY_SCENARIO_BUDGET` or the executor's `max_scenarios` — those bounds are the current pacing floor and this plan's pacer is what will eventually justify changing them, in a later slice with evidence.
- [ ] **Step 4: Run tests — PASS, plus the wider suite.**
- [ ] **Step 5: Commit.**

---

### Task 8: Per-stage corpus telemetry

Spec Acceptance: a reader of `events.jsonl` must be able to tell what each stage produced and what it dropped, without parsing prose. A stage that truncates silently is indistinguishable from one that found nothing.

**Files:**
- Modify: `agent/orchestrator.py` (the recon/battery emission sites)
- Modify: `agent/cost_report.py` (extend the existing battery line — additive only)
- Test: `agent/tests/test_corpus_telemetry.py`

**Interfaces:**
- Consumes: the `stats()`/row shapes from Tasks 2, 4, 5, 6.
- Produces: a `corpus` subsystem event carrying `harvested`, `by_source` (per-tool counts), `deduped`, `probed`, `live`, `dead`, `param_echo`, `ranked`, `by_bucket`, `generic_tail`, `dropped_over_budget`, `probe_refused`, and `paced_waits_s`.
- Every count must trace to the function that produced it; nothing recomputed or estimated.

- [ ] **Step 1: Write the failing tests**

```python
def test_corpus_event_carries_every_stage_count():
    assert {"harvested", "by_source", "deduped", "probed", "live", "dead",
            "ranked", "by_bucket", "generic_tail", "dropped_over_budget"} <= set(ev)

def test_counts_are_nonzero_and_internally_consistent():
    assert ev["harvested"] >= ev["deduped"] >= ev["probed"] >= ev["live"] > 0
    assert ev["ranked"] > 0 and sum(ev["by_bucket"].values()) + ev["generic_tail"] >= ev["ranked"]

def test_a_tool_that_contributed_nothing_is_visible_as_zero_not_absent():
    assert ev["by_source"]["katana"] == 0        # ran, found nothing != never ran

def test_dropped_over_budget_is_reported_when_the_corpus_exceeds_the_budget():
    assert ev["dropped_over_budget"] > 0

def test_pacer_wait_time_is_reported():
    assert ev["paced_waits_s"] >= 0.0
```

- [ ] **Step 2: Run them and confirm they fail.**
- [ ] **Step 3: Emit the counters** through the existing `elog.emit`/`elog.subsystem` API (no new telemetry system), and add the corpus line to `cost_report.py`'s existing output additively.
- [ ] **Step 4: Run tests — PASS, plus the full suite** `python3 -m pytest agent/battery/tests agent/tests arsenal/tests rag/tests plugin/tests -q`.
- [ ] **Step 5: Verify offline end to end** — `python3 -m amaterasu.agent.battery <host> --scope <scratch dir> --mock` from the PARENT dir; confirm the corpus counters appear.
- [ ] **Step 6: Commit.**

---

### Task 9: Close the Task 8 telemetry adjudication (controller ruling, 2026-10-24)

**Why this task exists.** Task 8 ran its two permitted fix loops (10 blocking findings
on pass 1, 9 on pass 2) and converged to two that survived. Both are real: the
controller re-read the source and confirmed each independently. The two-loop cap is
spent, so these are ruled in here, as a scoped task with a fresh review budget, rather
than as an unsanctioned third loop.

Telemetry that lies is worse than no telemetry: it is the thing this project
diagnoses runs from, and both survivors make the corpus event misdescribe the run —
the standing "does every emitted name and number describe what actually happened?"
check.

**Ruling 1 — the dead-corpus alarm fires on the normal case.**
`agent/orchestrator.py:2423` reads
`if error is None and reason != "no_hosts" and detail.get("ranked", 0) == 0:`.
Excluding only `no_hosts` means a clean-but-empty harvest — `reason == "no_records"` —
gets stamped `detail.error`. That is **every `--mock` run** (CLAUDE.md sanctions
`--mock` as the pipeline-wiring gate), and any real target for which `gau`/`waybackurls`
hold no archive history, including a localhost Juice Shop Tier-B run. Consequence,
verified live by the reviewer: `eval/health_report.py:266`'s `grade()` escalates on any
`detail.error`, so `corpus` reads **ERROR** and `eval/run_eval.py:153` prints
`SUBSYSTEM ALARM: corpus produced no output despite having input` as the *normal*
state. A genuine corpus break then looks identical to the expected offline outcome —
the exact confusion `health_report.py`'s own docstring exists to prevent, and an alarm
that fires on every run trains the operator to ignore the one that matters.

> **Ruled:** stamp `error` only for the stage's **own** defect, never for an empty
> input. The condition becomes `harvest_stats["dispatch_failed"] > 0` **or**
> (`harvested > 0 and ranked == 0`). A clean-but-empty harvest stays `FIRED` with
> `reason=no_records` visible in the summary line — honest, and not an alarm. Both of
> Task 8's existing tests still hold: `test_no_records_with_dispatch_failed_stamps_an_error_for_health_report`
> drives a raising runner (`dispatch_failed > 0`) and
> `test_no_hosts_does_not_stamp_an_error` is untouched.

**Ruling 2 — the ranking counters are assigned outside the loop they count.**
`ranked`/`by_bucket`/`generic_tail`/`dropped_over_budget` are written into `detail` at
`agent/orchestrator.py:2397-2401`, i.e. **after** `for host, host_rows in
by_host.items()` closes. A raise from `rank_corpus` on any host after the first
propagates to the outer `except` at :2402, which deliberately preserves `out` — so the
battery really does consume host 1's ranked corpus — while `detail["ranked"]` was never
assigned and the emitted event reads `ranked=0, by_bucket={}, generic_tail=0,
dropped_over_budget=0`. Reviewer repro (two subdomains, `rank_corpus` monkeypatched to
raise on its 2nd call): `_build_corpus_items_by_host` returned `{'example.com': 1}`
while the event said `ranked=0`. That is precisely the spec acceptance this task exists
to satisfy — "a stage that truncates silently is indistinguishable from one that found
nothing" — inverted. Note the irony to avoid repeating it: round-2 isolated the
telemetry-only `dropped_over_budget` computation in its own `try/except` so a bug there
"can never discard the `out[host]` ranked corpus", yet left the counters' *assignment*
outside the loop.

> **Ruled:** accumulate into `detail` **inside** the loop, immediately after each
> `out[host] = ranked`, so the event always describes the hosts actually ranked. Where
> a host's contribution is genuinely unknown because its own sub-computation faulted,
> report `"unknown"` — the convention `dropped_over_budget` already uses — never a hard
> `0`, which reads as a measured zero.

**Also folded in (minors whose effect contradicts this task's own contract):**
- `rank_corpus` must report its own expansion counts through a `stats: dict | None`
  out-parameter (the shape `recon_dispatch.harvest_requests(stats=...)` and
  `corpus.merge(stats=...)` already use), carrying `candidates`, `selected`,
  `dropped_over_budget`, `by_bucket`, `generic_tail`. The orchestrator currently
  re-derives the drop count by re-running `corpus.injection_points` over the live rows
  (`:2393`, `candidate_points - len(ranked)`), duplicating `corpus_rank._expand`'s
  selection logic across two modules. The two agree today but are not pinned together:
  if `_expand` later adds a per-record cap or dedups `(inject_at, param)` pairs,
  `dropped_over_budget` silently starts counting items that were never candidates, and
  Task 8's test only asserts `> 0` so nothing goes red. This also violates this task's
  stated interface rule verbatim: *"every count must trace to the function that
  produced it; nothing recomputed or estimated."*
- The `rs.elog.emit(...)` at `:2295` sits **inside** the fail-open `try` whose
  `except Exception` at `:2313` returns `{}`. So a telemetry failure discards a fully
  built, already-paid-for harvest→probe→rank corpus and silently degrades the battery
  to the surface-only fallback — inverting the function's own promise ("a corpus bug
  must never sink the battery phase") into "a telemetry bug sinks the corpus". Compute
  and return `out` outside the emit, or wrap the emit in its own
  `try/except Exception: pass`.
- `paced_waits_s` is emitted with no numeric coercion while `cost_report._format`
  applies `:.2f` to it, so a non-numeric value from an injected pacer kills the whole
  run's cost report. Coerce at the emit site.
- `agent/cost_report.py:164-170` keeps only the **last** `corpus` event (overwrite, not
  aggregate) and formats every field with `.get(field, 0)`. A second battery pass hides
  the first (verified: events with `harvested` 500 then 2 printed only the 2, hiding 40
  drops), and an absent counter prints as `0` — identical to a stage that genuinely
  produced nothing, the very ambiguity this task removes. Accumulate across corpus
  events (sum scalars, union the per-source/per-bucket dicts) and render a **missing**
  counter as `?`, not `0`. Surface `by_source`/`by_bucket` in the formatted line too —
  the "ran but found nothing" per-tool signal currently exists only in raw
  `events.jsonl`.

**Files:**
- Modify: `agent/orchestrator.py`, `agent/corpus_rank.py`, `agent/cost_report.py`
- Test: `agent/tests/test_corpus_telemetry.py`

**Interfaces: Consumes** `corpus_rank.rank_corpus`, `corpus.injection_points`,
`recon_dispatch.harvest_requests`'s `stats` contract. **needs: []** (Tasks 1-8 landed)

**Steps**
- [ ] **Step 1: Write the failing tests first.** One per ruling, each red today:
  - a clean-but-empty harvest (`reason=no_records`, `dispatch_failed == 0`) emits the
    corpus event with **no** `detail.error`, and `eval/health_report.py`'s `grade()`
    does not read ERROR for it. Assert through `grade()`, not by eyeballing the dict.
  - `harvested > 0 and ranked == 0` **does** stamp `error`; `dispatch_failed > 0` does
    too. Name in each docstring what breaks if the branch is removed.
  - `rank_corpus` raising on the **second** host leaves the emitted `ranked` equal to
    the number of items actually present in the returned `out`, and marks the faulted
    host's `dropped_over_budget` contribution `"unknown"` rather than `0`.
  - `rank_corpus(stats=...)` populates the five counters, and the orchestrator reads
    them instead of re-expanding — assert the orchestrator no longer calls
    `corpus.injection_points` for this purpose (monkeypatch it to raise; the drop count
    must still be right).
  - a raising `elog.emit` still returns the ranked corpus (the battery is not degraded).
  - two `corpus` events in one run are aggregated by `cost_report`, and a detail dict
    missing a counter renders it as `?`.
- [ ] **Step 2: Run them; confirm each fails for the stated reason.**
- [ ] **Step 3: Implement the two rulings, then the four folded minors.**
- [ ] **Step 4: Run the tests, then the full suite** —
  `python3 -m pytest agent/battery/tests agent/tests arsenal/tests rag/tests plugin/tests -q`
  (the branch stood at 3835 collected / 0 relevant failures before this task; do not
  reduce it).
- [ ] **Step 5: Prove it offline end to end** — from the PARENT dir,
  `python3 -m amaterasu.agent.orchestrator example.com --scope <scratch dir> --phases recon,fingerprint,battery --mock`,
  then show that the corpus event carries **no** `error`, and that
  `eval/health_report.py` grades `corpus` as something other than ERROR. Paste both
  lines in the report. This is the exact invocation that was broken.
- [ ] **Step 6: Commit** by explicit path — never `git add -A`.

---

### Task 10: Fix the alarm's fidelity (controller ruling; amends Ruling 1)

**Why this task exists.** Task 9 spent both fix loops (12 blocking on pass 1, 4 on
pass 2) and left four, all verified live by the reviewers and re-read by the controller.
**One of them is the controller's own error**, stated plainly below. Task 9's scope also
sprawled — 61 minor findings — so this task is deliberately narrow: the four blocking
findings plus the one minor that was raised independently by every lens because leaving
it means the fix only half-lands. Everything else goes to Task 11. Do not widen this.

**Amendment to Ruling 1 — the controller narrowed the alarm until it went blind.**
Ruling 1 replaced the over-broad "any empty harvest is an error" with
`dispatch_failed > 0 or (harvested > 0 and ranked == 0)`. That was wrong about
`dispatch_failed`: `recon_dispatch.harvest_requests` counts a call as `dispatch_failed`
**only when the wave yields `None`** (the call raised or overran). But `arsenal`'s
`run_tool` *returns* a `ToolResult` — `exit_code` 125/126, `ran=False`, empty stdout —
for a **down container, a missing or PATH-shadowed binary, an egress refusal, or a
runner-side scope reject**. Every one of those is a documented, recurring state in this
repo. Verified live: a `runner_fn` returning `ToolResult(exit_code=126, ran=False,
stdout="")` for every `gau`/`katana`/`waybackurls` call emits
`{harvested: 0, dispatch_failed: 0, gate_denied: 0, reason: "no_records"}` with **no
`error`**, and `eval/health_report.grade()` returns `FIRED` — healthy.

The consequence is the one that matters for the hunt: with the whole archive corpus
absent, the battery's seed templates (SSRF, open-redirect, CORS, host-header, param-echo
XSS) run only against the thin mined/LLM surface for every host. A parameterised archive
endpoint like `/share?next=https://…` or `/img?url=…` is never probed, and the operator
reads a green corpus row and concludes the target has no such surface. So Ruling 1
removed the alarm for the one variant where it was **diagnostic** and kept it for the
variant where it was **noise** — the inverse of its intent.

> **Ruled:** in `harvest_requests`, count a returned-but-not-real run — `getattr(res,
> "ran", True) is False or getattr(res, "exit_code", 0) != 0` — into a new `stats` key
> `dispatch_refused`, and OR it into the orchestrator's error condition alongside
> `dispatch_failed`. Render it in the corpus summary. Also correct `by_source`'s
> docstring: its claim that zero means "ran and found nothing" is untrue today, because
> zero equally means never ran — say so, or distinguish the two.

**Ruling 6 — remove the `gate_denied > 0` error clause; it inverts its own control.**
This clause was **not** in Ruling 1; the Task 9 implementer added it unasked, and it
fails in both directions. Verified live with a *real* `ScopeGate(["example.com",
"*.example.com"])` driving `_phase_battery`, with each archive tool's stdout being three
ordinary third-party URLs (`cdn.jsdelivr.net`, `www.google-analytics.com`,
`fonts.googleapis.com`) and no in-scope URLs — the single most common katana/gau output
shape: the event came out `harvested=0, gate_denied=9, reason=no_records, error="…scope
gate denied 9 url(s)"`, `grade()` → **ERROR**, `run_eval.py:153` printed
`SUBSYSTEM ALARM` with **no defect present**. Conversely it can never fire for the
mis-anchored/carve-out scope case it was meant to catch: `ScopeChecker.is_in_scope`
matches on hostname only, so a scope file that denies a host's URLs also denies
`gate.allows("https://" + host)` in `_harvest_archive_pairs`, and the host is dropped
**pre-dispatch** — verified with a deny-all gate, the event reads `gate_denied=0` and
grades `FIRED`, byte-identical to the sanctioned clean-empty case. The test pinning the
clause, `test_gate_denying_every_harvested_url_is_distinguishable_from_no_history`, uses
`allows(url) == (url == "https://example.com")` — a gate shape **no real `ScopeGate` can
produce** (it even denies the `http://` form of the in-scope host), so it green-lights a
branch whose only real-world trigger is the benign case.

> **Ruled:** drop `or harvest_stats.get("gate_denied", 0) > 0` from the error condition
> and the matching `_why` branch. Keep `gate_denied` as a counter and a `degraded` note
> only, count it per **distinct URL** (it currently counts denied input *lines* while the
> allowed side dedups, so it over-reports — 3 URLs × 3 tools read as `9`), and rename it
> to what it measures: out-of-scope URLs seen. To make the mis-anchored-scope case
> genuinely detectable, count the **pre-dispatch host drops** in
> `recon_dispatch._harvest_archive_pairs` (gate-denied vs `_valid_host`-rejected) into
> separate `hosts_gate_denied`/`hosts_invalid` stats and alarm when
> `hosts_gate_denied == len(hosts)`. Replace the stub gate in that test with a real
> `ScopeGate` so the asserted scenario is one that can actually occur.

**Ruling 7 — the false alarm moved downstream instead of dying.** Verified live: corpus
events `[{harvested:0, ranked:0, reason:"no_records", error:"corpus produced zero ranked
items …"}, {harvested:500, ranked:120, live:80}]` make `analyze_run` yield
`{harvested:500, ranked:120, reason:"no_records", error:"corpus produced zero ranked
items …"}`, and `_format` prints the healthy second pass's numbers followed by the first
pass's dead-corpus alarm. `cost_report.py:82`'s `cur[key] = val` branch only runs for
keys **present** in the later event, so a key the later (clean) event omits is never
cleared — the inline comment's claim that `reason`/`error`/`degraded` "keep the LAST
event's value" does not describe the code: they keep the last event that happened to
carry the key. A second battery pass is the very case this aggregation was added for, so
this is the normal path.

> **Ruled:** treat those three as last-event-wins **including absence** — on each corpus
> event set `cur[k] = detail.get(k)` and drop the key when the newer event omits it. If a
> prior pass's error is ever deliberately retained, it must be renamed
> (`error_earlier_pass`) so the line cannot read as the run's current state.

**Ruling 8 — the dict branch kept the crash class the scalar branch was hardened
against.** `_merge_corpus_scalar` was written in the previous round specifically to
remove a `TypeError` path; the `by_source`/`by_bucket` dict merge one line below it has
no type guard. Verified live: two corpus events with `by_source={'gau': '<string>'}`
then `{'gau': 2}` raise `TypeError` out of `analyze_run`, and `dict(cur.get(key) or {})`
raises `ValueError` on a non-mapping. `analyze_run` is called with **no `try/except`** by
`eval/scorecard.build_scorecard` and by `agent/tui/app.py`, so one malformed corpus event
destroys the whole run's scorecard and the cockpit's Cost view. This is the fifth time in
this effort that a fix round re-created, one layer away, the defect class it had just
fixed.

> **Ruled:** type-guard the dict branch exactly as the scalar branch is guarded — skip a
> non-mapping value, skip a non-numeric member, never coerce. Then add one test per
> crash path proving `analyze_run` returns instead of raising.

**Folded in — the one minor every lens raised separately.**
`eval/health_report.py:_corpus_summary` reads only the **last** corpus event and renders
an absent counter as a measured `0`. Those are the two exact defects this effort fixed in
`cost_report`, and `health_report` is the consumer that `grade()` and `run_eval` print
from — so without it the honesty convention has one compliant reader and one that still
lies, and the operator reads the lying one.

> **Ruled:** bring `_corpus_summary` to the same contract — aggregate across corpus
> events, render a missing counter as `?`, never `0`.

**Files:**
- Modify: `agent/recon_dispatch.py`, `agent/orchestrator.py`, `agent/cost_report.py`, `eval/health_report.py`
- Test: `agent/tests/test_corpus_telemetry.py`, `eval/tests/test_health_report.py`

**Interfaces: Consumes** `arsenal`'s `ToolResult` shape (`ran`, `exit_code`),
`recon_dispatch.harvest_requests`'s `stats` contract, `agent/scope_gate.py:ScopeGate`.
**needs: []** (Tasks 1-9 have landed)

**Steps**
- [ ] **Step 1: Write the failing tests first, each with a REAL collaborator.** No stub
  gate whose behavior a real `ScopeGate` cannot produce; no runner stub that drops the
  `stats=` kwarg it is supposed to populate. Both shapes shipped a vacuous test here.
  - `runner_fn` returning `ToolResult(exit_code=126, ran=False, stdout="")` for every
    archive tool ⇒ the event carries `dispatch_refused > 0` **and** an `error`, and
    `eval/health_report.grade()` reads ERROR. Red today.
  - A real `ScopeGate(["example.com", "*.example.com"])` with only third-party URLs in
    tool stdout ⇒ **no** `error`, `grade()` not ERROR, `gate_denied` counted per distinct
    URL (3, not 9). Red today.
  - A deny-all real `ScopeGate` ⇒ `hosts_gate_denied == len(hosts)` ⇒ an `error`. Red today.
  - Two corpus events, the first carrying `reason`/`error` and the second clean ⇒
    `analyze_run` reports neither. Red today.
  - `by_source` type drift across two events (str then int; a non-mapping) ⇒
    `analyze_run` returns, does not raise. Red today.
  - `_corpus_summary` over two events aggregates, and renders an absent counter as `?`.
- [ ] **Step 2: Run them; confirm each fails for the stated reason.**
- [ ] **Step 3: Implement the four rulings and the folded minor. Add nothing else.**
- [ ] **Step 4: Prove each fix by mutation** — revert each one in turn and show its test
  goes red. Paste the counts. Required: two of Task 9's tests were shown to be vacuous.
- [ ] **Step 5: State, for the amended alarm, exactly which real failures it detects and
  which it does not**, and where the undetected ones are covered. This is the check whose
  absence produced Ruling 1's blindness.
- [ ] **Step 6: Run** `python3 -m pytest agent/battery/tests agent/tests arsenal/tests rag/tests plugin/tests eval/tests -q`
  with `PYTEST_XDIST_AUTO_NUM_WORKERS=4`.
- [ ] **Step 7: Commit** by explicit path — never `git add -A`.

---

### Task 11: Corpus telemetry cleanup (the deduped remainder of Task 9's 61 minors)

**Why this task exists.** Task 9 drew 61 minor findings across four lenses, most of them
the same handful seen four times. They are real but none blocks, and bundling them into
Task 10 is what made Task 9 sprawl in the first place. Deduped, they are:

- **Zero-budget blind spot** (raised 8×): `corpus_rank.rank_corpus` returns on
  `budget <= 0` **before** `_expand` runs, so its `stats` out-param reports
  `candidates=0, dropped_over_budget=0` for a call that discarded **everything** — a
  false measured zero in the counter this effort added to stop exactly that.
- **Dead import + stale docstring** (raised 8×): `from amaterasu.agent.corpus import
  injection_points as _corpus_injection_points` in `_build_corpus_items_by_host` is
  unused since the re-derivation was removed, and the docstring still documents that
  removed computation and its "own try/except" nesting as live mechanism.
- **`paced_waits_s` coerced at the wrong place** (raised 4×): the ruling said *emit
  site*; only the renderer was hardened, so `events.jsonl` can still carry a
  non-numeric value, and absent vs non-numeric both render `0.00` instead of `?`.
- **Per-host stats consumption sits outside its own guard** (raised 3×): the guard added
  to isolate a per-host fault wraps the computation but not the **consumption**, so a
  malformed `stats` dict from `rank_corpus` still aborts the remaining per-host ranking —
  Ruling 2's failure mode, one step over.
- **Asymmetric honesty in one dict** (raised 3×): `by_bucket`/`generic_tail` fall back to
  `{}`/`0` while `dropped_over_budget` goes to `"unknown"`; and in the formatted line
  `by_source`/`by_bucket` use `c.get(key) or {}`, so an absent dict prints as
  measured-empty `{}` in the same line where every scalar now prints `?`.
- **Two vacuous tests**: `test_injection_points_fault_does_not_discard_the_already_ranked_corpus`
  monkeypatches a symbol no longer on any call path; `test_rank_corpus_raising_on_second_host_leaves_ranked_matching_out`'s
  stub drops `stats=`, so the asserted `"unknown"` comes from the stub, not the code.
- **`degraded` is never escalated by `grade()`**, so a majority-host rank failure reads
  FIRED.
- **No pass count**: multi-event aggregation sums the counters without recording how many
  passes produced them, so N passes over the same hosts are indistinguishable from one.
- **Second aggregator has no `corpus` handler**: `agent/tui/aggregate.py` — the cockpit's
  own incremental fold — never learned the new semantics, so they exist in one of the two
  aggregators. Decide deliberately whether the cockpit needs the row; if not, say so.
- **Prose drift**: `health_report`'s corpus note and the orchestrator's error-stamp
  comment still describe the pre-Ruling-1 behavior ("a zero-ranked corpus reads ERROR",
  "the scope gate denied everything is caught") which the narrowed condition no longer
  does.
- **Plan hygiene**: Task 9 touched four files its `Files:` block did not declare, and its
  Step 5 offline proof did not exercise Ruling 1 at all — the `--mock` run exits with
  `reason=no_hosts`, which was already exempt. Fix the plan's proof step to use a run that
  reaches `no_records`.

**Files:**
- Modify: `agent/corpus_rank.py`, `agent/orchestrator.py`, `agent/cost_report.py`, `eval/health_report.py`, `agent/tui/aggregate.py`
- Test: `agent/tests/test_corpus_telemetry.py`, `agent/tui/tests/test_aggregate.py`

**Interfaces: Consumes** everything Tasks 1-10 produced. **needs: [10]**

**Steps**
- [ ] **Step 1: Write one failing test per bullet** that has observable behavior (the
  zero-budget stats, the per-host guard placement, the `?`/`unknown` symmetry, the
  `degraded` escalation, the pass count). Rewrite the two vacuous tests so they drive real
  code. Dead imports and docstrings need no test — just remove/correct them.
- [ ] **Step 2: Run; confirm each fails for the stated reason.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `python3 -m pytest agent/battery/tests agent/tests arsenal/tests rag/tests plugin/tests agent/tui/tests eval/tests -q`.
- [ ] **Step 5: Commit** by explicit path — never `git add -A`.

---

## Not in this plan

Deferred deliberately, so this one ships on its own:

- **Shodan dork scrape + ingest, nuclei DAST sweep, VirusTotal enrichment** (spec §5, §6, §7) — the next plan. They are traffic/entry-point concerns that sit *on top of* a working corpus, and DAST in particular should not land before the pacer has run against a real target.
- **Lead tiers, cold-hunt floor, dark-class CI gate** (spec §2) — plan 4.
- **Phase-level run control, TUI launcher, resource leases** (spec §3, §4, §8) — plan 5.
- **Raising `BATTERY_SCENARIO_BUDGET` or the executor's `max_scenarios`** — only with evidence from a paced run, never speculatively.
- **Cross-url tail sampling in `rank_scenarios`** (the slice-0 residual) — Task 5's `rank_corpus` is where that behavior now lives for the corpus path; the older `rank_scenarios` docstring gap stays recorded until the two are reconciled.


## Whole-branch review adjudication (controller, 2026-10-25)

Four opus lenses over `c9e52fe..7f761dd`: **2 critical, 12 important, 13 minors**, with
heavy overlap between lenses. Every finding below was verified by execution by at least
one reviewer, and the two criticals were re-read by the controller against the code.

The shape of the result matters more than the count: the branch built a request corpus
with class bucketing, a reserved generic tail and a cross-cutting rate ceiling — and
then **three independent seams throw that work away**: the battery re-sorts the ranking,
the template binder only accepts 55 exact param names, and the one production harvest
call never passes captures. Meanwhile the ffuf pass added to the harvest emits roughly
two orders of magnitude more traffic than the ceiling this same branch introduced. So
Tasks 12-15 are not polish; without them the pipeline is paid for and unused, and the
one thing it reliably delivers is request volume at a third-party target.

**Task 11 is confirmed never implemented** (two lenses, verified: no commit touches
`corpus_rank.py` for it and every bullet it names is still live). It stays as written
and must land.

---

## Task 12 — the two criticals: honor the ranking, and pace the tool that floods

**Why this task exists.**

- **The battery discards corpus_rank's entire ordering** (`agent/battery/assemble.py:92`,
  verified). `rank_scenarios` re-sorts corpus-sourced scenarios by
  `(tier, has-params, signal-param, URL string)` and truncates to the send cap, so class
  tier, `param_echo`, bucket rank and the reserved generic tail have **zero** effect on
  what is actually sent. The ranking that is this plan's whole product is computed, paid
  for in probes, emitted in telemetry — and then overwritten one call later.
- **The ffuf pass is not paced** (`agent/recon_dispatch.py:731,740`, verified live by two
  lenses). `pacer.acquire()` is taken once per tool **dispatch**, not per request, and
  there is no cap on the number of destination hosts. One core host with 200 parameterised
  URLs produces 25 ffuf processes — each ~2.5k words at `-rate 60 -t 30` — i.e. up to
  ~60k requests at an aggregate ~180 rps against one third-party production host, against
  this branch's own declared 2.0 rps/host and 8 rps/apex. Before this branch the same host
  received exactly **one** ffuf call. `Pacer.stats()['total_wait_s']`, emitted as the
  corpus event's `paced_waits_s`, reports those 25 processes as 25 requests, so the
  telemetry actively conceals it. The docstring claiming this stage "is counted by the
  same cross-cutting rate ceiling as probe_corpus and the battery executor" is false by
  three orders of magnitude.

> **Ruled, ordering:** corpus-sourced scenarios keep the corpus order. `rank_scenarios`
> must not re-sort a scenario that carries a corpus rank — either partition
> corpus-sourced scenarios out of the re-sort and preserve their sequence, or carry the
> corpus rank as the primary sort key with the existing tuple as tie-break only. The
> truncation stays (the send cap is a real control) but it must cut the corpus tail, not
> a re-shuffled list. Pin it with a test that feeds two corpus items whose corpus order
> contradicts the current tuple's order and asserts the sent order follows the corpus.
>
> **Ruled, pacing:** the ffuf pass gets a request budget, not a dispatch token.
> (a) Derive ffuf's `-rate`/`-t` from `config.RATE_PER_HOST_RPS` and pass them via the
> runner's existing `extra_args`, so one process cannot exceed the per-host ceiling by
> itself; (b) count each dispatch's **expected** request budget into the pacer (wordlist
> length x page count), not one token; (c) cut `FFUF_PAGE_CAP` to a value whose
> worst-case volume fits the apex ceiling, and cap the number of destination hosts per
> run; (d) correct the docstring and make the telemetry report tool-launched request
> volume separately from paced probe volume, so `paced_waits_s` never again describes
> 60k requests as 25. A cap the operator cannot see is not a control — this is the
> project's own anti-goal, and the reason the pacer was built in Task 2.
> **Do not** satisfy this by raising `RATE_PER_HOST_RPS`.

**Files:**
- Modify: `agent/battery/assemble.py`, `agent/recon_dispatch.py`, `agent/pacer.py`,
  `agent/config.py`
- Test: `agent/battery/tests/test_assemble.py`, `agent/tests/test_recon_dispatch_harvest.py`,
  `agent/tests/test_pacer.py`

**Interfaces: Consumes** the ranked corpus (Task 5) and the pacer (Task 2).
**Produces** an order-preserving battery seam and a request-budgeted harvest. **needs: []**

**Steps**
- [ ] **Step 1: Write the failing tests first** — corpus order survives `rank_scenarios`;
  one ffuf dispatch of N words costs ~N pacer tokens, not 1; the harvest's worst case for
  one host fits `RATE_PER_HOST_RPS`; the corpus event reports tool-launched volume
  separately. Red today.
- [ ] **Step 2: Run them; confirm each fails for the stated reason.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `python3 -m pytest agent/battery/tests agent/tests arsenal/tests eval/tests -q`.
- [ ] **Step 5: Commit** by explicit path — never `git add -A`.

---

## Task 13 — close the corpus-to-battery consumption seam (or stop emitting what nobody consumes)

**Why this task exists.** Three verified findings say the same thing from different
angles: the corpus's richest output never becomes traffic.

- **`inject_at`/`content_type` are dropped at the seam** (`agent/orchestrator.py:1414`).
  `_corpus_endpoints` emits both keys; `loader.match_templates` binds on `ep["params"]`
  alone and `to_scenarios` takes `inject_at`/`content_type` from the **template**. Observed:
  a `POST /api` body field `uid` is sent as `GET /api?uid=<payload>`; a header point
  (`X-Forwarded-Host`) arrives as a query-param NAME; a path point (`path:2`) likewise.
  The Task 7 test the plan specified
  (`test_a_body_injection_item_reaches_the_battery_as_inject_at_body`) is absent, replaced
  by a docstring documenting the loss.
- **`capture_rows` has no production caller** (`agent/orchestrator.py:2301`,
  `agent/recon_dispatch.py:615`). Every production record comes from `from_url` → GET,
  query params only, `body_shape=None`, `captured=False`. So `build_body_skeleton`,
  `skeleton_value`, vetted headers, the synthesized Host/X-Forwarded-Host points,
  `auth_level` and `merge`'s `_richness` body/header preference are all complete, tested
  and unreachable — dead capability #4 by CLAUDE.md's own definition. **And no battery
  template declares `inject_at: body`**, so even a correct seam would have nothing to bind
  to. The problem is also structural: the corpus stage runs inside `_phase_battery`, which
  the phase machine executes *before* crawl/auth_hunt/replay capture anything.
- **Only 55 exact param names ever bind** (`agent/orchestrator.py:1360`). A corpus item
  becomes traffic only if its param name exactly matches a string in a seed template's
  `param_profile`. `user_id`, `orderId`, `redirect_url`, `file_path`, `return` — bucketed,
  ranked, probed, and then silently unsent. This is also why the §1.5 generic-tail
  reservation and most of `CORPUS_BUDGET_PER_HOST`=1200 are unconsumed.

> **Ruled:** deliver the consumption, or stop paying for the production — in that order of
> preference, and say which was chosen.
> (a) `to_scenarios` must honor the item's own `inject_at`/`content_type` (the executor's
> `_inject` already supports both) and bind a body item to a body-capable template; add at
> least one seed template with `inject_at: body` so the path is real, plus the plan's named
> Task 7 test.
> (b) Replace exact-name binding with the bucket the corpus already computed: a param in
> the `idor` bucket binds the idor templates whatever it is called. Keep exact names as a
> boost, not a gate.
> (c) For captures, either seed `capture_rows` from what exists by battery time
> (`sd.state["surface"]`/js-catalog rows carrying method+headers+body, `crawl.harvest_instances`
> if it ran) or move the corpus build to a point where captures exist. If neither is
> acceptable this round, **delete the capture-only code paths** and say so in the plan —
> shipping them unreachable is the drift CLAUDE.md's wiring checklist exists to prevent.
> A class whose every scenario was refused must stop landing in `cleared_classes`
> (`agent/orchestrator.py:1331`): reported as tested-and-negative when nothing was judged
> is a false negative the hunter inherits.

**Files:**
- Modify: `agent/orchestrator.py`, `agent/battery/loader.py`, `agent/battery/templates/` (a
  body-capable seed), `agent/corpus.py`
- Test: `agent/tests/test_battery_corpus_wiring.py`, `agent/battery/tests/test_loader.py`,
  `agent/tests/test_corpus.py`

**Interfaces: Consumes** Task 12's order-preserving seam. **needs: [12]**

**Steps**
- [ ] **Step 1: Write the failing tests first** — a body item reaches the executor with
  `inject_at="body"` and the right content type; a header item as a header; a bucketed
  param with a non-canonical name (`orderId`) produces scenarios; a fully-refused class is
  not cleared.
- [ ] **Step 2: Run them; confirm each fails for the stated reason.**
- [ ] **Step 3: Implement**, and record in this plan which branch of (c) was taken.
- [ ] **Step 4: Run** `python3 -m pytest agent/battery/tests agent/tests eval/tests -q`.
- [ ] **Step 5: Commit** by explicit path — never `git add -A`.

---

## Task 14 — the three precision regressions that drop real bugs

**Why this task exists.** The bug-hunter and architect lenses agree these three gates,
all added by this branch, drop exactly the responses a real finding arrives in. Silent
coverage loss is this project's stated definition of failure.

- **`corpus_probe` calls `evidence.is_waf_block_response(body)` with no status gate**
  (`agent/corpus_probe.py:262`). A live **200** page whose HTML merely mentions a WAF/CDN
  vendor is marked `refused="waf-block"`, `live=False`, and dropped from the corpus — on a
  Cloudflare-fronted target that can be most of the surface.
- **Liveness is judged from a MUTATED request, and 400/429/5xx count as dead**
  (`agent/corpus_probe.py:128`). Every query value is replaced with an alnum marker, so a
  typed param answers 400 and the endpoint is discarded; a rate-limited host answers 429
  and its whole surface reads dead; a type-confusion 500 — itself a signal worth hunting —
  is treated as absence.
- **`response_is_judgeable` refuses 404/410 unconditionally** and refuses a near-empty
  401/403/405/429/5xx for every oracle but `time`/`oob` (`agent/battery/oracle.py:112`).
  A reflected XSS rendered by the 404 handler, a SQL error disclosed in a 500 body, a
  template injection echoed on a 403 — all become unjudgeable.

> **Ruled:** a gate may refuse a response only on evidence that the response is
> content-free, never on its status alone.
> (a) `is_waf_block_response` is consulted only for statuses that plausibly carry a block
> page (403/406/429/503) — the same anchoring `evidence.py` already documents — never for
> a 200.
> (b) Liveness must consult the **unmutated** request before declaring an endpoint dead, and
> 400/429/5xx become `inconclusive`, not `dead`: a 429 pauses (the pacer exists for this)
> and a 500 keeps the endpoint with a `type_confusion` marker rather than dropping it.
> (c) Judgeability is decided on body content, not status class: a 404/403/500 with a body
> long enough to contain a reflection stays judgeable for the reflection oracles. Keep the
> refusal for a genuinely empty body. Each sub-ruling needs a test built from the concrete
> bug in the finding (a reflected XSS on a 404 page; a boolean SQLi whose false branch is a
> not-found page), not a status-code table.
> (d) The `time` oracle's evidence dict must carry the observed statuses, so a tarpitted
> edge cannot render as a strong deterministic verdict with nothing to audit.

**Files:**
- Modify: `agent/corpus_probe.py`, `agent/battery/oracle.py`, `agent/evidence.py`
- Test: `agent/tests/test_corpus_probe.py`, `agent/battery/tests/test_oracle.py`,
  `agent/tests/test_evidence.py`

**Interfaces: Consumes** the corpus records (Task 1) and the battery oracles.
**needs: [12]**

**Steps**
- [ ] **Step 1: Write the failing tests first**, each from the concrete bug named above.
- [ ] **Step 2: Run them; confirm each fails for the stated reason.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `python3 -m pytest agent/battery/tests agent/tests eval/tests -q`.
- [ ] **Step 5: Commit** by explicit path — never `git add -A`.

---

## Task 15 — resume cost, telemetry honesty, and the deduped minors

**Why this task exists.**

- **A resume pays for a corpus it throws away** (`agent/orchestrator.py:2600`, two lenses,
  verified). `_phase_battery` builds the whole corpus — archive harvest, the ffuf pass, up
  to `PROBE_CAP_PER_HOST`=300 live probes per host — **before** `_battery_phase` applies
  its `already-battered` skip. The phase machine is documented as resumable, so the normal
  second entry fires a full round of real traffic at a third-party target and discards all
  of it, while the corpus event reports it as work that influenced something.
  > **Ruled:** compute the set of hosts `_battery_phase` will actually batter
  > (`not sd.state.get("battery") or refresh`) first, and pass only those into
  > `_build_corpus_items_by_host`. A resume costs zero requests.
- **Telemetry that cannot expose the above** (`agent/orchestrator.py:2490`): the corpus
  event declares health on `ranked > 0` and never emits how many items actually bound a
  template and were sent — the one number that would have surfaced Tasks 12 and 13 in the
  first run. Emit `bound` and `sent`, and base health on them.
- **The dead-corpus alarm fires on the expected archive shape**
  (`agent/orchestrator.py:2487`): `harvested > 0 and ranked == 0` stamps `detail.error`,
  which `health_report.grade()` escalates to ERROR and `run_eval.py` prints as SUBSYSTEM
  ALARM — on an outcome the plan itself describes as normal. Narrow it the way Ruling 1
  and Ruling 6 already narrowed their siblings.
- **Minors, deduped:** `.lower()` without `.strip()` in `_corpus_safe_endpoints` /
  `_corpus_sanitize_headers` (a whitespace-padded method or header key walks through both —
  the exact bypass class this branch hardened in `replay.py`); `Pacer.wrap` keying the token
  bucket on the `Host:` header instead of the URL host (a Host sweep against one real
  destination fragments into one bucket per value, so the per-host ceiling stops applying —
  and a `Host:` header IS a destination in this codebase); `replay.probe_many` aborting the
  whole batch on a raising/non-dict `send_fn` against its own per-entry-refusal contract;
  the `denied=` out-parameter on `_scope_lines`/`_ffuf_urls` with no caller, and
  wave-cancelled ffuf dispatches counted nowhere; `count_battery_escalations` dead while
  `cost_report.py` duplicates its predicate inline; the `Pacer` constructed with the real
  `time.sleep` inside `_phase_battery`, so the one test driving it really sleeps ~5.7s; and
  the unused `injection_points as _corpus_injection_points` import.

**Files:**
- Modify: `agent/orchestrator.py`, `agent/pacer.py`, `agent/replay.py`,
  `agent/fingerprint.py`, `agent/cost_report.py`, `eval/health_report.py`
- Test: `agent/tests/test_corpus_telemetry.py`, `agent/tests/test_pacer.py`,
  `agent/tests/test_replay.py`, `agent/tests/test_orchestrator_battery.py`,
  `eval/tests/test_health_report.py`

**Interfaces: Consumes** Tasks 12-14. **needs: [12, 13, 14]**

**Steps**
- [ ] **Step 1: Write the failing tests first** — a second `_phase_battery` entry on an
  already-battered apex sends zero requests; the corpus event carries `bound`/`sent`; the
  alarm does not fire on `harvested>0, ranked==0` alone; a padded `" post"`/`" host"` is
  refused; `Pacer.wrap` buckets by URL host; `probe_many` refuses per entry.
- [ ] **Step 2: Run them; confirm each fails for the stated reason.**
- [ ] **Step 3: Implement.** Inject the `Pacer` (and its sleep) at the production entry
  point so no test sleeps for real.
- [ ] **Step 4: Run** `python3 -m pytest agent/battery/tests agent/tests arsenal/tests rag/tests plugin/tests agent/tui/tests eval/tests -q`.
- [ ] **Step 5: Commit** by explicit path — never `git add -A`.

---


## Stage 5 correction round (2026-10-31)

Fixed per `docs/superpowers/plans/2026-10-31-stage5-correction-round.md`'s D5,
D6, D7, D8/F6 rulings (review source:
`review-pentester.md`/`review-hunter.md`). Re-rebased onto
`feat/slice0-battery-preconditions`'s new tip first (it fixed the oracle P0s
F1/F2/F3 + D4's `probe_many` pacing a second time, since its own fix round
changed again after this branch's own rebase) -- that fix is NOT duplicated
here, per C1/D2.

**DONE:**
- **D5** — `gobuster`/`dirsearch` (the two ACTIVE `CONTENT_DISCOVERY_TOOLS`)
  were unpaced, uncapped, and reachable with no opt-in at all from the
  default-on recon strategist. Gated behind `content_discovery_enabled` (the
  same `--content-discovery` flag that gates `harvest_requests`' ffuf pass),
  paced via `acquire_many` with a new `CONTENT_DISCOVERY_REQUEST_BUDGET_PER_HOST`
  (honestly derived per D7), and self-throttled by `-t`/`--delay`/`--max-rate`.
  `waybackurls` (archive-API, passive) is unaffected.
- **D6** — `Pacer.acquire`/`acquire_many` take an optional `deadline=`: when
  honoring a reservation would require sleeping past it, they raise
  `PacerDeadlineExceeded` BEFORE sleeping instead of sleeping past the wave's
  own wall and launching the real tool late. Threaded into the three
  wave-wall-bounded pacer call sites in `recon_dispatch.py` (archive pass,
  ffuf pass, content-discovery pass). `wave.run_wave` needed no change --
  it already converts any lead exception into the ordinary None/skipped slot.
- **D7** — `ARCHIVE_CRAWL_REQUEST_BUDGET_PER_HOST` and
  `FFUF_REQUEST_BUDGET_PER_HOST` are now derived from the tool's own rate flag
  times its real `arsenal/tools.yaml` timeout (360 and 1,800 respectively),
  not arbitrary smaller literals (120 and 600) -- closes the 1.84x aggregate
  under-charge. `tools.yaml`'s contradictory `ffuf -t 30 -rate 60` default is
  now `-t 2 -rate 2` (`RATE_PER_HOST_RPS`), closing the undocumented
  duplicate-flag-precedence dependency for any ffuf dispatch that passes no
  `extra_args` of its own (`fingerprint.collect`'s single-shot call).
- **D8/F6** — `rank_scenarios` now reserves at most one scenario per
  path-profile strong-tier template (`info-disclosure/{actuator-env,
  git-config,api-docs}`) ahead of `corpus_scenarios` entirely, so it survives
  `assemble()`'s budget slice regardless of corpus size. `BATTERY_SCENARIO_
  BUDGET`/the executor cap are untouched (K2).

**DEFERRED (P2/P3/Low, per D1 -- listed, not silently dropped):**
- Hunter review F7 (P2) — R7's `sent` counts assembly survivors
  (`assemble`'s `corpus_sent`), not scenarios the executor actually sent
  (which includes per-URL baselines) -- overstates real judged scenarios by
  roughly 1.5-2x in `_emit_corpus_event_with_bound_sent`.
- Hunter review F8 (P2) — the executor spends 3 encoding variants per
  template before any endpoint breadth (`executor.run` only skips a
  template's remaining variants after a `strong` hit), costing ~10
  endpoints/host under the 100-send cap.
- Hunter review F9 (P2) — `Template.match.class_profile` binding ignores
  `inject_at`: a corpus item whose real injection point is body/header can
  still class-bind a `inject_at: param` template, and `to_scenarios` then
  sends the body/header param name as a query param -- a send that can
  neither hit nor confirm the real surface.
- Hunter review F10 (P2) — no host cap on the corpus stage
  (`_build_corpus_items_by_host` runs over every not-yet-battered subdomain
  with no analog to `PARAM_DISCOVERY_HOST_CAP`) -- a wide apex can spend
  1.5-2h inside `_phase_battery` before the first hunt dispatches.
- Pentester review F9 (Low) — `corpus_probe._unmutated_probe_url`'s 400
  retry replays the REAL captured query values (not a synthetic marker) back
  on the wire. No disclosure risk (the target already saw these values from
  its own user) and nothing is stored/emitted, but some programs' data-
  handling clauses may care that this is a replay of captured data. No code
  change; worth one line in run docs / ROE checklist if this branch merges
  somewhere that matters.

All four DONE items are mutation-proofed (revert -> a specific new test goes
red) and covered by `agent/tests/test_stage5_d7_charged_matches_wire.py`,
`agent/tests/test_stage5_d6_wave_wall_vs_pacer.py`, new cases in
`agent/tests/test_recon_dispatch.py`/`test_pacer.py`, and new cases in
`agent/battery/tests/test_assemble.py`.
