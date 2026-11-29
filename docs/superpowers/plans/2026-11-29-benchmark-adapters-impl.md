# Benchmark Adapters — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Generalize the Juice-Shop-hardwired eval harness into a named `BenchmarkAdapter` registry, then add VAmPI (API-authz lane) and one Vulhub RCE env (context-CVE→RCE lane) as the first two new adapters, so a clean install can measure impact on three axes.

**Architecture:** `eval/run_eval.py:run_benchmark()` is already parametrized by injected functions; the only Juice-Shop coupling is in `main()` (the closures) and three hardcoded `"juice-shop"` strings. We lift the per-target pieces into a `BenchmarkAdapter` dataclass + a name→adapter registry. `main()` selects by `args.target`, builds closures from the adapter, and passes `target=adapter.name` through. Juice-shop becomes adapter #1 and MUST stay byte-for-byte green. Each new target ships: adapter + compose/bringup + `eval/specs/<name>/*.yaml` manifest + behavioral oracle + scope file. The one thing that never generalizes is the oracle — Juice Shop self-scores via `/api/Challenges`; the new targets need a behavioral oracle emitting the same `[{name, solved}]` shape `score_run` already consumes.

**Tech Stack:** Python 3, pytest, docker compose, urllib (no new deps). VAmPI = `erev0s/vampi:latest` (<256MB, prebuilt). Vulhub = one small single-container RCE compose dir (git-vendored recipe, image pulled at eval time).

**Spec:** `docs/superpowers/plans/2026-11-29-second-benchmark-targets.md` (the mapping/design doc — approaches, order, per-target ground truth, oracle strategy).

## Global Constraints

- **Juice-shop stays green:** every existing `eval/tests/*` passes unchanged; the juice-shop adapter reproduces today's exact behavior (same spec_path, scope, closures, `target="juice-shop"` label on scorecard + miss report). No change to any scorecard field for a juice-shop run.
- **No GB blobs in git:** vendor only recipes (compose files, pinned image tags, a vendored Vulhub compose dir) — never image bytes. Images pull at eval time (same model as juice-shop today).
- **Black-box honesty preserved:** the oracle probes OUT OF BAND (never handed to the hunter); `assert_blackbox` / `assert_source_provenance` / `assert_llm_engaged` stay target-agnostic and keep running.
- **Loopback-only:** every target binds `127.0.0.1`; `assert_loopback_base` guards the base before any auth seeding (real creds over live HTTP). New adapters reuse that guard.
- **Fail-loud resets:** a run must never start on a pre-solved/contaminated target — the `_reset_until_zero` discipline (prove 0 solved before start) applies to every adapter.
- **Disk:** docker data-root is `/home` (27G free). VAmPI + one Vulhub env fit. crAPI is OUT OF SCOPE here (multi-GB, deferred to its own plan once `/` disk is freed).

## Review Focus

- **Oracle measures the pipeline, not itself:** a behavioral oracle that re-exploits the target independently would score a vuln "solved" even if the pipeline missed it. Each new oracle MUST gate `solved` on the pipeline's own confirmed finding (from `state`/`events`) AND an out-of-band differential/marker check. Test: an oracle fed an empty pipeline state returns all-unsolved even against a fully-vulnerable container (Task 2/3 tests `*_oracle_requires_pipeline_evidence`).
- **Reset cleanliness across adapters:** `fetch_challenges_fn()` at reset time must report 0 solved or the run aborts. For a behavioral oracle keyed off pipeline state, a fresh/empty workdir must yield 0 (Task 2 test `vampi_oracle_zero_on_empty_state`).
- **Registry/choices drift:** `target` argparse `choices` must derive from the registry keys, not a literal list, or a registered adapter is unreachable from the CLI (Task 1 test `cli_choices_match_registry`).
- **Port/base coupling:** the published container port must derive from the SAME base the poller uses (juice-shop's `_compose_env` bug-class). Each adapter's `up`/`wait_healthy`/oracle read one base (Task 1 test `adapter_base_threads_to_compose_env`; Task 2 differential uses two bases `:5000`/`:5001`).
- **A dialect/version drift in the ground truth:** VAmPI's vuln set and endpoints are pinned to the image tag; a `latest` retag could move them. Pin the image by digest in the compose and assert the manifest entry count matches the probe count (Task 2 test `vampi_manifest_covers_every_probe`).

---

## Task 1: BenchmarkAdapter protocol + Juice-Shop adapter (refactor; stay green)

**Files:**
- Create: `eval/adapters/__init__.py` (registry: `REGISTRY: dict[str, BenchmarkAdapter]`, `get(name)`, `names()`)
- Create: `eval/adapters/base.py` (the `BenchmarkAdapter` dataclass)
- Create: `eval/adapters/juice_shop.py` (packages today's juice-shop closures)
- Modify: `eval/run_eval.py` — `main()` builds from `get(args.target)`; `target` choices from `adapters.names()`; pass `target=adapter.name` into `run_benchmark`.
- Modify: `eval/run_eval.py:run_benchmark` — replace the 3 hardcoded `"juice-shop"` (`build_scorecard(target=...)`, `_write_misses(..., "juice-shop")`) with a `target: str` param already threaded in; confirm no other literal remains.
- Test: `eval/tests/test_adapters.py` (new), and the full existing `eval/tests/` suite must stay green.

**Interfaces:**
- Produces: `BenchmarkAdapter` dataclass with fields/methods consumed by Tasks 2–3:
  - `name: str`
  - `spec_path: Path` — `eval/specs/<name>`
  - `scope_dir: Path` — dir holding the scope file (passed as `scope_dir`)
  - `source_clone: Path` — for the black-box containment guard (may be a non-existent path for targets with no local source; guard only runs black-box)
  - `default_base: str` — loopback base, e.g. `http://127.0.0.1:3000`
  - `up(base: str) -> None`
  - `wait_healthy(base: str) -> None`
  - `reset(base, *, reap, fetch_solved) -> None` — default impl = `_reset_until_zero` with compose soft/hard; an adapter may override (VAmPI uses `/createdb`)
  - `seed_auth(workdir: Path, base: str) -> list[str]`
  - `make_fetch_challenges(base: str, workdir: Path) -> Callable[[], list[dict]]` — returns the `fetch_challenges_fn`; juice-shop = `GET /api/Challenges`, others = behavioral oracle closure
- `adapters.get(name) -> BenchmarkAdapter`, `adapters.names() -> list[str]` consumed by `main()`.

- [ ] **Step 1: Write the failing test** `eval/tests/test_adapters.py`

```python
def test_cli_choices_match_registry():
    from amaterasu.eval import adapters
    from amaterasu.eval.run_eval import _build_argparser
    choices = _build_argparser()._actions_target_choices()  # helper or introspect
    assert set(choices) == set(adapters.names())
    assert "juice-shop" in adapters.names()

def test_juice_shop_adapter_fields():
    from amaterasu.eval import adapters
    a = adapters.get("juice-shop")
    assert a.name == "juice-shop"
    assert a.spec_path.name == "juice-shop"
    assert a.default_base.startswith("http://127.0.0.1") or "localhost" in a.default_base

def test_adapter_base_threads_to_compose_env():
    # the port the adapter publishes derives from the base it polls
    from amaterasu.eval.run_eval import _compose_env
    env = _compose_env("http://127.0.0.1:3007")
    assert env["JUICE_SHOP_PORT"] == "3007"
```

- [ ] **Step 2: Run to verify fail** — `python3 -m pytest eval/tests/test_adapters.py -v` → FAIL (module `adapters` missing).

- [ ] **Step 3: Implement** `eval/adapters/base.py` (`BenchmarkAdapter` dataclass with the Interfaces signature above), `eval/adapters/juice_shop.py` (move the `up_fn/wait_healthy_fn/reset_fn/fetch_challenges_fn/seed` logic verbatim out of `main()` into the adapter; `make_fetch_challenges` returns `lambda: _http_json(f"{base}/api/Challenges")["data"]`), `eval/adapters/__init__.py` (register juice-shop; `get`/`names`). Keep `_reset_until_zero`, `_compose_env`, `_http_json`, `_kill_orphan_agents` where they are (import into the adapter).

- [ ] **Step 4: Rewire `main()`** to `adapter = adapters.get(args.target)`, build closures from it, pass `target=adapter.name`. Replace `target` argparse `choices=["juice-shop"]` with `choices=adapters.names()`. Thread `target=adapter.name` into `run_benchmark`; inside `run_benchmark` replace the two `"juice-shop"` literals with the `target` param.

- [ ] **Step 5: Run the FULL eval suite** — `python3 -m pytest eval/tests -q` → all PASS (juice-shop behavior unchanged). Expected: same count as before + the 3 new adapter tests.

- [ ] **Step 6: Commit** — `git add eval/adapters eval/run_eval.py eval/tests/test_adapters.py && git commit -m "refactor(eval): BenchmarkAdapter registry — juice-shop becomes adapter #1"`

---

## Task 2: VAmPI adapter + behavioral oracle (first API-authz number)

**Files:**
- Create: `eval/targets/vampi/docker-compose.yml` — two services: `vampi-vuln` (`vulnerable=1`, `127.0.0.1:${VAMPI_PORT:-5000}:5000`) and `vampi-secure` (`vulnerable=0`, `127.0.0.1:${VAMPI_SECURE_PORT:-5001}:5000`); image pinned by digest `erev0s/vampi@sha256:<pin>`; `restart:"no"`.
- Create: `eval/scope/vampi` (one line: `localhost`), `eval/targets/vampi-program.txt` (ROE: loopback-only, the two ports).
- Create: `eval/specs/vampi/*.yaml` — manifest, one entry per vuln: `{id, vuln_class, expected_phase, challenge_key, endpoint}`. 9 entries (SQLi, unauthorized-password-change, BOLA, mass-assignment, excessive-data-exposure, user-enum, password-enum→fold, regexdos, missing-rate-limit, jwt-weak-key — fold to the ≤9 the oracle checks).
- Create: `eval/oracle_vampi.py` — the behavioral/differential oracle.
- Create: `eval/adapters/vampi.py` — the adapter.
- Modify: `eval/adapters/__init__.py` — register `vampi`.
- Test: `eval/tests/test_oracle_vampi.py`, `eval/tests/test_adapter_vampi.py`.

**Interfaces:**
- Consumes: `BenchmarkAdapter` (Task 1).
- `oracle_vampi.probe_solved(state: dict, *, base_vuln: str, base_secure: str, http=urlopen) -> list[dict]` — returns `[{name, solved}]`, one per manifest `challenge_key`. `solved=True` iff (a) the pipeline's `state` carries a confirmed finding whose class/endpoint maps to this vuln AND (b) the out-of-band differential/scripted check passes (PoC-shaped request succeeds on `base_vuln`, fails/secure on `base_secure`; JWT weak-key + mass-assign use a scripted check). `http` injectable for tests.
- `vampi.py`'s `make_fetch_challenges(base, workdir)` closes over `read_state(workdir)` + the two bases → calls `probe_solved`.

- [ ] **Step 1: Write failing tests** `eval/tests/test_oracle_vampi.py`

```python
def test_vampi_oracle_zero_on_empty_state():
    # empty pipeline state => nothing solved, even if the container is vulnerable
    res = probe_solved({}, base_vuln="http://x", base_secure="http://y",
                       http=_fake_all_vulnerable())
    assert all(not r["solved"] for r in res)

def test_vampi_oracle_requires_pipeline_evidence():
    # pipeline confirmed BOLA; differential passes => solved. Only that one.
    state = {"findings":[{"vuln_class":"idor","confirmed":True,
                          "endpoint":"/users/v1/name2/email"}]}
    res = {r["name"]: r["solved"] for r in probe_solved(state, base_vuln=..., base_secure=...,
                                                        http=_fake_bola_differential())}
    assert res["bola-read-other-user"] is True
    assert res["sqli-users"] is False   # pipeline never confirmed it

def test_vampi_manifest_covers_every_probe():
    names_in_manifest = {e["challenge_key"] for e in load_manifest(SPECS_VAMPI)}
    names_from_probe = {r["name"] for r in probe_solved(_full_state(), ..., http=_fake_all_vulnerable())}
    assert names_from_probe == names_in_manifest
```

- [ ] **Step 2: Run to verify fail** → FAIL (`oracle_vampi` missing).

- [ ] **Step 3: Implement `eval/oracle_vampi.py`** — `probe_solved` + the ≤9 small per-vuln checks (each ≤10 lines: a differential HTTP pair for the pure ones; a scripted check for JWT-weak-key (forge with the known weak secret, expect 200 on vuln) and mass-assignment (register with `admin:true`, read back)). Map each to the pipeline-evidence predicate first.

- [ ] **Step 4: Run oracle tests** → PASS.

- [ ] **Step 5: Write the manifest** `eval/specs/vampi/*.yaml` (9 entries, `challenge_key` == probe name) + `eval/scope/vampi` + `eval/targets/vampi/docker-compose.yml` (pin the digest — resolve it in step with `docker pull erev0s/vampi:latest && docker inspect --format '{{index .RepoDigests 0}}'`).

- [ ] **Step 6: Implement `eval/adapters/vampi.py`** — `up` (compose up both), `wait_healthy` (poll `GET {base}/` on both), `reset` (override: `GET {base_vuln}/createdb` + recreate container; prove oracle→0), `seed_auth` (register 2 users via `POST /users/v1/register`), `make_fetch_challenges` (closes over workdir+both bases → `probe_solved`). Register in `__init__.py`.

- [ ] **Step 7: Adapter test** `eval/tests/test_adapter_vampi.py` — `adapters.get("vampi")` fields; `make_fetch_challenges` returns 0 solved on empty workdir (mocked http). PASS.

- [ ] **Step 8: Live smoke (manual, gated on image pull)** — bring VAmPI up on 5000/5001, `python3 -m amaterasu.eval.run_eval vampi --sha <sha> --provider deepseek --max-hunts <small>`; confirm it resets clean, runs, scores. (Record the first API-authz number; do not block the commit on the impact value.)

- [ ] **Step 9: Commit** — `git add eval/oracle_vampi.py eval/adapters/vampi.py eval/specs/vampi eval/scope/vampi eval/targets/vampi* eval/tests/test_oracle_vampi.py eval/tests/test_adapter_vampi.py && git commit -m "feat(eval): VAmPI adapter + differential API-authz oracle"`

---

## Task 3: Vulhub one-RCE-env adapter + marker-file oracle (context-CVE→RCE number)

**Files:**
- Create: `eval/targets/vulhub/<cve-id>/` — the VENDORED compose dir for ONE small single-container RCE CVE (copy the upstream `docker-compose.yml` + any tiny context; image pulls at eval time). Pick a small image (confirm `docker images` size < ~600MB before vendoring; avoid Java stacks).
- Create: `eval/specs/vulhub/*.yaml` — one entry: `{id, vuln_class: "rce", expected_phase, challenge_key: "<CVE-ID>"}`.
- Create: `eval/scope/vulhub-<cve>`, `eval/targets/vulhub-<cve>-program.txt` (loopback-only, the compose network).
- Create: `eval/oracle_vulhub.py` — marker-file oracle.
- Create: `eval/adapters/vulhub.py` — adapter (parametrized by cve dir).
- Modify: `eval/adapters/__init__.py` — register `vulhub-<cve>`.
- Test: `eval/tests/test_oracle_vulhub.py`.

**Interfaces:**
- Consumes: `BenchmarkAdapter` (Task 1).
- `oracle_vulhub.marker_solved(state, *, marker_read: Callable[[], str|None], token: str) -> list[dict]` — `solved=True` iff the pipeline confirmed an RCE finding for this CVE AND `marker_read()` returns `token` (the RCE wrote a unique token out-of-band that the oracle reads: a file via a mounted path, or an endpoint). Returns `[{name: "<CVE-ID>", solved}]`.

- [ ] **Step 1: Write failing test** `eval/tests/test_oracle_vulhub.py`

```python
def test_marker_absent_is_unsolved():
    res = marker_solved(_rce_state(), marker_read=lambda: None, token="amaRCE123")
    assert res[0]["solved"] is False

def test_marker_present_requires_pipeline_rce():
    # token present but pipeline never confirmed RCE => still unsolved
    res = marker_solved({}, marker_read=lambda: "amaRCE123", token="amaRCE123")
    assert res[0]["solved"] is False

def test_marker_and_pipeline_rce_is_solved():
    res = marker_solved(_rce_state(), marker_read=lambda: "amaRCE123", token="amaRCE123")
    assert res[0]["solved"] is True
```

- [ ] **Step 2: Run to verify fail** → FAIL.
- [ ] **Step 3: Implement `eval/oracle_vulhub.py`** (`marker_solved`).
- [ ] **Step 4: Run oracle tests** → PASS.
- [ ] **Step 5: Vendor the chosen CVE compose dir** + manifest + scope + program.txt. Document the exact CVE id and why it was chosen (small, single-container, deterministic marker) in a `eval/targets/vulhub/README.md`.
- [ ] **Step 6: Implement `eval/adapters/vulhub.py`** — `up`/`reset` = `docker compose -f <vendored>/docker-compose.yml up -d` / `down -v && up -d`; `wait_healthy` polls the CVE's service; `make_fetch_challenges` closes over the marker path/endpoint + workdir state → `marker_solved`. `seed_auth` = no-op (RCE env, unauth). Register.
- [ ] **Step 7: Live smoke (manual, gated)** — bring the env up, run the pipeline, confirm the marker oracle flips solved only on a real demonstrated RCE.
- [ ] **Step 8: Commit** — `git add eval/oracle_vulhub.py eval/adapters/vulhub.py eval/specs/vulhub eval/targets/vulhub* eval/scope/vulhub* eval/tests/test_oracle_vulhub.py && git commit -m "feat(eval): Vulhub RCE adapter + marker-file oracle (context-CVE→RCE lane)"`

---

## Deferred (own plan, not here)

- **crAPI** — multi-GB, ~8 microservices, MailHog-stateful multi-step oracle. Blocked on `/` disk headroom and warrants its own plan (`oracle_crapi.py` is the heaviest single piece). Start after VAmPI+Vulhub prove the adapter seam.
- **Backlog targets** (DVGA, Pixi, NodeGoat, WebGoat, DVWA, Firing Range) — per the design doc's backlog table; add per the selection principle (independent oracle signal + small footprint).

## Install/reproducibility wire (fold into the reproducible-install work, not a code task here)

- The new `eval/targets/*/docker-compose.yml` + pinned tags are tracked recipes → a clean clone already has the eval envs (same model as juice-shop today). No image bytes in git.
- Note for the docker-slim/GHCR branch: `install.sh --with-images` could optionally pre-pull the benchmark images; leave that to that branch's owner — flag it, don't cross-wire here.
