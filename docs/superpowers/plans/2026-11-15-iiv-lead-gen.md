# Improper-Input-Validation Lead Generation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the hunt pipeline emit `improper-input-validation` leads and fire a deterministic, minimal-write boundary-input battery probe on write endpoints, so the 8 currently-invisible IIV juice-shop challenges get hunted with typed evidence.

**Architecture:** Register the class so the classifier can emit it; tag write-with-body endpoints; add a hunt skill dir so the class survives the surface filter; add battery YAML templates that mutate the corpus-rebuilt observed body; judge with a new `invalid-accepted` oracle (valid baseline accepted vs invalid primary accepted); and make the battery's `safety` field a real, fail-closed gate on write methods (it is documentation-only today).

**Tech Stack:** Python 3.10, pytest, the amaterasu `agent/` + `agent/battery/` packages, YAML battery templates.

**Spec:** `docs/superpowers/specs/2026-11-15-iiv-lead-gen-design.md`

## Global Constraints

- **Deterministic, no new auto-LLM phase** — classifier rule, templates, oracle, gate are all code/declarative.
- **Generic over juice-shop** — classifier keys on method + body-param presence, never a path allowlist (project rule `feedback_generic_over_juiceshop`).
- **Canonical-class invariant** — `improper-input-validation` enters `EMITTED_CLASSES` → `vuln_catalog._CANONICAL_CLASSES`; `family_of` leaves it standalone (its own family, no `_FAMILY` entry).
- **ROE minimal-write** — 1 bounded attempt per invalid-class per endpoint, scope + egress gated, DELETE/bulk denied, benign test records tolerated. The write-safety gate (Task 5) must land before any live run.
- **No tests touch the network** — all tasks are unit-level against fakes/fixtures, matching the existing `agent/tests` + `agent/battery/tests` style.

## Review Focus

- **Endpoint with no observed body** — IIV must not bind / fire (no baseline to rebuild); no crash, no empty-body POST. (Task 3 test.)
- **Write endpoint already at 4 non-IIV classes** — IIV is the 5th on write-with-body endpoints, not sliced by the cap. (Task 2 test.)
- **`read-only` template declaring a write method** — denied, fail-closed. (Task 5 test.)
- **`family_of("improper-input-validation")`** — returns itself; does not merge with any existing class in dedup or miss-report `_fam`. (Task 1 test.)
- **DELETE / bulk write endpoint** — never emits an IIV lead (excluded at classify time), so it never consumes a cap slot it cannot probe. (Task 2 test.)

---

### Task 1: Register the class + IIV hunt skill

**Files:**
- Modify: `agent/endpoint_matrix.py` (`EMITTED_CLASSES` frozenset, ~line 86)
- Create: `arsenal/skills/improper-input-validation/SKILL.md`
- Test: `agent/tests/test_endpoint_matrix.py` (or the existing matrix test module), `agent/tests/test_vuln_catalog.py`

**Interfaces:**
- Produces: `"improper-input-validation"` as a member of `endpoint_matrix.EMITTED_CLASSES`, hence of `vuln_catalog._CANONICAL_CLASSES`; `skill_dir_for("improper-input-validation")` resolves to the new dir.

- [ ] **Step 1: Write the failing tests**

```python
def test_iiv_is_canonical_and_standalone_family():
    from amaterasu.agent.vuln_catalog import normalize_vuln_class, CANONICAL_CLASSES
    from amaterasu.agent.finding_gate import family_of
    assert normalize_vuln_class("improper-input-validation") == "improper-input-validation"
    assert "improper-input-validation" in CANONICAL_CLASSES
    # standalone family: does not merge into any other class
    assert family_of("improper-input-validation") == "improper-input-validation"
    assert family_of("improper-input-validation") != family_of("sqli")

def test_iiv_has_a_skill_dir():
    from amaterasu.agent.personas import skill_dir_for   # endpoint_matrix imports it from here
    assert skill_dir_for("improper-input-validation")
```

- [ ] **Step 2: Run to verify they fail** — `python3 -m pytest agent/tests/test_vuln_catalog.py -k iiv -v` → FAIL (not canonical / no skill dir).

- [ ] **Step 3: Implement** — add `"improper-input-validation"` to `EMITTED_CLASSES`. Create `arsenal/skills/improper-input-validation/SKILL.md` as a real hunt skill for the class (boundary/invalid-input testing: negative/zero numbers, empty required fields, type confusion, privileged extra fields, oversize). Follow the structure of a sibling skill (e.g. `arsenal/skills/business-logic/SKILL.md`). Confirm `skill_dir_for` resolves it — if `skill_dir_for` reads a registry/alias map, add the entry.

- [ ] **Step 4: Run to verify pass** — same command → PASS.

- [ ] **Step 5: Commit** — `git add agent/endpoint_matrix.py arsenal/skills/improper-input-validation/ agent/tests/` ; `git commit -m "feat(matrix): register improper-input-validation as an emitted class + hunt skill"`.

---

### Task 2: Classifier rule — tag write-with-body endpoints, cap 5 on them

**Files:**
- Modify: `agent/endpoint_matrix.py` (`_raw_classes` class-emission rules; the `items[:MATRIX_CLASSES_PER_ENDPOINT]` cap at ~line 226)
- Modify: `agent/config.py` (if a second cap constant is cleaner than an inline function)
- Test: `agent/tests/test_endpoint_matrix.py`

**Interfaces:**
- Consumes: `EMITTED_CLASSES` from Task 1.
- Produces: a write-with-body endpoint (method in {POST, PUT, PATCH} + body param present) carries `improper-input-validation` among its emitted classes; the per-endpoint cap is 5 for such endpoints, 4 otherwise; DELETE/bulk endpoints never carry IIV.

- [ ] **Step 1: Write the failing tests**

```python
def test_post_with_body_emits_iiv_and_keeps_existing_classes():
    # a POST endpoint that already earns 4 classes (e.g. sqli/nosqli/csrf/deserialization)
    ep = _mk_endpoint(method="POST", path="/api/Feedbacks", body_params=["comment","rating"])
    classes = {c for c, *_ in endpoint_vuln_classes(ep)}
    assert "improper-input-validation" in classes
    assert len(classes) <= 5            # cap raised on write+body
    assert {"sqli","csrf"} & classes    # existing classes not displaced

def test_get_endpoint_has_no_iiv_and_cap_stays_4():
    ep = _mk_endpoint(method="GET", path="/api/Products", params=["id"])
    classes = [c for c, *_ in endpoint_vuln_classes(ep)]
    assert "improper-input-validation" not in classes
    assert len(classes) <= 4

def test_delete_endpoint_never_emits_iiv():
    ep = _mk_endpoint(method="DELETE", path="/api/BasketItems/1", body_params=[])
    assert "improper-input-validation" not in {c for c, *_ in endpoint_vuln_classes(ep)}
```

- [ ] **Step 2: Run to verify fail** — `python3 -m pytest agent/tests/test_endpoint_matrix.py -k 'iiv or cap_stays' -v`.

- [ ] **Step 3: Implement** — in `_raw_classes`, emit `("improper-input-validation", "body", <tier>, <rank>)` when method ∈ {POST,PUT,PATCH} and a body param is present (use the same body-param detection the existing body-inject classes use — the synthetic `"body"` pseudo-param / `points` with `("body", name)`). Exclude DELETE and bulk shapes. Change the final cap from the constant to a per-endpoint value: 5 when the endpoint is write-with-body, else `MATRIX_CLASSES_PER_ENDPOINT`. Give IIV a tier/rank that is retained (it need not outrank others now that the cap is 5, but confirm it is not the one sliced if a write endpoint somehow exceeds 5).

- [ ] **Step 4: Run to verify pass.**

- [ ] **Step 5: Commit** — `git commit -m "feat(matrix): emit improper-input-validation on write-with-body endpoints; cap 5 there"`.

---

### Task 3: Battery templates — invalid-input mutations on the observed body

**Files:**
- Create: `agent/battery/templates/improper-input-validation/*.yaml` (one per invalid-class)
- Modify: `agent/battery/payloads.py` (payload refs for the mutations, if the refs live there)
- Test: `agent/battery/tests/test_loader.py` (binding), plus a template-well-formed test

**Interfaces:**
- Consumes: the IIV class/bucket from Tasks 1–2; the corpus `inject_at: body` rebuild path (`corpus.py` `_body_shape_for`, ~line 244) that existing sqli/nosqli-on-body seeds already use.
- Produces: IIV templates that the loader binds to an endpoint whose `vuln_class`/bucket is `improper-input-validation` AND which has an observed body. (Public API: `load_templates(root=None) -> list[Template]`; `match_templates(templates, *, host_tech, corpus_endpoints, ...)` — call it the way `agent/battery/tests/test_loader.py` already does; the stubs below abbreviate the binding call as `match_templates(ep)`.)

- [ ] **Step 1: Write the failing tests**

```python
def test_iiv_templates_load_and_declare_minimal_write():
    tmpls = load_templates()  # existing loader entry
    iiv = [t for t in tmpls if t.vuln_class == "improper-input-validation"]
    assert iiv, "no IIV templates loaded"
    assert all(t.send.method in ("POST","PUT","PATCH") for t in iiv)
    assert all(t.send.inject_at == "body" for t in iiv)
    assert all(t.safety == "minimal-write" for t in iiv)

def test_iiv_template_binds_only_to_endpoint_with_observed_body():
    ep_with_body = _corpus_endpoint(cls="improper-input-validation", has_body=True)
    ep_no_body   = _corpus_endpoint(cls="improper-input-validation", has_body=False)
    assert match_templates(ep_with_body)   # binds
    assert not match_templates(ep_no_body)  # no baseline body -> no probe
```

- [ ] **Step 2: Run to verify fail.**

- [ ] **Step 3: Implement** — author the YAML templates (negative/zero number, empty required field, privileged extra field `role:admin`, oversize value), each: `vuln_class: improper-input-validation`, `match.class_profile: ["improper-input-validation"]`, `send: {method: POST, inject_at: body, content_type: application/json}`, `safety: minimal-write`, `oracle: {type: invalid-accepted}` (type implemented in Task 4), `impact_tier: medium`. The send mutation is applied to the corpus-rebuilt body; ensure the loader's body-inject binding requires an observed body (no body ⇒ no bind). Add payload refs to `payloads.py` if the loader resolves `payload_ref`.

- [ ] **Step 4: Run to verify pass** (loader test; the oracle type may warn until Task 4 — if the loader validates `oracle.type` against a known set, land the type stub in Task 4 first or allow the unknown type to load).

- [ ] **Step 5: Commit** — `git commit -m "feat(battery): improper-input-validation templates on the observed body"`.

---

### Task 4: `invalid-accepted` oracle

**Files:**
- Modify: `agent/battery/oracle.py` (add the `invalid-accepted` branch; add it to `_NEEDS_BASELINE`)
- Test: `agent/battery/tests/test_oracle.py`

**Interfaces:**
- Consumes: the baseline/primary responses the executor already supplies (`baseline` = valid rebuilt body, `responses[0]` = invalid primary).
- Produces: `OracleResult` tier `strong` when baseline accepted AND primary accepted; `none` when primary rejected.

- [ ] **Step 1: Write the failing tests**

```python
def test_invalid_accepted_strong_when_both_succeed():
    spec = OracleSpec(type="invalid-accepted")
    baseline = {"status": 201, "body": "{...}"}      # valid body accepted
    primary  = {"status": 200, "body": "{...}"}      # invalid body ALSO accepted
    assert evaluate(spec, baseline=baseline, responses=[primary]).tier == "strong"

def test_invalid_accepted_none_when_primary_rejected():
    spec = OracleSpec(type="invalid-accepted")
    baseline = {"status": 201}
    primary  = {"status": 400}                        # invalid correctly rejected
    assert evaluate(spec, baseline=baseline, responses=[primary]).tier == "none"

def test_invalid_accepted_none_when_baseline_itself_rejected():
    # if the rebuilt "valid" body is itself rejected, there is no trustworthy contrast
    spec = OracleSpec(type="invalid-accepted")
    assert evaluate(spec, baseline={"status": 400}, responses=[{"status": 200}]).tier == "none"
```

- [ ] **Step 2: Run to verify fail.**

- [ ] **Step 3: Implement** — add `"invalid-accepted"` to `_NEEDS_BASELINE`; add the oracle branch: `strong` iff baseline status is a success family (2xx) AND primary status is a success family; `none` otherwise. "Success family" judged against the baseline's own status, not a hardcoded 200 (per spec). Optional confirm: primary body echoes the injected invalid value.

- [ ] **Step 4: Run to verify pass.**

- [ ] **Step 5: Commit** — `git commit -m "feat(battery): invalid-accepted oracle (valid baseline vs invalid primary)"`.

---

### Task 5: Make `safety` a real, fail-closed write gate

**Files:**
- Modify: `agent/battery/executor.py` (gate ahead of the primary send) — or `agent/payload_gate.py` if that is the cleaner single home (pick one, keep it fail-closed)
- Modify: `agent/battery/schema.py:65` (drop the "documentation only" comment once enforced)
- Test: `agent/battery/tests/test_executor.py`

**Interfaces:**
- Consumes: `Scenario.method`, the template `safety` value, scope/egress already threaded into `send_fn`.
- Produces: a scenario with a write method is sent only if its template declares `safety: minimal-write`; bounded to 1 per (endpoint, template); DELETE/bulk denied; an audit event emitted; unknown method or missing `safety` → denied. (Executor entry point is `run(scenarios, *, send_fn, in_scope, elog=..., ...)` — the stubs below write `run_battery(...)` as shorthand for it.)

- [ ] **Step 1: Write the failing tests**

```python
def test_read_only_template_may_not_use_a_write_method():
    sc = _scenario(method="POST", safety="read-only")
    sent, results = run_battery([sc], send_fn=_recording_send)
    assert _recording_send.calls == 0          # never sent
    assert results[0]["refused"]

def test_delete_denied_even_when_minimal_write():
    sc = _scenario(method="DELETE", safety="minimal-write")
    run_battery([sc], send_fn=_recording_send)
    assert _recording_send.calls == 0

def test_minimal_write_post_allowed_bounded_and_audited():
    scs = [_scenario(method="POST", safety="minimal-write", endpoint="/api/Feedbacks")] * 3
    sent, results = run_battery(scs, send_fn=_recording_send, elog=_fake_elog)
    assert _recording_send.calls == 1          # 1 per (endpoint, template)
    assert _fake_elog.has("battery_minimal_write")  # audit event

def test_unknown_method_or_missing_safety_is_denied():
    assert run_battery([_scenario(method="POST", safety=None)], send_fn=_recording_send) \
        and _recording_send.calls == 0
```

- [ ] **Step 2: Run to verify fail.**

- [ ] **Step 3: Implement** — before the primary send in `executor.py`, classify the method: GET/HEAD → allowed as today; POST/PUT/PATCH → allowed only if `template.safety == "minimal-write"`, bounded to 1 per `(endpoint_url, template_id)`, with an audit `elog` event; DELETE and any other verb → denied. Missing/unknown `safety` or method → denied (fail-closed). Record a `refused` result for a denied scenario (mirror the existing `primary.get("refused")` shape). Update `schema.py:65`'s comment.

- [ ] **Step 4: Run to verify pass.**

- [ ] **Step 5: Commit** — `git commit -m "fix(battery): enforce safety for write methods (was doc-only); minimal-write bounded+audited"`.

---

## Acceptance (post-plan, not a task)

Fresh juice-shop eval on `feat/iiv-lead-gen` (archive `targets/<apex>/events.jsonl` first — telemetry is wiped at run start): expect several of the 8 IIV challenges to move `not-seen` → `dispatched`/exploited and the impact rate to rise above 29%. Run the full `agent/` + `battery/` + `eval/` suites green before the eval.

## Amendment (2026-11-15, Wave-1 adjudication)

Task 3 is now a MERGED task: battery templates **+ the oracle `strong` persistence
path** (deferred out of Wave-1 — see spec "## Adjudication"). Beyond the original
Task 3, it must implement, with tests:
- the loader binding `Scenario.base_body` (corpus-rebuilt valid body) and the oracle
  `marker` (the injected invalid value's distinctive form) for each IIV template;
- the record-targeting confirm-GET (id/`Location` from the primary response → `GET
  <collection>/<id>`; skip if no id — never collection-GET fallback);
- the structural persistence oracle in `oracle._invalid_accepted` (`strong` iff the
  injected `field==value` is on the re-fetched record AND absent from the baseline);
  empty/relationship shapes proved via field-empty/mismatch vs baseline;
- an end-to-end executor test: a real IIV template → write-pair + record-confirm →
  `strong` only on genuine persistence, `weak` on status-only, no false `strong` on a
  2xx validation-rejection that echoes the input or on a mass-assignment ignored field.
Wave-1 ships `invalid-accepted` as weak-only; this task turns on `strong`.

## Task 2 review ledger (2026-11-15)

Task 2 reviewed SOUND by architect + bug-hunter (classification-only, no traffic).
Fixed inline: camelCase bulk under-match (`/api/bulkItems` now excluded via a
camelCase→delimiter split before the bulk regex; test added). Ledgered (cosmetic,
non-blocking): a dangling history comment on `config.MATRIX_CLASSES_PER_ENDPOINT`.
**Carried into Task 3 (real contract):** when the corpus tags upload endpoints, do
NOT set `body_params=[]` on a multipart-only upload (no JSON params) — that would
filter IIV off "Upload Size", the one challenge that most needs a size/boundary
probe. The `body_params==[]` → no-IIV branch is a Task-3 corpus-path contract (no
live surface builder sets `body_params` today; every non-bulk POST/PUT/PATCH gets
IIV at classify time, and the observed-body gate lives at the battery loader).
