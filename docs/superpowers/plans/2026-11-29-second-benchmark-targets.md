# Second eval benchmark targets — crAPI, VAmPI, Vulhub

Date: 2026-11-29. Goal: a second measurement axis beyond Juice Shop, because
Juice Shop over-indexes on classic web (XSS/SQLi/access-control) and barely
touches **API-authz (BOLA/BFLA/mass-assignment)** and **context-CVE → RCE** —
the two lanes amaterasu claims as its #1 impact targets but can't currently
measure.

## Host reality check (this box, 2026-11-29)

| resource | value | verdict |
|---|---|---|
| docker | 29.10.1 | ✓ |
| RAM | 30 GB total, 26 GB avail | ✓ plenty |
| **disk** | **6.9 GB free on /** | ⚠️ **the real constraint** |

Disk is the blocker, not RAM. VAmPI is tiny; Vulhub per-env is modest; **crAPI
is multi-GB across ~8 images** and will not co-exist with much else on 6.9 GB.
Free disk or move docker data-root before crAPI.

---

## How the Juice Shop harness works (what a new target must plug into)

`eval/run_eval.py` is today **hardwired to juice-shop** (`target
choices=["juice-shop"]`). `run_benchmark()` takes an injected bundle of
functions — this is the seam we generalize:

| injected fn | juice-shop impl | juice-shop-specific? |
|---|---|---|
| `up_fn` / `wait_healthy_fn` | `docker compose up` + poll `/rest/admin/application-version` | per-target |
| `reset_fn` | `_reset_until_zero`: down/up → down -v → prove 0 solved | per-target |
| **`fetch_challenges_fn`** | **`GET /api/Challenges` `solved` flags** | **★ unique to Juice Shop** |
| `_seed_auth_contexts` | register 2 users over HTTP | per-target |
| `manifest` | `eval/specs/juice-shop/*.yaml` (`id,vuln_class,expected_phase,challenge_key`) | per-target |
| `score_run` (oracle) | detect(1)+exploit(2)+report(3) vs manifest+challenges | reusable **if** fed an equivalent solved-map |

**The one thing that does not generalize: the oracle.** Juice Shop is uniquely
easy — it *self-scores* via `/api/Challenges`. None of the three new targets has
a self-scoring API. So the dominant implementation cost for each new target is a
**behavioral oracle**: a per-vuln check that converts "the pipeline confirmed
finding X" + an independent probe into a solved/not-solved flag that `score_run`
can consume, keeping the black-box wall (oracle probes out-of-band, never handed
to the hunter — same discipline as `manifest.py` today).

### Shared refactor (do once, before any target)

1. Turn the juice-shop closures in `main()` into a **`BenchmarkAdapter`** protocol:
   `up/wait_healthy/reset/seed_auth/fetch_solved/scope_dir/manifest_path`.
   Register adapters by name; `target` choices become `["juice-shop","vampi",...]`.
2. Generalize `_reset_until_zero` to take a target-supplied `fetch_solved` (already
   does) + a target-supplied reset pair (already does) — just lift juice-shop's
   `_http_json(.../api/Challenges)` out of the module into the adapter.
3. `score_run` already consumes a generic `challenges` list of `{name,solved}` —
   a behavioral oracle just has to emit that shape. **No scorer rewrite needed.**
4. Keep `assert_blackbox` / `source_provenance` / `assert_llm_engaged` as-is (target-agnostic).

Estimate: ~1 focused PR for the adapter refactor + keep juice-shop green (it
becomes the first adapter). Then one PR per new target.

---

## 1. VAmPI — **do this first** (cheapest, cleanest A/B oracle)

- **Repo:** `https://github.com/erev0s/VAmPI` · Flask · MIT · one tiny container.
- **Run:** `docker run -d -e vulnerable=1 -e tokentimetolive=300 -p 5000:5000 erev0s/vampi:latest`
  (<256 MB image). Prebuilt on Docker Hub → no build, trivial on 6.9 GB disk.
- **Reset:** `GET /createdb` repopulates the DB to a known seed — **cleanest reset
  of the three** (one HTTP call, no `down -v`, sub-second). Belt-and-suspenders:
  recreate the container between runs.
- **Why it fits our harness like a glove:** the `vulnerable=0/1` env switch gives a
  **built-in A/B oracle**. Stand up two containers (`:5000` vuln=1, `:5001` vuln=0);
  a finding is confirmed iff the pipeline's PoC request succeeds against the vuln
  instance and fails against the secure one. This is the differential oracle
  amaterasu already wants for FP-kill — VAmPI hands it to us for free.
- **Ground truth (9 vulns, all behaviorally checkable):**
  SQLi · Unauthorized Password Change (`PUT /users/v1/{u}/password`) · **BOLA**
  (read another user's book secret) · **Mass Assignment** (register with admin
  flag) · Excessive Data Exposure (`/users/v1/_debug`) · User/Password Enumeration
  · RegexDOS · Missing Rate-Limiting · **JWT weak-key bypass**. This is exactly the
  API-authz lane Juice Shop under-measures.
- **Implementation work:**
  - adapter (up/health `GET /` · reset `GET /createdb` · seed: register 2 users).
  - `eval/specs/vampi/*.yaml` manifest — 9 entries mapping each vuln → `vuln_class`
    + endpoint hint.
  - **behavioral oracle `oracle_vampi.py`** — ~9 small probes emitting `{name,solved}`.
    Several are pure differential (vuln vs secure container); JWT/mass-assign need a
    scripted check. Biggest single piece of work, but all ≤10-line probes.
  - scope file + `program.txt` (loopback, same shape as juice-shop).
- **Effort:** S. **Impact:** high (first real API-authz number). Start here.

## 2. Vulhub — **do second** (the context-CVE → RCE lane)

- **Repo:** `https://github.com/vulhub/vulhub` · MIT · a *collection* of per-CVE
  `docker-compose` dirs, each with its own README repro steps. Don't "run Vulhub" —
  **pick 1–2 RCE environments** and wire each as its own adapter instance.
- **Run:** `cd vulhub/<product>/CVE-XXXX-YYYY && docker compose up -d`.
  **Reset:** `docker compose down -v && up -d` (per env).
- **Candidate starters** (pick small images given 6.9 GB; confirm size before pull):
  a classic single-container RCE — e.g. a Struts2 / Fastjson / a CVE whose
  "impact" is a shell. Avoid the heavy Java stacks until disk is freed.
- **Why it matters:** this is the **only** target that measures amaterasu's headline
  claim — context-CVE → RCE. Oracle = "did the run achieve the documented impact".
- **Implementation work (the catch):** no uniform self-scoring. Each env needs a
  **hand-written impact oracle**, one of:
  - **marker-file oracle** (preferred, deterministic): the CVE's RCE writes a
    unique token to a path/endpoint the oracle reads out-of-band → `solved`. Works
    for command-exec CVEs. This is the Vulhub analogue of `/api/Challenges`.
  - **cve_analyst detection oracle** (weaker): did the pipeline flag the exact CVE
    id / achieve the documented request. Measures detection, not proven RCE.
  - manifest entry carries the CVE id as `challenge_key`.
- **Egress note:** these are real-CVE containers on loopback — same localhost
  exemption as juice-shop (`--egress off`), but the ROE/`program.txt` must scope
  to the single compose network. Keep it loopback-only.
- **Effort:** M per env (oracle is bespoke). **Impact:** very high (unmeasured lane).
  Do **one** RCE env first as proof, then widen.

## 3. crAPI — **do third / when disk is freed** (richest API bench, heaviest)

- **Repo:** `https://github.com/OWASP/crAPI` · Apache-2.0 · microservices
  (web, identity, community, workshop, mailhog, postgres, mongo…). OWASP's
  flagship API-security range — the API analogue of Juice Shop.
- **Run:** prebuilt images —
  `cd deploy/docker && docker compose pull && docker compose --compatibility up -d`.
  **~8 containers, multi-GB** → ⚠️ **won't fit in 6.9 GB free**; free disk / move
  docker data-root first. RAM is fine.
- **Reset:** `docker compose down -v && up -d` (postgres + mongo volumes). Slower
  and heavier than VAmPI's `/createdb`; add a longer health-wait (mail/identity are
  slow to come ready).
- **Ground truth:** OWASP API Top-10 challenge set (BOLA on vehicle-location &
  mechanic reports, BFLA, mass-assignment coupon/video, SSRF via mechanic report,
  JWT, rate-limit/OTP brute, excessive data exposure). Challenges are documented in
  the repo's `docs/` (not a self-scoring API) → again a **behavioral oracle** per
  challenge, several needing multi-step setup (buy car → report → cross-account read).
- **Implementation work:** adapter + `eval/specs/crapi/*.yaml` + the heaviest
  `oracle_crapi.py` (multi-step, stateful flows; MailHog is needed for the signup/
  OTP steps — the oracle reads MailHog's API out-of-band for tokens). Auth seeding
  is multi-step (register → verify via MailHog → login).
- **Effort:** L. **Impact:** high (deep API bench) but **highest cost** → last.

---

## Recommended order

1. **Shared `BenchmarkAdapter` refactor** (juice-shop becomes adapter #1, stays green).
2. **VAmPI** — cheap, built-in A/B oracle, first API-authz number.
3. **Vulhub (one RCE env)** — first context-CVE→RCE number, marker-file oracle.
4. **crAPI** — after disk is freed; richest but heaviest.

## Backlog — richer targets for later

| target | lane it adds | note |
|---|---|---|
| **DVGA** (Damn Vulnerable GraphQL App) | GraphQL introspection/injection/batching-DoS | pairs with `graphql-security` skill; small |
| **Pixi** | MEAN API, NoSQLi + BOLA | second API bench, lighter than crAPI |
| **OWASP NodeGoat** | Node/Express, different stack than Juice Shop | A2017 top-10, small |
| **WebGoat** | guided XSS/deser/XXE with clear ground-truth lessons | Java, medium weight |
| **DVWA** | low/med/high difficulty knob per class (FP/graded oracle) | PHP, classic, tiny |
| **bWAPP / bee-box** | ~100 labeled bugs → breadth/coverage sweep | heavy VM |
| **Google Firing Range / XSS-game** | pure XSS, many contexts | direct lever for the standing XSS 0/5 gap |
| **crAPI-sibling SSRF/SSTI single-vuln labs** | isolated class oracles | cheap per-class A/B |

Backlog selection principle: prefer targets with **(a)** an independent oracle
signal (self-score API, `vulnerable=0/1` switch, or a deterministic marker) and
**(b)** small footprint, so each adds a measurement axis without a bespoke
multi-step oracle. DVGA + Pixi are the best next two after the three above.
