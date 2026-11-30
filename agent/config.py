"""Constants for the amaterasu agent orchestrator."""
from __future__ import annotations

import math
import os
from pathlib import Path

# All package paths resolve relative to this file (cwd-independent) and stay
# inside amaterasu/ — never reach into sibling checkouts that can move/disappear.
_PKG = Path(__file__).resolve().parent.parent          # amaterasu/

ENV_FILE = _PKG / ".env"


def load_env(path: Path = ENV_FILE) -> None:
    """Load `KEY=VALUE` lines from the repo-root `.env` into os.environ without
    overriding already-set vars. Zero-dependency (no python-dotenv); blank lines
    and `#` comments ignored, surrounding quotes stripped. Missing file is a
    no-op. Keeps secrets (DEEPSEEK_API_KEY) out of the shell profile and git."""
    try:
        text = path.read_text()
    except OSError:
        text = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        if key.startswith("export "):
            key = key[len("export "):].strip()
        val = val.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = val
    # Strix drives its own LLM (litellm-style STRIX_LLM + LLM_API_KEY). Auto-derive
    # them from the DeepSeek key so strix's AI runs with zero extra operator setup;
    # explicit values (shell or .env) are never overridden. Runs even with no .env.
    _ds = os.environ.get("DEEPSEEK_API_KEY")
    if _ds:
        os.environ.setdefault("STRIX_LLM", "deepseek/deepseek-flash")
        os.environ.setdefault("LLM_API_KEY", _ds)

TARGETS_DIR = _PKG / "targets"

# --- Lightpanda (default browser backend) ---
# Lightpanda Cloud is the default CDP backend (agent/browser_backend.py,
# get_browser_backend()) — headless, no graphical rendering, ~9x faster/16x
# lighter than Chrome per vendor benchmarks. Free tier = LIGHTPANDA_FREE_HOURS
# browser-hours/month; lightpanda_quota.py tracks local usage against this cap
# and the factory falls back to CDPBackend (chrome-devtools-mcp) once hit —
# Lightpanda Cloud itself also enforces the real limit server-side (a session
# refusal), this local tracker just avoids paying for that failed attempt and
# gives one proactive warning near the ceiling.
#
# NOTE: these env-derived values are read LIVE (os.environ.get), not frozen at
# import time, the same way DEEPSEEK_API_KEY is handled in deepseek/provider.py
# — most of this module's own submodules import config.py (and therefore
# evaluate it) before main() calls load_env(), so a frozen `X = os.environ.get(...)`
# here would almost always see an empty environment.
LIGHTPANDA_WARN_PCT = 0.9          # warn once past 90% of the monthly pool
LIGHTPANDA_STATE_FILE = TARGETS_DIR / ".lightpanda_usage.json"


def lightpanda_token() -> str:
    load_env()
    return os.environ.get("LPD_TOKEN", "")


def lightpanda_region() -> str:
    load_env()
    return os.environ.get("LIGHTPANDA_REGION", "euwest")


def lightpanda_free_hours() -> float:
    load_env()
    return float(os.environ.get("LIGHTPANDA_FREE_HOURS", "10"))


def lightpanda_ws_url(token: str = "", region: str = "") -> str:
    """The CDP websocket endpoint for Lightpanda Cloud. Raises if no token is
    configured (callers must treat that as "Lightpanda unavailable", not crash
    the hunt — see get_browser_backend())."""
    token = token or lightpanda_token()
    region = region or lightpanda_region()
    if not token:
        raise RuntimeError("LPD_TOKEN not set — generate one at console.lightpanda.io")
    return f"wss://{region}.cloud.lightpanda.io/ws?token={token}&browser=lightpanda"

# --- Reasoning-layer memory (Slice 1) ---
RUN_MEMORY_DIRNAME = "run-memory"
TARGET_MEMORY_DIRNAME = "memory"
RUN_MEMORY_COLLECTION = "run_memory"
TARGET_MEMORY_COLLECTION = "target_memory"
RECALL_K = 6                  # top-k returned by a recall
MEMORY_STALE_DAYS = 30        # a TargetMemory hit older than this may be flagged stale

# Specialized agent personas (role .md) + A2 hunting skills, injected into the
# prompt so each dispatched agent gets its persona + the matching skill context.
ROLES_DIR = _PKG / "agent" / "roles"
SKILLS_DIR = _PKG / "arsenal" / "skills"
SKILL_BUDGET_CHARS = 6000          # cap inline skill text to bound prompt size
SKILL_BUDGET_CHARS_DEDICATED = 18000   # a single-class (dedicated) agent gets its one
                                       # skill nearly whole, section-prioritized (Spec 5)
# ── S3: hunt-prompt slim ─────────────────────────────────────────────────────
HUNT_PROMPT_SLIM = False     # flag; False = today's full SKILL_BUDGET_CHARS_DEDICATED
HUNT_SKILL_FIT_CAP = 10000   # when slim on, dedicated-hunt skill text is capped to this


def dedicated_skill_budget(*, slim: bool) -> int:
    """Char budget for a dedicated-hunt skill inject. slim off -> SKILL_BUDGET_CHARS_DEDICATED
    (unchanged); on -> min(SKILL_BUDGET_CHARS_DEDICATED, HUNT_SKILL_FIT_CAP)."""
    if not slim:
        return SKILL_BUDGET_CHARS_DEDICATED
    return min(SKILL_BUDGET_CHARS_DEDICATED, HUNT_SKILL_FIT_CAP)


PHASES = ["recon", "fingerprint", "triage", "battery", "explore_bot", "cve_analyst",
          "hunt", "auth_hunt", "strix_exploit", "validate", "report"]
# explore_bot (Task 8): a cheap, qwen-driven active-exploration mini-bot
# (agent/explore_bot.py) that wanders a few screens then attempts one
# create->view->edit flow, looking for business-logic abuse a deterministic
# scanner wouldn't notice. Runs AFTER battery (both are pre-hunt signal
# producers — battery's is deterministic/seed-only, this one is LLM-driven)
# and BEFORE cve_analyst/hunt, so its surface/suspected output is visible to
# them, same ordering rationale as battery itself. Default-on: its outputs
# are purely advisory (low-confidence `suspected` entries + normally-shaped
# `surface` entries), never auto-confirmed, and a bad host is swallowed by
# the dispatch try/except — same safety posture as every other optional-
# signal phase (see orchestrator.py's "explore_bot" dispatch block).
# strix_exploit (SP-C): commands strix against already-triaged candidates, between
# auth_hunt and validate so its own hypotheses still get the same validate-phase
# re-check as every native one, in the same run. Default-on (2026-10-18): it only
# fires once a candidate/hypothesis already exists (never loose on raw scope), and
# its findings are ingested as scope-audited hypotheses, never auto-confirmed — the
# existing safety net (agent/strix_integration.py) made it safe to stop gating.
# Kept as a list (not folded into PHASES membership checks) so a future genuinely
# opt-in phase has somewhere to go without re-threading the validation below.
OPTIONAL_PHASES: list[str] = []
# --- Fix B: default param-discovery (2026-10-20 lead-quality spec) -----------
# arjun runs against param-LESS mined endpoints (sensitive-first) + the host root,
# and each discovered param is re-matrixed into real xss/sqli leads. Endpoint cap
# (not just host cap) bounds the tool spend on a dense target.
PARAM_DISCOVERY_ENDPOINT_CAP = 20   # max endpoints arjun probes per host per run
PARAM_DISCOVERY_HOST_CAP = 25       # max hosts param-discovery runs on per run

# --- Harvest stage (2026-10-24 request-corpus-pipeline Task 6) --------------
# Archive/active-crawl tools harvest_requests() runs itself (see
# recon_dispatch.py:harvest_requests) to build RequestRecord corpus entries --
# distinct from CONTENT_DISCOVERY_TOOLS (recon_dispatch.py), which only
# produces bare URL -> endpoint-matrix leads, never a RequestRecord. waybackurls
# is reused here (already registered elsewhere) rather than rebuilt.
HARVEST_TOOLS = frozenset({"gau", "katana", "waybackurls"})
# Caps ffuf's per-page discovery pass in harvest_requests(): ffuf runs ONLY on
# paths the harvest already found (never a blind root brute) and only on the
# first FFUF_PAGE_CAP of them per host, so a dense host can't turn one harvest
# pass into an unbounded number of active-fuzz tool calls.
#
# R1 (2026-10-31 ffuf-flood fix): this was 25 while the pacer took ONE token
# per DISPATCH, not per request -- FFUF_PAGE_CAP=25 x a ~2.5k-word wordlist at
# `-rate 60 -t 30` could put ~62,500 requests/host on the wire at >100rps
# against this repo's own RATE_PER_HOST_RPS=2.0, with `paced_waits_s`
# reporting it as 25 acquires. Three things now hold this down together:
# FFUF_PAGE_CAP itself (3, not 25); FFUF_REQUEST_BUDGET_PER_HOST (below),
# charged to the pacer via Pacer.acquire_many BEFORE each dispatch is
# launched, so the pacer's aggregate ceiling actually binds the volume a
# dispatch is ABOUT to put on the wire, not just the one dispatch call; and
# ffuf's own `-rate`/`-t` flags, derived from RATE_PER_HOST_RPS and passed as
# extra_args, so even a process the pacer never saw (a bug, a bypass) is
# still self-throttled near the per-host ceiling. Do not raise this back
# without re-deriving the worst-case math against RATE_PER_APEX_RPS.
FFUF_PAGE_CAP: int = 3
# The requests/sec ffuf's OWN `-rate`/`-t` flags are set to (extra_args,
# derived from RATE_PER_HOST_RPS so the flag and the pacer agree) -- belt and
# suspenders: even a dispatch that somehow never reaches the pacer is still
# self-limited near the per-host ceiling by the tool itself. Kept as its own
# constant rather than re-reading RATE_PER_HOST_RPS at the call site so the
# two can be told apart in a diff if they're ever deliberately split.
FFUF_RATE_RPS: int = 2
FFUF_TIMEOUT_S: int = 300   # must match arsenal/tools.yaml's ffuf `timeout:`
# The pacer-enforced ceiling on ffuf's TOTAL expected request volume against
# one destination host, for the whole harvest call -- charged via
# Pacer.acquire_many, split evenly across however many dispatches that host
# actually gets (up to FFUF_PAGE_CAP).
#
# D7 (Stage-5 correction round): this used to be a flat 600 -- "the real
# worst case A DISPATCH can put on the wire" by its own (correct) comment --
# and was then DIVIDED across up to FFUF_PAGE_CAP dispatches
# (recon_dispatch.py's `per_dispatch_budget`), so the per-HOST total the
# pacer was actually charged was only 600, while FFUF_PAGE_CAP dispatches
# each self-throttled to FFUF_RATE_RPS x FFUF_TIMEOUT_S could really put
# FFUF_PAGE_CAP x 600 = 1,800 requests on the wire -- a 3x under-charge
# (part of the review's measured 1.84x aggregate under-charge, F4/D7).
# The constant now IS the true per-host total across every dispatch that
# host gets, so `// len(bases)` at the call site divides the truth, not a
# single dispatch's figure, back down to a correct per-dispatch share.
FFUF_REQUEST_BUDGET_PER_HOST: int = FFUF_RATE_RPS * FFUF_TIMEOUT_S * FFUF_PAGE_CAP  # 1800
# Caps how many DISTINCT destination hosts ffuf fires against in one harvest
# call (R1 point v) -- independent of the apex-wide pacer ceiling, this is an
# explicit, visible limit on blast radius: a wide-scope apex with hundreds of
# subdomains naming dozens of distinct third-party hosts in their archive
# history must not turn into dozens of parallel active-fuzz campaigns just
# because each one individually fits under FFUF_REQUEST_BUDGET_PER_HOST.
FFUF_DEST_HOST_CAP: int = 5

# D5 (Stage-5 correction round): `recon_dispatch.dispatch_content_discovery_
# stages`' two ACTIVE tools (gobuster, dirsearch -- waybackurls in the same
# CONTENT_DISCOVERY_TOOLS set is a passive archive-API query, not an active
# brute, and stays ungated) were dispatched through a bare `runner_fn` with
# no pacer, no rate/thread cap, and no opt-in gate at all -- reachable from
# the DEFAULT-ON recon strategist during triage, giving a plain-defaults run
# ~9,000-36,000 requests/host at 50-200rps against a third-party target
# (gobuster/dirsearch's own default thread counts, 10/25, with a 180s tool
# timeout and no rate flag). Same treatment ffuf already got in R1: gated
# behind the operator's own `--content-discovery` flag (default off, the
# SAME flag that gates harvest_requests' ffuf pass -- one opt-in for every
# active content-discovery tool in the repo, not two), charged to the pacer
# via `acquire_many` BEFORE each dispatch, and self-throttled by its own
# thread/delay flags derived from RATE_PER_HOST_RPS as belt-and-suspenders.
CONTENT_DISCOVERY_RATE_RPS: int = 2
CONTENT_DISCOVERY_TIMEOUT_S: int = 180   # matches gobuster's AND dirsearch's
                                          # arsenal/tools.yaml `timeout:`
CONTENT_DISCOVERY_REQUEST_BUDGET_PER_HOST: int = (
    CONTENT_DISCOVERY_RATE_RPS * CONTENT_DISCOVERY_TIMEOUT_S)  # 360

# R2 (2026-10-31, same fix round as R1): the archive/crawl pass
# (gau/katana/waybackurls, HARVEST_TOOLS above) was dispatched through a BARE
# `runner_fn` -- no pacer at all, for any of the three tools, on every
# subdomain the harvest touches (including the non-core `other_hosts` batch).
# `katana` is an ACTIVE CRAWLER against the live target (it walks real links/
# forms/JS-referenced endpoints, unlike gau/waybackurls which only query
# third-party archive APIs -- `arsenal/tools.yaml`'s own `avoid_when` says so:
# "Crawls the live app (sends requests)... respect rate limits"), so it is the
# one HARVEST_TOOLS member that needs the same acquire_many-style budget ffuf
# got in R1, not just a single acquire() token.
#
# ARCHIVE_CRAWL_REQUEST_BUDGET_PER_HOST is charged to the pacer (via
# Pacer.acquire_many) before each katana dispatch -- a crawl ceiling, not a
# per-page accounting: katana's own `-d 2` depth + its process timeout
# already bound how far it can walk, this just makes the PACER agree with
# that bound instead of trusting an un-provable "it probably stopped early."
# KATANA_RATE_RPS is passed as katana's own `-rl` (rate-limit, requests/sec)
# extra_args flag, matching RATE_PER_HOST_RPS -- belt and suspenders, same
# reasoning as FFUF_RATE_RPS in R1.
# D7 (Stage-5 correction round): this was 120 -- less than
# `KATANA_RATE_RPS(2) x katana's own tool timeout (180s, arsenal/tools.yaml)
# = 360`, the real worst-case volume one katana dispatch can put on the wire.
# The pacer must be charged what the tool is actually permitted to send, or
# the "declared ceiling" is dishonest by the same gap (F4/D7's review math:
# charged 1,722 vs real 3,160 per host, a 1.84x under-charge). Derived from
# the same two constants the belt-and-suspenders `-rl` flag below already
# uses, so the two can never drift apart again.
KATANA_TIMEOUT_S: int = 180   # must match arsenal/tools.yaml's katana `timeout:`
KATANA_RATE_RPS: int = 2
ARCHIVE_CRAWL_REQUEST_BUDGET_PER_HOST: int = KATANA_RATE_RPS * KATANA_TIMEOUT_S  # 360
# gau/waybackurls hit a third-party archive API (Wayback/CDX/gau's own
# providers), not the target -- they still go through the pacer (so a
# degenerate/malicious archive provider can't be used to flood a target
# indirectly, and so `stats()` has one honest ledger of every dispatch this
# stage makes), but at ONE token each, the ordinary acquire() cost, since
# there is no live-target request volume behind a single archive-API query
# the way there is behind one ffuf or katana dispatch. This asymmetry is
# deliberate -- see harvest_requests' own docstring.
ARCHIVE_API_TOOLS = frozenset({"gau", "waybackurls"})

# --- Battery scenario budget (per host, 2026-10-23 corpus-absorption task) --
# T3 (slice-0 fix wave, 2026-10-31): this used to be 400 while the executor's
# own send cap (agent.battery.executor.DEFAULT_MAX_SCENARIOS) stayed 100 — the
# assembly budget described a number the executor could never reach, so
# ~300 ranked scenarios were ALWAYS silently never attempted on any host
# whose corpus cleared 100 candidates, and a test pinned that waste as
# expected. The assembly budget now EQUALS the executor's send cap (kept as
# a literal, not an import, to avoid a config<->battery.executor import
# cycle — executor.py already imports from config; see
# test_assembled_budget_equals_executor_send_cap for the drift guard) so
# `budget`/`scenarios_assembled` in the emitted telemetry can no longer
# mislead a reader into thinking more scenarios cleared a host than the
# send cap allowed. This is NOT a rate-limit raise: the real per-host send
# ceiling (DEFAULT_MAX_SCENARIOS) is unchanged. It rises only once the
# spec's §9 cross-cutting pacer lands and the send cap itself can safely
# rise. The forge path keeps the OLD 24 cap: every forged scenario costs
# LLM budget (payload_smith), not just send-traffic budget, so it stays
# tight regardless of how big the seed-only budget grows.
BATTERY_SCENARIO_BUDGET = 100
BATTERY_SCENARIO_BUDGET_FORGE = 24

# --- Per-run write cap (Wave-1 IIV lead-gen review, 2026-11-15) ------------
# `BATTERY_SCENARIO_BUDGET`/`DEFAULT_MAX_SCENARIOS` bound total SENDS
# (reads included) per host, never writes specifically -- a host with 150
# write-with-body endpoints could cost 150 real POSTs before that cap ever
# noticed. This is the independent, run-wide ceiling on actual writes
# (`agent.battery.executor.run`'s `write_sent`/`writes_used` ledger):
# small and deliberately so, since every write here is a real,
# minimal-write-declared mutation against a third-party production target
# under ROE (no floods, no DoS). An `invalid-accepted` write-PAIR (option b:
# a sanctioned valid-baseline write + the invalid-primary write) costs 2
# against this same cap.
BATTERY_MAX_WRITES_PER_RUN = 10

# Per-ENDPOINT cap on how many IIV (improper-input-validation) scenarios
# `executor.to_scenarios` binds to ONE endpoint (bug-hunter F3). Each IIV
# scenario is a write-PAIR (2 writes against BATTERY_MAX_WRITES_PER_RUN), and
# one rich endpoint (string + numeric field) could otherwise bind every
# family/variant (7 scenarios = 14 writes > the whole run cap) and starve
# every other endpoint. 3 scenarios = at most 6 writes/endpoint, so a single
# endpoint can never consume the run-wide budget by itself. The 3 are picked
# round-robin ACROSS families in value order (iv_mutate.FAMILY_PRIORITY), so
# the cap trims the lowest-value family/variants, not a whole family.
BATTERY_IIV_MAX_SCENARIOS_PER_ENDPOINT = 3

# --- Cross-cutting rate ceiling (agent/pacer.py, 2026-10-24 corpus task) ---
# Spec §9's ban anti-goal: send_fn, arsenal/runner.py and nuclei's own -rl
# today pace independently, and the corpus pipeline multiplies request
# volume on top of that. These are the single shared defaults every stage
# that sends traffic (probe_corpus, the battery executor, harvest tooling)
# should pass into one Pacer instance per run.
RATE_PER_HOST_RPS: float = 2.0
RATE_PER_APEX_RPS: float = 8.0


def scanner_drive_budget(live_hosts: int) -> int:
    """Fix A: deterministic XSS-scanner (dalfox/xsstrike) drives allowed per run.
    Bounded so an autonomous run can't turn into a bulk scan — one drive per lead,
    reserved under a lock (the hook fires inside the concurrent hunt wave)."""
    return max(2, int(live_hosts or 0))

SPECIALIZED_PER_HOST = 8        # Top-N suspected classes hunted per host (Spec 3:
                                # 3->8; the breadth quota rotates them, so a wider
                                # per-host class set no longer dogpiles tier-1).
MATRIX_CLASSES_PER_ENDPOINT = 4   # max leads emitted per endpoint by endpoint_matrix
# Write-with-body endpoints (POST/PUT/PATCH, non-bulk) carry ONE extra slot reserved for
# `improper-input-validation`: the 4 best classic classes are kept exactly as before and
# IIV is additive on top (never displaces, never sliced). Not a global bump.
MATRIX_CLASSES_PER_WRITE_ENDPOINT = MATRIX_CLASSES_PER_ENDPOINT + 1
                                  # (highest-tier first) so one endpoint can't
                                  # monopolize the surface budget (25).
                                  # Bumped 3->4 2026-07-14 (Spec 2, required for
                                  # additivity): the new deserialization body rule
                                  # gives a state-changing endpoint FOUR tied tier-2
                                  # body/state classes {csrf, sqli, nosqli,
                                  # deserialization}; at cap=3 one classic is dropped
                                  # regardless of rank tuning (structural, not a rank
                                  # bug), regressing sqli/nosqli body coverage. +1
                                  # keeps the classics AND the new class. Broader cap
                                  # calibration remains Spec 3's job.

# Lead `case`s that BYPASS the breadth quota and pop best-first (Spec 3): a
# confirmed CVE (impact-first must not defer it) and a live-spawned pivot (the
# hunt is actively on it — promising continuation). Keys on case, NOT absolute
# priority: a high impact_weight already yields a very negative priority, so a
# priority threshold would wrongly preempt breadth for the most impactful classes.
QUOTA_EXEMPT_CASES = {"cve", "pivot"}

# Lead `case`s that form the LOWEST coverage tier in the breadth quota (Spec 3):
# always-on baseline classes are speculative, so every REAL (non-baseline) unserved
# class gets its coverage slot before any baseline class — a real low-impact seeded
# lead is never starved by a generic baseline probe (impact-first).
BASELINE_COVERAGE_CASES = {"always_on"}

# Classes whose good leads are worth more than one coverage slot: they commonly
# have several injectable endpoints (a param XSS, a body SQLi) and a single
# best-class-first slot lands on a weak root lead, starving the strong ?param=
# leads. Give them K coverage slots before depth. Named by security value, not
# by any target's challenge list.
HIGH_VALUE_CLASSES = frozenset({"xss", "sqli", "idor", "ssrf", "rce", "auth-bypass"})
COVERAGE_SLOTS_HIGH_VALUE = 3

# Distinct endpoint TEMPLATES a class may serve in the coverage phase (pivots.Worklist
# _endpoint_allowance). Each route of a class earns its own bounded slot instead of the
# whole class sharing one. The generic floor bucket (un-classified REST collections,
# where IDOR/BOLA live) gets a larger cap, still bounded so near-zero-priority generic
# leads cannot starve real classes.
COVERAGE_ENDPOINTS_PER_CLASS = 3
COVERAGE_ENDPOINTS_GENERIC = 6

# Distinct ENDPOINTS of one battery-confirmed class that may each earn their own
# escalated hunt (orchestrator's `_escalated_endpoints`). T6/F5 of the Stage-5
# correction round capped this at exactly ONE lead per (host, class): the first
# lead escalated and every later lead of that class was skipped as "proven
# ground". That reads a vuln CLASS as a finding, but a reflected XSS on
# `?q=` and one on `?email=` are two separate vulnerabilities on two separate
# routes -- the 2026-11-04 juice-shop benchmark confirmed xss once, skipped
# every other xss lead, left 4 of 5 xss challenges at `detect`, and starved
# `scanner_drive` of any eligible lead (its one xss hunt had already
# confirmed). Identical re-proof is already prevented by `sd.is_tested(key)`
# (key == url|param|vuln_class), so the thing that actually needs bounding is
# how many DISTINCT endpoints of a proven class may be chased -- not whether
# any second one may be. Each one still carries the battery's escalation brief,
# so F5's real concern (leads 2..N falling into an UNBRIEFED hunt) stays fixed.
ESCALATION_ENDPOINTS_PER_CLASS = COVERAGE_ENDPOINTS_PER_CLASS

TRIAGE_MAX_TURNS = 3            # fast triage agent — low turn budget (cut from
                                  # 8: triage was spending its full budget doing
                                  # hunt-style path enumeration instead of a
                                  # light first pass — see 2026-07-02 spec)
TRIAGE_BATCH_SIZE = 10          # hosts per triage LLM call (was 1 per host)
TRIAGE_BATCH_MAX_TURNS = 2      # single-shot text analysis; +1 turn margin in
                                  # case the model attempts a stray tool call
                                  # despite the no-probing instruction
MAX_HUNTS = 8
HUNT_PER_HOST = 3               # leads allotted per live host when --max-hunts unset
HUNT_SURFACE_BUDGET_CAP = 64    # a single rich host's surface-driven budget clamps
                                # here (Spec 3: 25->40->64). The breadth quota spends the
                                # budget one-per-class first, so it needs room for the
                                # wider vocabulary PLUS depth PLUS the 3-slot high-value
                                # coverage reserve. --max-hunts overrides.
HUNT_BUDGET_CAP = 4000          # global safety ceiling only — compaction (W3) makes
                                # each hunt cheap, so the real limiter is ranked
                                # coverage + no-progress, not a tiny flat cap.

# --- S0 host budget allocation (2026-09-07 spec) -----------------------------
# The hunt budget is divided per host instead of drained by whichever host is
# ordered first. MAX_SHARE is a defense against the ranking heuristic itself:
# better ordering alone only changes WHICH host monopolizes the pool.
HOST_BUDGET_MAX_SHARE = 0.4      # no host may take more than this share of the pool
HOST_BUDGET_MIN_PER_HOST = 1     # every in-scope host gets at least one hunt
# host_value term weights. SENSITIVE > SURFACE is load-bearing: a small host of
# money/PII endpoints must outrank a large brochure site (the privy.io failure).
HOST_VALUE_SURFACE_WEIGHT = 1.0
HOST_VALUE_SENSITIVE_WEIGHT = 2.0
HOST_VALUE_PRODUCT_WEIGHT = 1.5
HOST_VALUE_SIGNAL_WEIGHT = 2.0
REACHABILITY_PROBE_TIMEOUT = 10  # seconds for the one-request host-root probe
REACHABILITY_PROBE_RETRIES = 1   # never abandon a host on a single network hiccup

HUNT_TIMEOUT = 600
SENIOR_TIMEOUT = 300           # senior-consult dispatch wall (s). The senior call runs
                               # on the MAIN thread, OUTSIDE the 780s wave-watchdog, so it
                               # gets its own bound (< HUNT_TIMEOUT) so a hung Opus/senior
                               # subprocess can't stall the whole run. (design §11c Q4)
STRIX_RUN_TIMEOUT = 240        # strix container-agent wall (s). strix drives its own LLM
                               # loop in a subprocess with no watchdog of ours; without this
                               # a mis/unconfigured strix (no key, stuck model) hangs the run.
                               # 240s (was 900): a run not converging to vulnerabilities.json
                               # in minutes is not going to; the cap only trims dead tail.
STRIX_REHUNT_CAP = 3           # max strix findings re-hunted natively per run (ranked by
                               # strix severity). Bounds the cost of promoting strix leads
                               # — only these get a native request/response re-probe.
DS_API_TIMEOUT = 120           # per DeepSeek API request (s); < HUNT_TIMEOUT so the
MCP_CALL_TIMEOUT = 90          # per MCP tool JSON-RPC read (s); loop deadline stays reachable
MCP_CALL_RETRIES = 2           # bounded retries for a slow/transient MCP tool call
MCP_RETRY_BACKOFF = 1.0        # seconds; attempt N sleeps MCP_RETRY_BACKOFF * 2**(N-1)
MCP_LOCK_WAIT = 150            # max wait (s) for the shared session lock. One stdio
                               # session serializes every concurrent hunt thread, so a
                               # wedged call used to park its siblings forever (caught
                               # in a live thread dump). Failing fast is attributable.
MCP_CALL_BUDGET = 480          # total wall clock (s) for one tool call INCLUDING
                               # retries. Without it, arsenal's 420s read x
                               # (MCP_CALL_RETRIES + 1) = 21 min under one lock.
ARSENAL_MCP_CALL_TIMEOUT = 420  # arsenal's own per-tool exec cap already reaches 360s
                                # (nuclei, arsenal/tools.yaml); MCP_CALL_TIMEOUT's 90s
                                # was severing the JSON-RPC pipe long before that inner
                                # budget was ever reachable, then retrying 2x for a
                                # guaranteed-identical timeout (observed live: 273s
                                # wasted per call, exactly 90*3 + backoff). 420s clears
                                # the largest configured per-tool timeout with margin.
CHROME_MCP_CALL_TIMEOUT = 30    # per chrome-devtools-mcp tool call (s). Chrome tools are
                                # interactive and near-instant (navigate, evaluate_script,
                                # take_snapshot); the only way one blocks for the full 90s
                                # MCP_CALL_TIMEOUT is a self-wedge — an open JS dialog
                                # (alert/confirm/prompt) that chrome-devtools-mcp does NOT
                                # auto-dismiss, stalling the follow-up evaluate_script until
                                # the pipe is severed. Capping at 30s (vs 90) cuts each such
                                # wedge ~3x. The dialog auto-dismiss in browser_backend makes
                                # the wedge rare, but this bounds the residual waste.
# DOM-XSS oracle route (_route_dom_xss_leads): drive the live DOM-render oracle over
# the surfaced dom-sink candidates, but BOUNDED. Each non-executing candidate runs the
# full settle-gated payload battery (seconds each), so N candidates x the battery is a
# slow grind — not a hang (the oracle is per-call bounded + dialog-guarded), but it can
# eat many minutes of a run. A wall-clock budget caps the whole route; a candidate cap
# + dedupe keep it from even starting a huge list. Generic, FP-neutral (only bounds HOW
# MANY/LONG, never what confirms).
DOM_ROUTE_BUDGET_S = 300        # whole-route wall-clock cap (s): confirm what it reaches,
                                # then stop — a slow/non-vuln battery grind can't eat the hunt.
DOM_ROUTE_MAX_CANDS = 24        # max distinct dom-sink candidates the oracle drives per call.
                                # MUST NOT be tighter than xss_surface.enumerate_dom_route_candidates'
                                # own surfaced ceiling (cap=24) — a tighter driver cap silently drops
                                # already-surfaced, prioritized candidates (bit DOM-XSS executed=0
                                # 2026-11-29: enumerate front-loads the real reflective sink via
                                # breadth-first ordering, then a 16-cap re-trimmed it back off). The
                                # 300s DOM_ROUTE_BUDGET_S is the real wall-time guard; this cap only
                                # stops a pathological list from even starting.

ARSENAL_TOOL_DEFAULT_TIMEOUT_S = 120   # hard per-tool-subprocess wall cap when
                                        # tools.yaml sets none — replaces today's
                                        # implicit "no timeout at all" default.
                                        # < ARSENAL_MCP_CALL_TIMEOUT (420) so the
                                        # runner's own bound fires first and the
                                        # transport-level 420s is pure backstop.

# SP2 deep-crawl budgets (deterministic; never LLM). See the SP2 design spec §4.
# Per-run page cap = min(CAP, max(FLOOR, PER_HOST * hosts_in_scope)) — caller computes.
CRAWL_MAX_PAGES_FLOOR = 20
CRAWL_MAX_PAGES_PER_HOST = 10
CRAWL_MAX_PAGES_CAP = 200
CRAWL_MAX_DEPTH = 3            # link-crawl depth from each host root
CRAWL_PER_PAGE_REQUESTS = 300  # network-request read cap per navigated page
CRAWL_TIMEOUT_S = 180         # per-host crawl wall-clock; fail-open (partial harvest fed)
SESSION_SEED_TIMEOUT_S = 15    # per-login wall-clock bound for Tier-1 session seeding (agent/login.py)
FLOW_WALK_MAX_CLICKS = 8       # SP2 §4: max clicks per LLM flow-walk plan (per host)

# ── SP3 §4.2 replay instance capture ─────────────────────────────────────────
OBJECT_REF_KEYS = ("id", "uuid", "guid", "ref", "token", "order", "account",
                   "user", "uid", "key", "object", "file", "doc")
MAX_REPLAY_INSTANCES = 40      # per-host cap on captured object-scoped instances
REDACT_QUERY_KEYS = frozenset({"access_token", "id_token", "refresh_token", "sig",
                               "signature", "hmac", "apikey", "api_key", "auth",
                               "password", "passwd", "secret"})

# ── SP3 §4.3 replay + diff ───────────────────────────────────────────────────
BODY_SIM_THRESHOLD = 0.85       # Jaccard cutoff for "response body matches baseline"
DENY_STATUS = frozenset({401, 403, 404})   # a proper access denial
NON_IDEMPOTENT_METHODS = frozenset({"POST", "PUT", "DELETE", "PATCH"})
OWNER_TOKEN_MIN_LEN = 4         # a shorter ref isn't owner-unique enough to prove cross-access

# ── SP3 §4.5 race / concurrency primitives ───────────────────────────────────
RACE_BURST_N = 20               # copies per burst
RACE_TIMEOUT = 10               # seconds, whole burst
REPLAY_EXPECTED_MAX_SUCCESS = 1  # successes above this in a burst = race signal
SEQUENCE_MAX_STEPS = 6          # max steps in an ordered chain
REPLAY_HTTP_TIMEOUT = 20        # seconds, per replayed request through the egress proxy
REPLAY_MAX_CONCURRENCY = RACE_BURST_N   # MUST be >= RACE_BURST_N: a race needs all N
                                        # shots in flight at once; a smaller cap silently
                                        # throttles the window -> race false negatives.
PROBE_MANY_MAX_REQUESTS = 50    # hard cap on probe_many's input list (read-only
                                 # multi-URL probe) — bounds one MCP call's egress fanout
# D4 (Stage-5 correction round, 2026-10-31): T9's jitter (0.05-0.2s between
# entries, ~8 rps, never before the first entry) was reviewed as "minimal
# pacing" but review-pentester.md F3/D4 measured the real cost: with no
# per-run budget, HUNT_SUSPECTED_HI_MAX_TURNS(26) x HUNT_WAVE_WIDTH(4) x
# PROBE_MANY_MAX_REQUESTS(50) is ~5,200 requests/wave at ~32 rps aggregate —
# 4x this repo's other paced tools' per-host ceiling, and the apex-wide
# bucket never saw it at all. The real cross-cutting Pacer lives on the
# sibling `corpus` branch (not importable from here); until that branch
# rebases onto this fix, probe_many gets its OWN conservative interval floor
# (not jitter: a real minimum spacing, enforced process-wide, before EVERY
# send including the first) plus a per-run call budget — both exposed as an
# injectable seam (`probe_many(..., pacer=, budget=)`) so `corpus` can wire
# the real Pacer/budget in at rebase time without another call-site change.
PROBE_MANY_MIN_INTERVAL_S = 0.5   # 2 req/s — matches this repo's other single-
                                   # host tool ceilings (katana/ffuf's -rl/-rate 2)
PROBE_MANY_RUN_BUDGET = 400        # total probe_many sends admitted per
                                   # orchestrator run (process-wide), regardless
                                   # of how many MCP calls/hunt turns spend it
# Per-endpoint replay ceiling (item 6, 2026-11-19). A single auth_hunt agent
# re-hammered ONE already-confirmed endpoint (/rest/products/search sqli) 336
# times with payload variants in a measured run — 68% of the phase's replay
# traffic, 0 conversion. A legitimate cross-account authz test of one endpoint
# is the 3-way own/cross/unauth matrix plus a couple of header/param variations
# = well under 10 replays; 336 is 33x that. 10 keeps every honest variation
# while making a hammer impossible. Enforced process-wide (one replay_mcp_server
# process == one run) across both the `replay` and `probe_many` MCP tools, keyed
# on the normalized (method, templated-path) endpoint so ?q=a / ?q=b and
# /Users/1 / /Users/2 collapse to one bucket. A refused-over-cap replay is
# recorded once (refused: "endpoint-budget-exhausted"), never retried.
REPLAY_PER_ENDPOINT_CAP = 10

# ── SP3 §4.8 authenticated-hunt budget ────────────────────────────────────────
AUTH_HUNT_PER_CONTEXT = 4       # authed hunts allotted per live AuthContext
CRAWL_UNAUTH_MAX_PAGES = 8      # anon nav pass in the standard hunt phase (§4.9) — light

# Per-hunt turn budgets. A hunt is one provider subprocess that runs up to N
# internal turns; each turn re-feeds the agent's growing transcript (incl. full
# tool dumps), so input tokens balloon with turn count. Only real leads earn the
# full budget — a no-signal root probe is capped tight so it can't burn a
# 40-turn session for nothing. (Root cause of the airbnb 6.45M-token hunt.)
HUNT_MAX_TURNS = 40               # full budget: real leads (seed / confirmed-CVE / advice)
HUNT_ROOT_MAX_TURNS = 10          # no-signal generic root probe
HUNT_SUSPECTED_MAX_TURNS = 18     # triage-suspected, low confidence
HUNT_SUSPECTED_HI_MAX_TURNS = 26  # triage-suspected, confidence >= HUNT_CONF_CUT
# Validate is a bounded 7-Q gate re-check of ONE candidate, not open-ended
# discovery, and the deterministic impact/XSS replay evidence is already injected
# into its prompt — so it earns a TIGHT budget, well below a real hunt lead.
# Same ballooning mechanism as hunt (each turn re-feeds the growing transcript):
# left at the default 40, a weak candidate's agentic flail ran up to 41 turns /
# 939K input tokens ($0.27) on a single eventual REJECT, and rejected validates
# cost ~2x confirmed ones (which land at a median of ~5 turns). (Root cause of the
# 2026-10-17 validate cost blow-up: $1.74, ~55% of the run.)
VALIDATE_MAX_TURNS = 15           # gate re-check budget — chops the 19–41 turn reject tail
# Pre-validate primitive dedup: a candidate that is the same technique on a sibling
# resource (same family + bypass signature + parent path) as an already-confirmed
# finding fans out the verdict without a validate LLM call. False = pre-fix behavior.
PRIMITIVE_DEDUP_ENABLED = True
PRIMITIVE_FANOUT_CAP = 5          # free (no-LLM) echoes per primitive before overflow-count
HUNT_ENDPOINT_MAX_TURNS = 20      # a mined/crawled endpoint (js-catalog): a FOCUSED
                                  # probe, not a 40-turn full lead. Progress-gated laps
                                  # still extend one that shows a real signal, so a rich
                                  # SPA worklist covers fast instead of spinning per hunt.
# Intra-session compaction (docs/bounded-hunt-context.md Part B). When on, a hunt's
# turn budget is spent as a chain of short laps instead of one long session: each
# lap starts with a near-empty transcript seeded only by a compact carry-forward
# summary, so transcript growth is bounded to one lap instead of the whole budget.
# Default ON (see W3 / hunt confirm-or-die reform) — measured on real runs;
# --compact-hunt / compaction=False still available to force the old single-
# session path.
HUNT_COMPACTION = True
HUNT_WAVE_WIDTH = 4    # dedicated per-class sub-agents per wave, run concurrently
                       # (real parallelism, PB4c). width=1 remains the byte-equivalent
                       # sequential anchor — still exercised by explicit
                       # monkeypatch(HUNT_WAVE_WIDTH, 1) tests, never deleted. Flipped
                       # to 4 only after: (a) a real width=4 concurrency smoke
                       # (agent/tests/test_wave.py) confirmed shared MCP/provider/
                       # session thread-safety, and (b) the width>1 worker-local lap
                       # gate uses its own candidate-delta-free counter (spec §5), not
                       # a shared-sd read, per final-review Important #1.
# Arsenal MCP session pool: a width>1 wave shares the bridge, so the arsenal
# server gets a POOL of this many independent stdio sessions (own subprocess +
# lock each) instead of one — else sibling hunt threads serialize through one
# lock and McpBusy-timeout at MCP_LOCK_WAIT while one slow tool holds it for
# ARSENAL_MCP_CALL_TIMEOUT. Sized to the wave width (so every wave thread can
# hold one arsenal session), NOT for linear speedup — the single Kali container
# + egress POOL_SIZE cap real concurrency. Kept == HUNT_WAVE_WIDTH by an
# invariant test. Generic servers stay a pool of 1 (behavior unchanged).
ARSENAL_SESSION_POOL_SIZE = HUNT_WAVE_WIDTH

HUNT_WAVE_CAP = 12     # max waves per host before the director stops steering that host
# Wall-clock cap on the TOTAL wait for one wave (run_wave). A hunt already self-bounds
# between turns (run_loop `timeout`=HUNT_TIMEOUT) now that every primitive is bounded
# (API DS_API_TIMEOUT, MCP _read_line, subprocess), so this is the safety net at the
# wave boundary: a lead still running past it is skipped (None) instead of freezing the
# loop. > HUNT_TIMEOUT + one API overhang so a legitimately busy hunt is never cut.
HUNT_WAVE_WALL_S = HUNT_TIMEOUT + DS_API_TIMEOUT + 60   # 780s

# --- Recon-dispatch wave (Part 4 Plan B) -------------------------------------
RECON_DISPATCH_WAVE_WIDTH = 3   # concurrent tool calls per dispatch pass, run_wave-backed.
                                # width<=1 is the byte-equivalent sequential anchor (same
                                # guarantee HUNT_WAVE_WIDTH relies on) -- keep it exercised
                                # by an explicit monkeypatch in tests, never delete the path.
# Wall-clock cap on the TOTAL wait for one dispatch pass (run_wave). Recon tools are
# subprocess-bound (not LLM-API-bound like hunt), so this is sized for a slow
# brute-force pass (shuffledns/gobuster/dirsearch), not HUNT_TIMEOUT/DS_API_TIMEOUT.
RECON_DISPATCH_WAVE_WALL_S = 300.0   # 5 minutes


def director_budget(n_hosts: int) -> int:
    """Bounded director steering calls per run — proportional to host count."""
    return max(1, math.ceil(max(0, n_hosts) / 3))

HUNT_LAP_MAX_TURNS = 10           # turns per lap when compaction is on
# FIX 6: early-cut a lead whose first checkpoint shows no surface. Deterministic
# (not self-report-gated): a lap-0 reply with no reachable surface ends the lead.
HUNT_EARLY_CUT_AFTER_TURNS = 5     # deep-dive recommends ~4-5; 5 chosen (odd
                                    # middle of the range, matches the one
                                    # surf=True capped example's t=10/2 laps)
HUNT_EARLY_CUT_ENABLED = True       # kill switch
# Impact-class-aware early cut (conversion-ceiling fix, 2026-11-21). The flat
# 5-turn first checkpoint above is the TRUE binding budget: on the 19% eval
# (sha 64f95da) ALL 36 capped `no_candidate` leads died at the first lap
# (turns_used==6), never reaching the configured 18/20/26 per-lead budget — and
# 11/12 CONFIRMED findings also closed inside that first lap. So a lead that needs
# >5 turns to turn surface into a candidate (idor cross-account replay, a deser
# chain, a business-logic flow) is force-concluded with a bare "no_candidate"
# before it can — 10 of those 36 had already REACHED surface when cut (momentum,
# not a dead lead; the 14 genuinely-dead leads land in the separate `killed`
# bucket with a rich drop rationale). Fix: give the high-value/impact classes a
# larger first checkpoint so a momentum lead gets room to convert, while every
# other class keeps the aggressive 5-turn cut so cost stays bounded (NOT a global
# budget raise). Names are by security value, target-agnostic; normalized before
# membership so "IDOR"/"NoSQLi"/"ato" match.
HUNT_EARLY_CUT_AFTER_TURNS_IMPACT = 10   # == HUNT_LAP_MAX_TURNS: one full lap
EARLY_CUT_IMPACT_CLASSES = frozenset({
    # IMPACT_CLASSES (forced-consult tier)
    "rce", "ssrf", "auth-bypass", "mfa-bypass", "account-takeover",
    # CONVERTER_CLASSES extras (depth-starved high-ROI converters)
    "idor", "sqli", "info-disclosure",
    # high-value conversion classes observed force-concluded at the checkpoint
    "business-logic", "deserialization", "nosqli", "ssti", "xxe", "xss",
})


def is_early_cut_impact_class(vuln_class) -> bool:
    """True iff a lead's class earns the larger first-lap early-cut checkpoint."""
    if not vuln_class:
        return False
    from amaterasu.agent.vuln_catalog import normalize_vuln_class  # lazy: avoid cycle
    return normalize_vuln_class(str(vuln_class)) in EARLY_CUT_IMPACT_CLASSES


def early_cut_after_for(vuln_class, base):
    """First-lap early-cut checkpoint for a lead. High-value/impact classes earn the
    larger `HUNT_EARLY_CUT_AFTER_TURNS_IMPACT` checkpoint (so a momentum lead is not
    force-concluded at the tight no-signal threshold); every other class keeps `base`,
    the aggressive cut. `base is None` (cut disabled) passes straight through."""
    if base is None:
        return base
    if is_early_cut_impact_class(vuln_class):
        return max(base, HUNT_EARLY_CUT_AFTER_TURNS_IMPACT)
    return base
# A hunt whose verdict reports surface_reached=False tested nothing: a 404 guess, a
# WAF-blocked payload, a dead host. On the 2026-09-01 stripchat run 32 of 40 verdicts
# looked like that and the run still spent its whole budget, ending with 1330 leads
# unhunted. Every this-many consecutive unreachable verdicts the hunt emits an
# `unreachable_streak` telemetry event. Reporting only — the same field also reads
# False for a hunt that cleared an endpoint without recording a probe, so aborting a
# host on it would abandon a rich worklist mid-coverage.
UNREACHABLE_SURFACE_CAP = 6

# Per-lead reachability probe (a POSITIVE signal, the fix the UNREACHABLE_SURFACE_CAP
# comment above asks for — "a reachability probe per lead, not an inference from absent
# telemetry"). Before a hunt LLM is spent on a lead with a concrete path, one GET
# decides worth: a 404/410 (LEAD_ABSENT_STATUSES) is an absent/invented path (the
# /api/front/v1/ guess that left 39% of the 2026-10-17 hunts at surface_reached=False)
# -> skip the hunt; any other status -> the endpoint exists, hunt it; a transport/egress
# failure is inconclusive -> hunt anyway (never skip a lead for OUR transport). Unlike
# the host-root probe this is path-level, so 404 means "gone", not "host up".
HUNT_LEAD_PROBE = True
LEAD_ABSENT_STATUSES = frozenset({404, 410})

# #4 lead clustering: the breadth producers (vuln_class_breadth S1-S5) enqueue many
# near-duplicate leads — /users/1, /users/2, /users/3 are one bug surface, not three,
# yet each cost a full hunt (73 hunts on a single host in the 2026-10-17 run). The
# worklist collapses leads whose endpoint TEMPLATE x vuln_class matches (numeric/UUID/
# hex path segments and query VALUES normalized; distinct resources/versions/classes
# and param NAMES stay separate), hunting one representative per cluster. Off -> only
# the exact-URL dedup applies.
HUNT_LEAD_CLUSTER = True

# --- FIX 5: concretize templated {id} leads before dispatch -----------------
JS_CATALOG_ID_FALLBACK_RANGE = 3   # no known id observed -> try ids 1..N (Juice-
                                    # Shop-shaped small-integer resources are the
                                    # common case; bounded so a template never
                                    # fans out into more than N leads)
KNOWN_ID_MAX_PER_LEAD = 2           # cap on DISTINCT known ids substituted per
                                    # template (an IDOR check wants >= 2 distinct
                                    # concrete ids to prove cross-access; capped
                                    # so a template with many captured instances
                                    # doesn't fan out unboundedly)
LEAD_CONCRETIZE_ENABLED = True      # kill switch; False restores byte-identical
                                    # pre-fix behavior (never strips the
                                    # placeholder) — escape hatch for a
                                    # regression, not a tuning knob

# #2 token reuse: a hunt reuses a cached auth token (agent.session token store) instead
# of re-authenticating — the 2026-10-17 run spent ~18% of its shells (121 curls) on
# re-login. At hunt dispatch the effective session is resolved from the store (a cached
# record fresher than this window wins); on a miss the run's static session seeds the
# store, so every wave/host/resumed lead reuses one record. Freshness window doubles as
# a no-live-probe staleness canary (get_token max_age_s).
HUNT_TOKEN_MAX_AGE_S = 900       # 15 min — reuse a cached token within this age

HUNT_LEAD_LAP_CAP = 10            # hard ceiling on laps a single promising lead may
                                  # earn via 'continue' (Spec 3: 6->10). Laps only
                                  # extend WHILE the lead keeps promoting candidates
                                  # (progress-gated); a stall still dies at
                                  # NO_PROGRESS_CAP, so this spends turns only on
                                  # leads the LLM says are paying off.
# FIX 7: a lead's cumulative lap wall-clock may not exceed one HUNT_TIMEOUT worth,
# however many laps it took (a slow tool call inside a small-turn lap still counts).
HUNT_LEAD_WALL_CAP_S = HUNT_TIMEOUT

# --- Depth/width A/B (2026-10-19 depth-ab experiment) ------------------------
# Arm A = the current default behavior (the baseline control: wave width 4, no
# converter depth floor, no surface gate). Arm B = depth-over-breadth: a narrower
# wave (3, still breadth — never 2) frees budget for a guaranteed depth floor on
# the high-ROI "converter" classes plus an adaptive, target-agnostic surface gate.
# Selected by env AMATERASU_DEPTH_AB_ARM ("A"|"B"); default "A" so a run is
# unchanged unless the arm is flipped — a clean same-sha A/B. Everything below is
# a no-op under arm A, so arm A == main's behavior byte-for-byte.
DEPTH_AB_ARM_DEFAULT = "A"
HUNT_WAVE_WIDTH_ARM_B = 3          # arm B wave width (keeps breadth; not 2)
# Converter classes: high-ROI classes that turn a lead into a confirmed finding
# but get depth-starved by breadth rotation + priority demotion (CLASS_PRIORITY_
# DELTA demotes sqli/idor/info-disclosure). Named by security value, not any
# target's challenge list. In arm B they earn a guaranteed depth floor so a
# promising converter lead is not abandoned shallow.
CONVERTER_CLASSES = frozenset({"auth-bypass", "idor", "sqli", "info-disclosure",
                               "account-takeover"})
CONVERTER_LEAD_LAP_CAP = 16        # arm B: deeper progress-gated lap ceiling for a
                                   # converter lead (vs HUNT_LEAD_LAP_CAP=10).
CONVERTER_MIN_MAX_TURNS = 26       # arm B: per-lead turn-budget floor for a converter
                                   # lead (so a converter is never dispatched shallow).
# Adaptive surface gate (arm B): a (host, vuln_class) whose hunts repeatedly show
# surface_reached=False (its probes keep landing on nonexistent surface) stops
# consuming breadth slots on that host. Keyed on the deterministic surface_reached
# signal, never on class names — target-agnostic by construction.
SURFACE_GATE_DEAD_AFTER = 3        # consecutive surface_reached=False (no candidate)
                                   # hunts of a (host, class) before it is gated off.


def depth_ab_arm() -> str:
    """Active A/B arm ("A" or "B"), from env AMATERASU_DEPTH_AB_ARM; default A."""
    v = (os.environ.get("AMATERASU_DEPTH_AB_ARM") or DEPTH_AB_ARM_DEFAULT).strip().upper()
    return v if v in ("A", "B") else DEPTH_AB_ARM_DEFAULT


def effective_wave_width() -> int:
    """Wave width for the active arm: HUNT_WAVE_WIDTH (A) or the narrower arm-B
    width. The orchestrator calls this instead of reading HUNT_WAVE_WIDTH so the
    arm selection is honored at the one dispatch point."""
    return HUNT_WAVE_WIDTH_ARM_B if depth_ab_arm() == "B" else HUNT_WAVE_WIDTH


def _is_converter(vuln_class) -> bool:
    if not vuln_class:
        return False
    from amaterasu.agent.vuln_catalog import normalize_vuln_class  # lazy: avoid cycle
    return normalize_vuln_class(str(vuln_class)) in CONVERTER_CLASSES


def converter_lead_lap_cap(vuln_class) -> int | None:
    """Arm B: deeper lap cap for a converter class; None = use HUNT_LEAD_LAP_CAP
    (also None under arm A, so the default path is untouched)."""
    if depth_ab_arm() != "B":
        return None
    return CONVERTER_LEAD_LAP_CAP if _is_converter(vuln_class) else None


def converter_max_turns(vuln_class, base: int) -> int:
    """Arm B: raise a converter lead's per-lead turn budget to the floor; `base`
    unchanged under arm A or for a non-converter class."""
    if depth_ab_arm() != "B":
        return base
    return max(base, CONVERTER_MIN_MAX_TURNS) if _is_converter(vuln_class) else base
# Tool-observation cap (DeepSeek path only — we own that tool loop). A single tool
# result is truncated to head+tail before it is appended to the agent transcript,
# so a full page/JSON dump can't balloon context every turn regardless of whether
# the agent honors the ROE. Full output stays available via a re-run with a filter.
TOOL_OBS_CAP_BYTES = 2048   # only truncate observations longer than this
TOOL_OBS_HEAD = 1400        # keep this many leading bytes (curl status/headers live here)
TOOL_OBS_TAIL = 400         # …and this many trailing bytes
# Loop guard: break the worklist after this many consecutive no-progress hunt
# iterations (empty/error LLM result or no new candidate) — stops rate-limit spin
# and unproductive churn from silently burning tokens.
NO_PROGRESS_CAP = 5
# Per-lead consecutive-failure threshold for write-up-assisted injection: after
# this many failed laps on ONE lead, feed a class-matched methodology write-up
# into the next hunt body. Distinct from NO_PROGRESS_CAP, which is a run-wide
# empty-reply spin guard that resets on any activity and cannot see per-lead runs.
WRITEUP_FALLBACK_CAP = 3
# Vendored under amaterasu/dependencies/ so scope checking has no external dep.
SCOPE_CHECKER = _PKG / "dependencies" / "scope_checker.py"

# ── SP4 co-pilot ───────────────────────────────────────────────────────────────
COPILOT_MAX_STEPS = 12          # max autonomous drive actions per hand-off
COPILOT_WALLCLOCK_S = 180       # max wall-clock seconds per hand-off drive

# Per-phase model policy (cost-optimized). Opus (HEAVY) is never an auto phase
# model — it is reserved for the senior consult layer (see consult.py).
# DeepSeek V4 — OpenAI-compatible. Thinking is a per-request flag (default on),
# so cheap phases disable it explicitly. See thinking_for().
# DeepSeek serves exactly two models (verified live against GET /models and the
# official pricing page, 2026-11-04):
#
#   deepseek-flash   DeepSeek-V4.1-Flash-1017  1M ctx, 384K out, vision, 2500 conc.
#   deepseek-v4-pro  DeepSeek-V4-Pro-0813      1M ctx, 384K out, no vision, 500 conc.
#
# Flash is the NEWER model version AND 4.4x cheaper on input / 3.3x on output, so
# it is the default for every tier. Pro is opt-in only (`--model deepseek-v4-pro`).
# `deepseek-v4-flash` is a retired legacy alias — see provider.wire_model().
DS_FLASH = "deepseek-flash"      # every default tier; thinking is a per-request flag
DS_PRO   = "deepseek-v4-pro"     # opt-in only: older, 4.4x/3.3x the price, no vision

# USD price per 1M tokens (input cache-miss, output). The DeepSeek API returns no
# cost, so we compute it from token usage for the cost telemetry / dashboard.
# These are the official PEAK rates (api-docs.deepseek.com/quick_start/pricing,
# read 2026-11-04). Off-peak is exactly half, so charging peak never
# under-reports — the previous values under-charged Pro output by 9.4x.
# Peak hours: 01:00-04:00 and 06:00-10:00 UTC, Mon-Fri (ex. Chinese holidays).
# Unknown models -> cost stays None (not 0).
LLM_PRICING_PER_1M = {
    DS_FLASH: (0.30, 1.20),
    DS_PRO:   (1.32, 3.96),
}

# USD price per 1M cache-hit input tokens — a cached prompt prefix is billed at a
# steep discount off the normal input rate. Official peak rates, same source.
LLM_CACHE_HIT_PER_1M = {
    DS_FLASH: 0.006,
    DS_PRO:   0.044,
}


# Retired DeepSeek ids. Still accepted by the API and billed as Flash, but the
# models behind them are gone and the API echoes back `deepseek-flash`, so we
# canonicalize instead of depending on the alias surviving.
_LEGACY_MODEL_IDS = {"deepseek-v4-flash": DS_FLASH,
                     "deepseek-v4-flash-vision-exp": DS_FLASH}


def wire_model(model: str) -> str:
    """The id DeepSeek actually serves, for a model id as configured here.

    A configured id may carry our own tier marker (`deepseek-flash:cheap`, see
    MODEL_CHEAP) so HybridProvider can still tell the local-eligible cheap tier
    from the bulk tier now that every tier runs on one model. The marker is ours,
    not DeepSeek's: it is stripped before the request, and a retired legacy id is
    canonicalized at the same time. Pricing lookups go through here too, so a
    marked id is never silently unpriced.
    """
    base = (model or "").split(":", 1)[0]
    return _LEGACY_MODEL_IDS.get(base, base)


def llm_cost_usd(model: str, input_tokens: int, output_tokens: int, *,
                 cache_hit_tokens: int = 0) -> float | None:
    """Token cost in USD for a model, or None if the model isn't priced (so the
    dashboard shows '—' rather than a misleading $0.0000). `cache_hit_tokens` (a
    subset of input_tokens) is priced at the cheaper cache-hit rate; the rest of
    input_tokens stays at the normal input rate."""
    wire = wire_model(model)
    price = LLM_PRICING_PER_1M.get(wire)
    if price is None:
        return None
    in_rate, out_rate = price
    input_tokens = input_tokens or 0
    cache_hit_tokens = cache_hit_tokens or 0
    cache_rate = LLM_CACHE_HIT_PER_1M.get(wire, in_rate)
    non_cached = max(input_tokens - cache_hit_tokens, 0)
    return (cache_hit_tokens / 1e6 * cache_rate
            + non_cached / 1e6 * in_rate
            + (output_tokens or 0) / 1e6 * out_rate)

# --- S1 flow capture (2026-09-08 spec) ---------------------------------------
# A recorded flow is an ordered, value-carrying ledger of one business flow
# (cart -> coupon -> checkout). browser-use spends an LLM call per step, so every
# flow is bounded twice: by steps and by dollars. Exceeding either STOPS the flow
# and keeps what was recorded — a truncated flow is still a flow.
FLOW_MAX_STEPS = 40           # driver steps per flow
FLOW_MAX_COST_USD = 0.50      # hard spend ceiling per flow
FLOW_STEP_TIMEOUT_S = 120     # a single driver step that exceeds this is a stall
FLOW_CDP_PORT = 9333          # CDP port our Chrome opens for the sidecar
FLOW_MODEL = DS_FLASH         # DeepSeek drives browser-use, DOM-only (no vision)

# ── Ollama hybrid provider (CHEAP tier only) ─────────────────────────────────
# OpenAI-compatible endpoint: https://github.com/ollama/ollama/blob/main/docs/api.md
OLLAMA_BASE_URL = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434/v1")
OLLAMA_MODEL = os.environ.get("OLLAMA_MODEL", "qwen3.5:2b")
OLLAMA_API_TIMEOUT = 60   # seconds; one attempt, no retry — a stuck/absent local
                          # model must fail fast so HybridProvider falls back to
                          # DeepSeek within the phase's own timeout budget.
                          # 60 (not 45) measured on a 6GB GTX 1660 SUPER against the
                          # real triage prompt distribution (1011 recorded llm_calls,
                          # median 14960 in / 638 out): qwen3.5:2b clears 60% of them
                          # at 45s but 79% at 60s, and saturates after that — the rest
                          # is the p90=56k-token tail no local model here can take.
                          # Worst case is still bounded: 60 + DS_API_TIMEOUT (120) on
                          # fallback = 180s, well inside HUNT_TIMEOUT (600).
OLLAMA_NUM_CTX = int(os.environ.get("OLLAMA_NUM_CTX", "65536"))
OLLAMA_NUM_PREDICT = int(os.environ.get("OLLAMA_NUM_PREDICT", "4096"))
# Live Juice Shop run (2026-07-23, --provider ollama) showed a single hunt lap's
# CUMULATIVE prompt_tokens (summed across its ~10-11 turns, each resending the
# whole growing transcript) reach 140k-172k — the last/largest turn alone was
# plausibly approaching the old 32768 ceiling, which Ollama's native /api/chat
# truncates from the FRONT on overflow with no error (silently drops the
# earliest messages — including the system/skill prompt). 65536 buys real
# margin without exceeding qwen3.5:2b's declared 262144 context_length.
# OLLAMA_CTX_SAFETY_MARGIN is the token budget _complete_ollama refuses to
# cross mid-lap: once one turn's own prompt_tokens gets within this of
# (OLLAMA_NUM_CTX - OLLAMA_NUM_PREDICT) — the real ceiling, since num_ctx bounds
# prompt + generation together — run_loop force-harvests instead of sending
# another turn that risks silent truncation.
OLLAMA_CTX_SAFETY_MARGIN = 4096
# HybridProvider raises a loud provider_health alarm after this many consecutive
# cheap-tier calls fall back from a dead local model to DeepSeek — so a silently
# OOM'd/absent Ollama (every call billed to DeepSeek) is visible in a live run,
# not just in the eval health report.
LOCAL_DEAD_CONSECUTIVE_CAP = 3
# Haiku model id used as the alternate fallback delegate once HybridProvider's
# breaker has latched, for callers that opt into alternate_fallback=True (see
# docs/superpowers/specs/2026-10-21-qwen-active-exploration-bots-design.md,
# "Decisions"). Matches the existing claude-haiku-4-5-20251001 id already used
# by agent/roles/recon.md and agent/roles/report.md.
MODEL_HAIKU_FALLBACK = "claude-haiku-4-5-20251001"

# Tier map. Every default tier runs on DS_FLASH (see the price/version note at
# DS_FLASH): the tiers now differ by THINKING EFFORT, not by model — flash
# supports low/high/max, and thinking_for() hands out high/max only where real
# judgment is required.
#
# MODEL_CHEAP keeps a distinct marker id because HybridProvider routes the local
# Ollama tier on `model == MODEL_CHEAP`. Collapsing it onto the bare flash id
# would hand validate / consult / hunt-on-leads to qwen3.5:2b as well, which is a
# quality regression, not a saving. The marker never reaches the API —
# wire_model() strips it at the single choke point, and llm_cost_usd() prices it
# as flash.
MODEL_CHEAP = DS_FLASH + ":cheap"   # local-tier-eligible; flash on the wire
MODEL_MID   = DS_FLASH              # flash, thinking per thinking_for()
MODEL_HEAVY = DS_FLASH              # flash + thinking(max) via the senior consult

DEFAULT_MODEL = DS_FLASH  # default LLM for phases not explicitly configured

DEFAULT_PROVIDER = "hybrid"   # 3-way: ollama CHEAP tier -> deepseek bulk/fallback
                               # -> opus senior (via --senior-provider). Absent/unstable
                               # ollama degrades to deepseek (see HybridProvider breaker).

PHASE_MODELS  = {"triage": MODEL_CHEAP, "cve_analyst": MODEL_MID,
                 "validate": MODEL_MID, "report": MODEL_CHEAP,
                 "payload_smith": MODEL_MID}
TRIAGE_PRO_HOST_CAP = 10         # triage: at most the top-N hosts by deterministic-
                                  # signal confidence are *eligible* for the pro tier
TRIAGE_PRO_SIGNAL_CUT = 0.5      # …and only if their signal actually clears this bar.
                                  # Default tier is cheap: a small program must not run
                                  # every host on pro just because it's "in the top N".
HUNT_CONF_CUT = 0.6                       # suspected hunt: conf >= CUT -> MID else CHEAP
HUNT_MODEL_SEED  = MODEL_MID              # case 1: external seed_surface
HUNT_MODEL_NOSIG = MODEL_CHEAP            # case 3: root fallback, no signal


def model_for(phase: str, *, case: str | None = None, seed: dict | None = None) -> str:
    """Model id for a phase. For hunt, `case` selects the worklist branch
    ("seed" | "suspected" | "root"); `seed` confidence-tiers the "suspected" case."""
    if phase == "hunt":
        if case == "seed":
            return HUNT_MODEL_SEED
        if case == "root":
            return HUNT_MODEL_NOSIG
        conf = (seed or {}).get("confidence", 0)
        return MODEL_MID if conf >= HUNT_CONF_CUT else MODEL_CHEAP
    return PHASE_MODELS.get(phase, MODEL_MID)


def triage_model_for(*, signal_score: float, in_top: bool,
                     override: str | None = None) -> str:
    """Triage tier for one host. Cheap by default; the pro tier is reserved for a
    host that is both in the top signal band (`in_top`) AND carries a real
    deterministic signal (>= TRIAGE_PRO_SIGNAL_CUT). An explicit --model override
    wins. Stops a small program from running every host on pro."""
    if override:
        return override
    if in_top and signal_score >= TRIAGE_PRO_SIGNAL_CUT:
        return MODEL_MID
    return MODEL_CHEAP


# ── S5: cve_analyst signal tiering ───────────────────────────────────────────
CVE_PRO_ON_SIGNAL = False   # flag; False = cve_analyst always MODEL_MID (today)


def cve_analyst_model(*, has_cve_lead: bool, on_signal: bool, override: str | None) -> str:
    """Model id for cve_analyst. override (from --model) always wins. on_signal off ->
    MODEL_MID (unchanged). on_signal on -> MODEL_MID when a real matched-CVE lead exists,
    else MODEL_CHEAP."""
    if override:
        return override
    if not on_signal:
        return MODEL_MID
    return MODEL_MID if has_cve_lead else MODEL_CHEAP


def hunt_max_turns(*, case: str | None = None, seed: dict | None = None) -> int:
    """Per-hunt internal-turn budget. Bounds the context blow-up of a hunt
    session by giving weak leads fewer turns and real leads the full budget.

    case: "seed"/"cve" (real lead) -> full; "suspected" -> confidence-tiered;
    "root" (no signal) -> tight. Unknown/None -> full (never truncate a lead)."""
    if case == "root":
        return HUNT_ROOT_MAX_TURNS
    if case == "js-catalog":
        return HUNT_ENDPOINT_MAX_TURNS
    if case == "suspected":
        conf = (seed or {}).get("confidence", 0)
        return (HUNT_SUSPECTED_HI_MAX_TURNS if conf >= HUNT_CONF_CUT
                else HUNT_SUSPECTED_MAX_TURNS)
    return HUNT_MAX_TURNS


# Phases/cases that earn thinking mode, with effort. Everything else: disabled.
_THINK_HIGH = frozenset({"validate", "payload_smith"})
_THINK_HUNT_CASES = frozenset({"impact"})   # staged: impact-class hunt leads


def thinking_for(phase: str, *, case: str | None = None, seed: dict | None = None
                 ) -> tuple[bool, str]:
    """(enabled, effort) for a phase. Thinking is reserved for genuine judgment:
    validate, the senior consult, and staged impact-class hunt leads."""
    if phase == "consult":
        return (True, "max")
    if phase in _THINK_HIGH:
        return (True, "high")
    if phase == "hunt" and case in _THINK_HUNT_CASES:
        return (True, "high")
    return (False, "")


# --- Payload forge (payload_smith specialist) -------------------------------
# Vuln classes whose proof depends on a well-crafted, often encoded payload.
PAYLOAD_CLASSES = frozenset({"rce", "command-injection", "deserialization", "xss",
                             "ssti", "sqli", "xxe", "ssrf", "nosqli",
                             "prototype-pollution"})
PAYLOAD_MAX_SCENARIOS = 6          # scenarios injected into one hunt body
PAYLOAD_MAX_VARIANTS_PER_BASE = 3  # encoding variants per base payload
PAYLOAD_MAX_BYTES = 4096           # hard size ceiling for a single payload
PAYLOAD_SLEEP_MAX_S = 10           # a longer sleep is a DoS, not a timing oracle


def forge_budget(live_hosts: int) -> int:
    """LLM forges allowed per run. Cache hits do not consume it."""
    return max(4, int(live_hosts) * 2)


# --- Senior consult layer (opus) ---------------------------------------------
CONSULT_REASONS = frozenset({"blocked", "strong_candidate", "unknown_surface",
                             "needs_chaining"})
CONSULT_PER_LEAD = 1               # max consults per surface item
CONSULT_ROUND_CAP = 2             # reserved upper bound on message rounds per consult
# Classes important enough that a validate-rejected candidate earns one forced consult.
IMPACT_CLASSES = frozenset({"rce", "ssrf", "auth-bypass", "mfa-bypass",
                            "account-takeover", "ato"})

# ── S2: authed-hunt turn budget ──────────────────────────────────────────────
AUTH_HUNT_COMPACT = False   # feature flag; False = today's behavior (full 40-turn budget)
AUTH_HUNT_MAX_TURNS = 14    # per-item cap for NON-impact-class authed items when flag on


def auth_hunt_turns(vuln_class: str | None, *, compact: bool) -> int:
    """Per-item authed-hunt turn budget. compact off -> HUNT_MAX_TURNS (unchanged);
    on -> HUNT_MAX_TURNS for IMPACT_CLASSES, else AUTH_HUNT_MAX_TURNS."""
    if not compact:
        return HUNT_MAX_TURNS
    if vuln_class in IMPACT_CLASSES:
        return HUNT_MAX_TURNS
    return AUTH_HUNT_MAX_TURNS


# --- Act/observe/decide hunt loop -------------------------------------------
PIVOT_DEPTH_CAP = 2          # max hops a pivot chain may grow from an original seed
PROBE_MEMORY_CAP = 20        # per-host ring of recent probe records injected into hunts
THEORY_MAX_SPAWN = 3         # max concrete leads a single Strategist reflection may spawn
# Classes that sort a lead to the front of the worklist (impact-first). Superset of
# IMPACT_CLASSES with the high-value injection classes a pivot commonly surfaces.
PIVOT_PRIORITY_CLASSES = IMPACT_CLASSES | frozenset({"idor", "sqli", "ssti", "xxe"})

# Classes whose `confirmed` verdict must pass a deterministic proof-marker check
# against the agent's attached response (no Python Burp client exists — the check
# is a pure function over data the agent already captured). See agent/verdict.py.
PROOF_REQUIRED = PIVOT_PRIORITY_CLASSES


def impact_weight(vuln_class) -> float:
    """Priority weight for a lead's class: 1.0 if any class is high-value, else 0.0.
    Accepts a string, a list of strings, or None."""
    classes = vuln_class if isinstance(vuln_class, (list, tuple)) else [vuln_class]
    for v in classes:
        if v and str(v).strip().lower() in PIVOT_PRIORITY_CLASSES:
            return 1.0
    return 0.0


# S5 data-driven rebalance: a mild additive priority nudge per class, derived from
# telemetry (55 runs) — confirmed/total convert-rate. Boost underserved high-ROI
# classes (xss 38%, business-logic 26%), demote dogpiling low-ROI ones (sqli 8%,
# info-disclosure 6%, idor 5.6%) and the director-thrash noise class
# (request-smuggling). Additive (not multiplicative) so a near-zero base score
# (e.g. business-logic impact_weight 0.0) still moves. Kept mild (±0.35) so triage
# confidence + impact tier still lead. A class absent here = neutral (0.0).
CLASS_PRIORITY_DELTA: dict[str, float] = {
    "xss": 0.35,
    "business-logic": 0.35,
    "account-takeover": 0.2,
    "sqli": -0.2,
    "info-disclosure": -0.2,
    "idor": -0.2,
    "request-smuggling": -0.3,
}


def class_priority_delta(vuln_class) -> float:
    """Additive priority nudge for a (already-normalized) vuln-class; 0.0 if absent."""
    if not vuln_class:
        return 0.0
    return CLASS_PRIORITY_DELTA.get(str(vuln_class).strip().lower(), 0.0)


def consult_budget(live_hosts: int, cve_analyst_hosts: int = 0) -> int:
    """Proportional opus consult budget per run: max(1, ceil(hosts / 5)).

    `cve_analyst_hosts` — hosts where `run_cve_analyst` actually ran (non-empty
    `candidates` or `fp_products`) — proportionally reduces the budget: a host
    the cheaper cve_analyst phase already triaged needs the senior consult
    less often. Floored at the same max(1, ...) as the base budget."""
    base = math.ceil((live_hosts or 0) / 5)
    reduction = math.floor((cve_analyst_hosts or 0) / 10)
    return max(1, base - reduction)


# --- Strategist (reasoning loop, spec §3) ------------------------------------
STRATEGIST_FLOOR_SECONDS = 60    # min seconds between reflections


def strategist_budget(live_hosts: int) -> int:
    """Proportional reflection budget per run: max(2, ceil(hosts / 3)). Bounded so
    the Strategist never undoes the token savings (spec §3.1)."""
    return max(2, math.ceil((live_hosts or 0) / 3))


DISTILL_MIN_REFLECTIONS = 2   # a run with fewer reflections + no confirmed isn't worth distilling


# --- Recon-Strategist (checklist-depth reasoning, Part 3) --------------------
RECON_STRATEGIST_FLOOR_SECONDS = 45   # min seconds between recon-strategist calls
# Below this many discovered endpoints a host's post-triage surface is "thin": the
# recon-strategist is nudged to propose a deeper passive-URL/param-discovery stage
# (those dispatch without the --content-discovery opt-in). Advisory only.
RECON_THIN_SURFACE_ENDPOINTS = 10


def recon_strategist_budget(live_hosts: int) -> int:
    """Proportional recon-strategist budget per run: max(1, ceil(hosts / 5)).
    Separate from strategist_budget so recon-depth reasoning never competes
    with the hunt Strategist's own budget for the same run."""
    return max(1, math.ceil((live_hosts or 0) / 5))


def compute_hunt_budget(explicit, live_hosts: int, surface_leads: int = 0) -> int:
    """Effective hunt budget. Explicit --max-hunts honored verbatim; unset scales
    with program size (>= one hunt per host) AND with the ranked surface actually
    discovered (>= one hunt per seeded surface lead), floored at MAX_HUNTS, capped
    for safety. Scaling with surface stops a single rich host (e.g. a mined SPA API
    with 55 endpoints) being starved by the flat 1-host floor of 8 — the same way
    the prior flat cap of 40 starved wide programs. The real limiter is ranked
    coverage + no-progress spin-abort, not a tiny global count."""
    from math import ceil
    if explicit is not None:
        return explicit
    host_band = max(MAX_HUNTS, live_hosts, min(HUNT_BUDGET_CAP, ceil(live_hosts * HUNT_PER_HOST)))
    surface_band = min(HUNT_SURFACE_BUDGET_CAP, max(0, surface_leads))
    return min(HUNT_BUDGET_CAP, max(host_band, surface_band))


# pentest-playbook "3-attempt rule": after this many no-progress hunts on ONE lead,
# stop retrying it and emit deterministic lateral-discovery pivots instead.
LEAD_ATTEMPT_CAP = 3
# sibling surface the lateral-discovery checklist probes when a lead is exhausted.
LATERAL_SIBLING_PATHS = ("/admin", "/api", "/internal", "/debug", "/.git/config")


def compute_auth_hunt_budget(explicit, live_contexts: int) -> int:
    """Authenticated-hunt budget, INDEPENDENT of the unauth hunt budget (§4.8), so
    unauth churn can't starve high-impact authenticated testing. 0 live contexts ->
    0 (the phase is inert). Floors at >=1 per live context; explicit override honored
    verbatim; capped by HUNT_BUDGET_CAP for safety."""
    from math import ceil
    if explicit is not None:
        return explicit
    n = max(0, live_contexts)
    if n == 0:
        return 0
    return min(HUNT_BUDGET_CAP, max(n, ceil(n * AUTH_HUNT_PER_CONTEXT)))


# Cap on the residual LLM auth_hunt dispatch. auth_hunt is the single biggest WALL
# sink -- measured at 55% of total run wall (3808s / ~63min) when uncapped at 64 hunts.
# Its marginal yield is near zero (juice-shop, 2 ctx):
#   cap=4  -> hunts 4,  $0.64, 65min, 7/52
#   cap=64 -> hunts 64, $1.32, 116min, 8/52   (60 extra LLM hunts = +1 challenge ~= noise)
# Impact is variance-dominated, so the extra hunts buy wall/cost, not stable impact.
# 10 keeps a fair shot for the productive early hunts while cutting the expensive long
# tail (auth_hunt ~63min -> ~10min, total ~70min). The LLM path is min(auth_budget,
# this); the deterministic replay still runs FIRST, free, skipping a lead it resolves
# strongly. Tune UP only if a controlled same-sha A/B shows auth_hunt actually converts.
AUTH_HUNT_LLM_CAP = 10
