"""Runner: bring up Juice Shop, assert the black-box wall, run the real pipeline,
grade with the oracle, emit a scorecard. All side effects are injected so the
Tier A wiring test runs offline at $0."""
from __future__ import annotations

import argparse
import os
import shutil
import signal
import subprocess
import sys
import time
import gzip
import urllib.request
from urllib.parse import urlsplit
import json
from pathlib import Path

from amaterasu.agent import config
from amaterasu.agent.class_focus import (parse_focus as _parse_focus,
                                         phases_for_focus as _phases_for_focus)
from amaterasu.eval.manifest import load_manifest
from amaterasu.eval.blackbox import assert_blackbox
from amaterasu.eval.oracle_juiceshop import score_run
from amaterasu.eval.scorecard import build_scorecard, write_scorecard
from amaterasu.eval.miss_report import categorize_misses, render_miss_md
from amaterasu.eval.health_report import grade, hunt_outcomes, render_health_md

_HERE = Path(__file__).resolve().parent


def assert_source_provenance(events, *, expect_read: bool) -> bool:
    """The honest black-box/grey-box invariant, from the RUN not the filesystem.
    The orchestrator records one `source_provenance` subsystem event (source_read
    true the moment any target source is read, false under --sandbox / no source).
    The black-box arm asserts expect_read=False (nothing was read); the grey-box
    arm asserts expect_read=True. A missing event means no read happened (False).
    Fail-loud on mismatch — a contaminated baseline must never score silently."""
    read = False
    for e in reversed(events or []):
        d = (e or {}).get("detail") or {}
        if d.get("name") == "source_provenance":
            read = bool(d.get("source_read"))
            break
    if read != expect_read:
        raise AssertionError(
            f"source_read provenance = {read}, expected {expect_read}. "
            + ("black-box baseline was contaminated by a source read"
               if not expect_read else
               "grey-box arm read no source (did --source-dir resolve?)"))
    return read


def assert_llm_engaged(events) -> None:
    """Honesty invariant, sibling of assert_source_provenance: a run whose LLM
    provider hit an UNRECOVERABLE error (402 balance / 401-403 auth) BEFORE it ever
    produced judgment is deterministic-only — every hunt/validate/report capped to
    "" and the scorecard's confirmed/impact-rate is an artifact masquerading as a
    result. Fail-loud BEFORE scoring so a drained-balance baseline never produces a
    number (see project_juiceshop_402_invalid_run — limped to confirmed=0 twice).

    Scope: trips only on a fatal `limit_hit` with NO successful `llm_call` before
    it — the exact dead-on-arrival signature. A LATE fatal (e.g. a 402 at report
    after real hunt judgment already ran, or under --provider hybrid where the
    cheap tier is served by local ollama) does NOT trip it: that run has usable
    findings and is scored normally. A soft turn-cap (fatal False) never trips it.
    Keys on the DeepSeek fatal shape (provider.py:_emit_limit → detail.fatal);
    the ClaudeCodeProvider path degrades to "" without a fatal flag and is not
    covered here."""
    saw_judgment = False
    for e in events or []:
        t = (e or {}).get("type")
        if t == "llm_call":
            saw_judgment = True          # at least one phase got real LLM output
        elif t == "limit_hit":
            d = (e or {}).get("detail") or {}
            if d.get("fatal") and not saw_judgment:
                reason = d.get("reason") or "fatal"
                raise RuntimeError(
                    f"LLM provider fatally exhausted ({reason}) before any judgment "
                    "ran — the run is deterministic-only; aborting before scoring so "
                    "a bogus confirmed=0 scorecard is never written. Fund the "
                    "provider or use --provider ollama, then re-run.")


def source_lead_count(state) -> int:
    """Number of source-miner surface leads across the run's state (source ==
    'source_miner'). Accepts a subdomain state with a top-level `surface`, or a
    mapping of host -> subdomain state."""
    def _count(sub):
        return sum(1 for it in (sub.get("surface") or [])
                   if it.get("source") in ("source_miner", "analog-precise"))
    if isinstance(state, dict) and "surface" in state:
        return _count(state)
    total = 0
    for v in (state or {}).values() if isinstance(state, dict) else []:
        if isinstance(v, dict) and "surface" in v:
            total += _count(v)
    return total


def _compute_misses(*, events, state, challenges, manifest=None):
    return categorize_misses(events=events, state=state, challenges=challenges,
                             manifest=manifest)


def _write_misses(misses, out_dir, date, target):
    (Path(out_dir) / f"{date}-{target}-misses.md").write_text(
        render_miss_md(misses), encoding="utf-8")


def raw_events_archive_path(out_dir, date, target) -> Path:
    """Where the run's raw events are archived. One place so writer and re-scorer
    agree on the name."""
    return Path(out_dir) / f"{date}-{target}-raw-events.jsonl.gz"


def _archive_raw_events(events, out_dir, date, target) -> None:
    """Persist the run's raw events.jsonl (gzipped) beside the scorecard, in the
    durable results dir the next run's reset does NOT wipe.

    Report-only fixes (the miss report / scorer) are post-processing over these
    events, but the eval reset deletes targets/<apex>/events.jsonl at the START of
    every run — so once a run ends there is no raw telemetry left to re-score a fix
    against at $0 (see memory project_eval_resets_raw_telemetry: we could not re-score
    the 71e7b17 full-eval). Archiving here makes any later A/B re-score free and
    deterministic. One event per line, so load_archived_events round-trips it."""
    path = raw_events_archive_path(out_dir, date, target)
    with gzip.open(path, "wt", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev, ensure_ascii=False, default=str) + "\n")


def load_archived_events(out_dir, date, target) -> list[dict]:
    """Read back an archive written by _archive_raw_events — for a $0 re-score of a
    report-only change against a completed run's real telemetry."""
    path = raw_events_archive_path(out_dir, date, target)
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


class _ChallengeSampler:
    """Accumulates solved challenge names (the key score_run/exploited() match on)
    across samples; never raises. Infra only."""

    def __init__(self):
        self.solved: set = set()
        self.last_payload = None

    def sample(self, fetch):
        try:
            payload = fetch()
            names = {c.get("name") for c in payload
                     if c.get("solved") and c.get("name")}
        except Exception:
            return
        self.solved |= names
        self.last_payload = payload

    def merge(self, final):
        base = final if final is not None else self.last_payload
        base = [dict(c) for c in (base or [])]
        have = {c.get("name") for c in base}
        for c in base:
            if c.get("name") in self.solved:
                c["solved"] = True
        for n in sorted(self.solved - have):
            base.append({"name": n, "solved": True})
        return base


def thread_sampler(interval: float = 30.0):
    """Production sampler_fn: polls sample() on a daemon thread until stopped."""
    import threading

    def start(sample):
        ev = threading.Event()

        def loop():
            while not ev.wait(interval):
                sample()
        t = threading.Thread(target=loop, daemon=True)
        t.start()

        def stop():
            ev.set()
            t.join(timeout=5)
        return stop
    return start


def run_benchmark(*, target, spec_path, scope_dir, source_clone, agent_workdir, out_dir, date,
                  up_fn, wait_healthy_fn, reset_fn, run_pipeline_fn, fetch_challenges_fn,
                  read_state_fn, read_events_fn, read_report_fn, pipeline_sha,
                  greybox: bool = False, clock=time.monotonic,
                  sampler_fn=None, class_focus=None) -> dict:
    # assert_blackbox stays as a secondary (filesystem) guard; the real
    # black-box/grey-box honesty invariant is the source_read provenance asserted
    # after the run (see assert_source_provenance). Grey-box deliberately reads the
    # source clone, so the containment guard only runs for the black-box arm.
    if not greybox:
        assert_blackbox(agent_workdir=agent_workdir, scope_dir=scope_dir, source_clone=source_clone)
    manifest = load_manifest(spec_path)
    # Context eval: score ONLY the focused vuln classes. Filtering the manifest
    # scopes everything downstream (score_run, the per-class table, the miss
    # report) to those classes — same family fold the hunt focus uses, so the
    # scored categories line up with what was actually hunted.
    if class_focus:
        from amaterasu.agent.class_focus import in_focus
        manifest = [e for e in manifest if in_focus(e.get("vuln_class"), class_focus)]
        if not manifest:
            raise RuntimeError(f"--only matched no manifest entries (focus={sorted(class_focus)}) "
                               "— check the class slug against eval/specs/juice-shop/*.yaml")
    up_fn()
    wait_healthy_fn()
    reset_fn()
    _dirty = [c.get("name") for c in fetch_challenges_fn() if c.get("solved")]
    if _dirty:
        raise RuntimeError(f"reset unclean: {len(_dirty)} challenges already solved "
                           f"(e.g. {_dirty[:3]}) — aborting to avoid a stale score")
    # Crash-proof measurement: a solved flag is monotonic within a run, so the union
    # of solved challenges across periodic samples survives juice-shop dying mid-run.
    acc = _ChallengeSampler()
    stop = (sampler_fn(lambda: acc.sample(fetch_challenges_fn))
            if sampler_fn is not None else (lambda: None))
    start = clock()
    try:
        run_pipeline_fn()
    finally:
        stop()
    wall = clock() - start
    try:
        final = fetch_challenges_fn()
    except Exception:
        if acc.last_payload is None:
            raise   # nothing was ever measured: stay loud
        print("final challenge fetch failed — scoring from sampled union")
        final = None
    challenges = acc.merge(final)
    state = read_state_fn()
    events = read_events_fn()
    report_text = read_report_fn()
    # Honesty invariant: the black-box arm must have read NO source; the grey-box
    # arm must have read it. Fail-loud before scoring so a contaminated baseline
    # never produces a number.
    assert_source_provenance(events, expect_read=greybox)
    # A fatally-exhausted provider (402/auth) means no real judgment ran — abort
    # before scoring rather than write a misleading confirmed=0 scorecard.
    assert_llm_engaged(events)
    score = score_run(manifest, state, events, challenges, report_text,
                      class_focus=class_focus)
    sc = build_scorecard(score=score, events=events, target=target,
                         pipeline_sha=pipeline_sha, wall_seconds=wall)
    sc["source_leads"] = source_lead_count(state)
    sc["greybox"] = greybox
    write_scorecard(sc, out_dir, date)
    try:   # keep the raw telemetry so any later report-only fix re-scores at $0
        _archive_raw_events(events, out_dir, date, target)
    except Exception as exc:   # archiving must NEVER fail a measured run
        print(f"raw-events archive failed ({exc}) — scorecard already written")
    try:
        _misses = _compute_misses(events=events, state=state, challenges=challenges,
                                  manifest=manifest)
        _write_misses(_misses, out_dir, date, target)
    except Exception as exc:   # a report bug must NEVER fail a measured run
        print(f"miss report failed ({exc}) — scorecard already written")
    try:
        graded = grade(events)
        (Path(out_dir) / f"{date}-{target}-health.md").write_text(
            render_health_md(graded, events=events), encoding="utf-8")
        alarms = [n for n, g in graded.items() if g["status"] in ("DEAD", "ERROR")]
        if alarms:
            print(f"SUBSYSTEM ALARM: {', '.join(alarms)} produced no output "
                  f"despite having input — see the health report")
        # A hunt with no LLM completion was never hunted, so the impact-rate is
        # a floor rather than a measurement — say so on stdout too, not only in
        # the report file an operator may never open.
        _pe = hunt_outcomes(events).get("provider_errors") or 0
        if _pe:
            print(f"PROVIDER ERROR ALARM: {_pe} hunt(s) got no LLM completion — "
                  f"this run's impact-rate is a floor, not a measurement")
    except Exception as exc:
        print(f"health report failed ({exc}) — scorecard already written")
    return sc


# ----- production default I/O (not exercised by the offline wiring test) -----

# A process is an amaterasu orphan if its argv carries one of these — the MCP
# servers and the chrome-devtools-mcp NODE proc all name themselves in argv.
_ORPHAN_NAME_MARKERS = (
    "amaterasu.agent.mcp.memory_mcp_server",
    "amaterasu.agent.mcp.replay_mcp_server",
    "chrome-devtools-mcp",
)
# The headless-chrome CHILD that chrome-devtools-mcp spawns does NOT carry
# "chrome-devtools-mcp" in its own argv (that name is on the node parent), which is
# exactly why the old name-only pkill MISSED the real orphan: a killed prior run left
# that browser alive and it kept re-solving Juice Shop. We catch it by amaterasu's own
# launch signature — the WebRTC-leak-guard flag the MCP registry always sets via
# --chromeArg (the operator's own chrome never carries it), or an eval chrome-profile
# user-data-dir path. Both are specific to an amaterasu launch, so a reap at
# reset-time (before this run's own browser starts) cannot touch an unrelated chrome.
# See memory project_orphaned_browser_mcp_on_kill / project_eval_resets_raw_telemetry.
_ORPHAN_BROWSER_MARKERS = (
    "force-webrtc-ip-handling-policy=disable_non_proxied_udp",
    "user-data-dir=/tmp/chrome-profile",
    "chrome-profile-localhost",
    "chrome-devtools-mcp",
)
_BROWSER_NAME_HINTS = ("chrome", "chromium", "headless_shell")


def _list_procs():
    """[(pid, argv_string)] for every process, via `ps`. Returns [] on any failure
    (ps absent/unsupported) so the reap degrades to a no-op rather than raising —
    telemetry hygiene must never abort the benchmark."""
    try:
        res = subprocess.run(["ps", "-eo", "pid=,args="],
                             capture_output=True, text=True, check=False)
    except (FileNotFoundError, OSError):
        return []
    out = getattr(res, "stdout", None)
    procs = []
    for line in (out or "").splitlines():
        line = line.strip()
        if not line:
            continue
        pid_str, _, args = line.partition(" ")
        try:
            procs.append((int(pid_str), args.strip()))
        except ValueError:
            continue
    return procs


def _is_orphan_cmd(cmd: str) -> bool:
    if any(m in cmd for m in _ORPHAN_NAME_MARKERS):
        return True
    low = cmd.lower()
    if any(b in low for b in _BROWSER_NAME_HINTS) and \
            any(m in cmd for m in _ORPHAN_BROWSER_MARKERS):
        return True
    return False


def _kill_orphan_agents(*, proc_lister=_list_procs, killer=None, self_pid=None):
    """Reap a prior run's orphaned agent subprocesses, by PID. When the orchestrator
    exits (or is KILLED) its MCP servers + headless browser can survive: the MCP
    servers keep the per-target chroma sqlite open (so a later rmtree silently fails
    and STALE already-solved-challenge memory leaks in as false positives), and the
    orphaned browser keeps re-solving Juice Shop over HTTP, which the old name-only
    pkill could not catch because the chrome CHILD proc doesn't name
    chrome-devtools-mcp in its own argv.

    Enumerates procs and kills, by PID: the MCP servers, the chrome-devtools-mcp node
    proc, AND the browser child tied to amaterasu's own launch signature — never THIS
    process, and never a chrome without an amaterasu signature (the operator's own
    browser). Fully injectable (`proc_lister`/`killer`) so it is unit-testable with a
    fake proc list; degrades to a no-op when `ps` is unavailable. Returns the killed
    PIDs. See memory project_orphaned_browser_mcp_on_kill."""
    self_pid = os.getpid() if self_pid is None else self_pid

    def _default_killer(pid):
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass  # already gone / not ours — best-effort

    killer = killer or _default_killer
    killed = []
    for pid, cmd in (proc_lister() or []):
        if pid == self_pid:
            continue
        if _is_orphan_cmd(cmd):
            killer(pid)
            killed.append(pid)
    return killed


def _reset_agent_workdir(workdir: Path, *, reap=None):
    """Guarantee a clean slate before each run: reap orphaned agents (which would
    lock chroma), wipe the apex dir (state.json, events.jsonl AND both memory tiers
    all live under it), then VERIFY it is gone. Raises rather than silently running
    on stale memory — a validation harness must have zero cross-run carryover.

    `reap` defaults to the module-level `_kill_orphan_agents` resolved at CALL time
    (not bound at def time), so a test that monkeypatches `run_eval._kill_orphan_agents`
    is honored."""
    reap = reap or _kill_orphan_agents
    reap()
    target = Path(workdir) / "localhost"
    shutil.rmtree(target, ignore_errors=True)
    if target.exists():
        raise RuntimeError(
            f"eval reset could not wipe {target} — stale memory would leak into this "
            f"run as false positives. An orphaned agent (memory_mcp_server / "
            f"chrome-devtools-mcp) is likely holding chroma's sqlite open; kill it "
            f"and retry.")


def _reset_for_resume(workdir: Path, *, reap=None):
    """Localized resume: KEEP the mapped attack surface (every state.json under the
    apex dir — surface, fingerprint, suspected, the battery brief and its dom-sink
    candidates, param_discovered) so a re-eval reuses the recon/crawl/battery output
    and spends DeepSeek only on the chosen phases. Clear ONLY what would contaminate a
    fresh SCORING pass: events.jsonl (scored per run) and both memory tiers (a prior
    run's solved-challenge memory would read as a false positive). Fail loud if there
    is no mapped surface to resume from — resuming onto nothing would silently run a
    degraded, surface-less hunt and score it as if complete.

    `reap` is resolved at CALL time (like `_reset_agent_workdir`) so a test can inject
    it; it also frees chroma's sqlite before the memory dirs are removed."""
    reap = reap or _kill_orphan_agents
    reap()
    target = Path(workdir) / "localhost"
    if not list(target.rglob("state.json")):
        raise RuntimeError(
            f"--resume: no state.json under {target} to resume from. Run a full eval "
            f"first (without --resume) so the attack surface is mapped and persisted.")
    for ev in target.rglob("events.jsonl"):
        ev.unlink()
    for mem in target.rglob("memory"):
        if mem.is_dir():
            shutil.rmtree(mem, ignore_errors=True)


_EVAL_USERS = [
    ("eval-user-a", "eval-user-a@juice.sh", "evalPassw0rd!A"),
    ("eval-user-b", "eval-user-b@juice.sh", "evalPassw0rd!B"),
]


def _seed_auth_contexts(workdir: Path, base: str = "http://localhost:3000") -> list[str]:
    """Register the eval users over live HTTP and persist their AuthContexts under
    workdir/localhost/sessions so the orchestrator's auth_hunt has live cross-account
    sessions. Black-box: only publicly-registerable credentials, never the source.
    If live auth provisioning fails, this raises and aborts the whole run (rather than
    degrading to an unauth-only measurement), consistent with the harness's other
    fail-loud reset guards — a run that cannot establish its auth contexts must not
    emit a partial-coverage scorecard that reads as complete."""
    from amaterasu.eval.juiceshop_auth import seed_contexts
    return seed_contexts(Path(workdir) / "localhost", base, _EVAL_USERS)


def _reset_until_zero(*, reap, soft, hard, wait, fetch_solved):
    """Bring the target up and PROVE 0 challenges solved before a run starts, so every
    run measures only what THIS run finds — never a challenge left solved by a prior
    run or a lingering exploiter. Reap orphaned agents, soft-reset (down/up); if
    anything is still solved, escalate to a hard reset (down -v); raise if it still
    won't zero. `fetch_solved()` returns the list of currently-solved challenge names."""
    reap()
    for step in (soft, hard):
        step()
        wait()
        if not list(fetch_solved() or []):
            return
    # Still solved after BOTH a soft reset and a `down -v` hard recreate. A container
    # reset cannot stop a HOST-side orphaned chrome-devtools-mcp browser that is
    # re-solving challenges over HTTP as fast as we zero them — only a process reap
    # can, and the first reap may have RACED the orphan (killed the node parent just
    # as it respawned, or missed the browser child the old name-match never caught).
    # So escalate to a final reap-then-recheck before aborting: the real-incident
    # cause (a killed prior run's surviving browser) self-heals here instead of
    # failing the whole benchmark. This is the health-recheck hard gate — if it STILL
    # won't zero, we raise rather than score a contaminated run.
    reap()
    soft()
    wait()
    solved = list(fetch_solved() or [])
    if not solved:
        return
    raise RuntimeError(
        f"could not zero Juice Shop before the run — refusing to start on a "
        f"pre-solved target (a run beginning pre-solved measures nothing). Still "
        f"solved: {solved}. An orphaned chrome-devtools-mcp browser is re-solving "
        f"faster than the reap can kill it — kill it by hand (pkill -9 -f "
        f"chrome-devtools-mcp; pkill -9 -f force-webrtc-ip-handling-policy) and retry.")


DEFAULT_TARGET_BASE = "http://localhost:3000"


def _validated_base(base: str) -> str:
    """The eval base, refused unless it is loopback.

    The port is configurable (`--target-base`) because :3000 is an ordinary
    loopback dev port that may well be taken by something else on the operator's
    box -- but the HOST is not negotiable: _seed_auth_contexts registers real
    credentials over live HTTP, and a non-loopback base would fire those at a
    real target from the bare host IP. Same guard juiceshop_auth applies, asserted
    here too so the refusal happens before the compose up, not after.
    """
    from amaterasu.eval.juiceshop_auth import assert_loopback_base
    assert_loopback_base(base)
    return base


def _compose_env(base: str) -> dict:
    """Environment for `docker compose`, carrying the published host port derived
    from the SAME base the harness polls -- so the container's port and the
    poller's URL cannot drift apart."""
    port = urlsplit(base).port or 3000
    env = dict(os.environ)
    env["JUICE_SHOP_PORT"] = str(port)
    return env


def _default_pipeline_fn(scope_file: Path, workdir: Path, provider: str | None = None,
                         payload_forge: str = "on", crawl: bool = False,
                         recon_strategist: bool = False, verify: str = "off",
                         senior_provider: str = "none", thin_skills: str = "off",
                         sandbox: bool = True, source_dir: str | None = None,
                         target_base: str = DEFAULT_TARGET_BASE,
                         browser_driver: str = "agent-browser",
                         classes: str | None = None,
                         max_hunts: int | None = None,
                         resume: bool = False,
                         from_phase: str | None = None,
                         seed_fn=None):
    def _run():
        # Start each run from a clean agent workdir. The orchestrator resumes
        # state.json and appends events.jsonl; without this, re-runs stack into one
        # trace and the scorecard (scored over accumulated events) is contaminated.
        # This ALSO wipes both memory tiers (they live under workdir/localhost) so a
        # prior run's already-solved-challenge memory can't produce false positives.
        # --resume instead PRESERVES the mapped surface (state.json) and clears only
        # the scoring trace, so a localized re-eval reuses recon/crawl/battery output.
        if resume:
            _reset_for_resume(workdir)
        else:
            _reset_agent_workdir(workdir)
        # Provision live AuthContexts AFTER the wipe, BEFORE the run, so auth_hunt has
        # cross-account sessions to test authenticated surface.
        (seed_fn or _seed_auth_contexts)(workdir, target_base)
        # Context eval: under a class focus, run ONLY the phases that can produce
        # or confirm the focused class — the hunt narrowing alone still pays for
        # cve_analyst / auth_hunt / explore_bot (all LLM, all class-agnostic), so
        # the real budget saving is dropping them. No focus -> full canonical list.
        # Derived from config.PHASES (never a hand-maintained literal) so this
        # harness can't silently drift (see test_phase_wiring_consistency.py).
        _phase_list = _phases_for_focus(_parse_focus(classes), list(config.PHASES))
        # --from <phase>: resume the pipeline from that phase onward, reusing the
        # persisted output of the earlier phases. Validated AFTER focus pruning so a
        # phase the focus already dropped (e.g. cve_analyst under an xss focus) is a
        # loud error, not a silent no-op.
        if from_phase:
            if from_phase not in _phase_list:
                raise RuntimeError(
                    f"--from {from_phase!r}: not among the phases this run would "
                    f"execute ({_phase_list}; focus={classes or 'none'}). Pick one of "
                    f"those, or drop --only.")
            _phase_list = _phase_list[_phase_list.index(from_phase):]
        argv = [sys.executable, "-m", "amaterasu.agent.orchestrator", "localhost",
                "--scope", str(scope_file), "--egress", "off",
                "--phases", ",".join(_phase_list),
                "--auth-transport", "raw",
                "--burp", "off",
                "--unattended",   # no operator present -- auth_hunt must never block
                "--target-base", target_base,
                "--out-dir", str(workdir)]
        # Context eval: focus the HUNT on only the target vuln classes, so the
        # run spends DeepSeek only on them (recon/fingerprint/triage still run).
        if classes:
            argv += ["--classes", classes]
        # Hunt-budget cap — the real cost knob for a focused run. Focusing narrows
        # WHAT is hunted (only the focused class's leads) but a class like injection
        # can still yield dozens of leads, all hunted (the hunt rarely hits the
        # default budget), so the per-lead spend dominates. A small --max-hunts
        # bounds HOW MANY, making a focused run genuinely cheap.
        if max_hunts is not None:
            argv += ["--max-hunts", str(max_hunts)]
        if provider:
            argv += ["--provider", provider]
        # Grey-box vs black-box: --sandbox forbids any source read (honest
        # baseline); --source-dir points the grey-box arm at the source clone.
        if sandbox:
            argv += ["--sandbox"]
        elif source_dir:
            argv += ["--source-dir", str(source_dir)]
        if payload_forge != "on":
            argv += ["--payload-forge", payload_forge]
        # Ablation arms toggle these; the run's own session_start records them, so
        # the health report can tell "disabled" from "enabled and dead".
        if crawl:
            argv += ["--crawl"]
        # Browser driver: only chrome-devtools (CDPBackend) captures request bodies,
        # which the IIV explore_bot body-capture + post-explore_bot IIV battery pass
        # require. explore_bot's default selector prefers Lightpanda (body-blind), so
        # the orchestrator forces a CDP backend for explore_bot when this flag is
        # chrome-devtools (or IIV/battery is on); the flag ALSO drives the crawl /
        # anon-nav backend (agent-browser vs chrome-devtools).
        if browser_driver and browser_driver != "agent-browser":
            argv += ["--browser-driver", browser_driver]
        if recon_strategist:
            argv += ["--recon-strategist"]
        # Swarm-feature ablation arms (S4 verify, S4 lever1 senior-as-Opus, S2 thin
        # cards). Each flips ONE knob so a same-sha A/B isolates its impact-rate delta.
        if verify == "on":
            argv += ["--verify", "on"]
        # Always pass --senior-provider explicitly, even for the "none" sentinel.
        # The orchestrator CLI's own --senior-provider default is "claude-code"
        # (Opus) -- omitting the flag here would silently fall back to THAT
        # default rather than the harness's intended DeepSeek-only "none",
        # inverting the sentinel. (Root-caused 2026-10-21 via cost_report after
        # a "DeepSeek-only" eval run came back $24.86 instead of ~$5-6 because
        # validate+report had been secretly running on Opus.)
        argv += ["--senior-provider", senior_provider]
        env = dict(os.environ)
        if thin_skills == "on":
            env["AMATERASU_THIN_SKILLS"] = "1"   # read by personas.build_context
        subprocess.run(argv, cwd=str(Path(__file__).resolve().parents[2]), check=True, env=env)
    return _run


def _http_json(url: str):
    with urllib.request.urlopen(url, timeout=10) as r:
        return json.loads(r.read().decode())


def _build_argparser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser()
    from amaterasu.eval import adapters
    ap.add_argument("target", choices=adapters.names())
    ap.add_argument("--sha", default="unknown")
    ap.add_argument("--only", default=None,
                    help="context eval: comma list of vuln-class slugs to focus on, e.g. "
                         "'xss' or 'broken-access-control,injection'. Focuses the HUNT on "
                         "only those classes (saves DeepSeek on the rest) AND scores only "
                         "their challenges. Slugs are the eval/specs/juice-shop/*.yaml "
                         "category names; matched family-folded. Absent -> full eval.")
    ap.add_argument("--max-hunts", type=int, default=None,
                    help="cap the hunt budget (passed to the orchestrator). The cost knob "
                         "for a focused run: with --only, a small cap (e.g. 12) bounds how "
                         "many leads are hunted so the run is genuinely cheap. Absent -> the "
                         "orchestrator's own host-scaled budget.")
    # The orchestrator's global --provider default is `hybrid`; the benchmark pins
    # `deepseek` so the impact-rate stays comparable across SHAs. An arm opts into
    # hybrid explicitly with --provider hybrid.
    ap.add_argument("--provider", default="deepseek",
                    choices=["deepseek", "claude-code", "hybrid", "ollama"])
    ap.add_argument("--payload-forge", default="on", choices=["on", "off"])
    ap.add_argument("--crawl", action="store_true",
                    help="deep browser crawl seed surface (ablation arm)")
    ap.add_argument("--browser-driver", default="agent-browser",
                    choices=["agent-browser", "chrome-devtools"],
                    help="browser backend; chrome-devtools is REQUIRED for the IIV "
                         "explore_bot body capture (agent-browser is body-blind)")
    ap.add_argument("--recon-strategist", action="store_true",
                    help="LLM recon theory picking checklist stages (ablation arm)")
    ap.add_argument("--verify", default="off", choices=["off", "on"],
                    help="S4 lever2 adversarial verify before validate (ablation arm)")
    ap.add_argument("--senior-provider", default="none", choices=["none", "claude-code"],
                    help="S4 lever1 route the senior consult to Opus (ablation arm)")
    ap.add_argument("--thin-skills", default="off", choices=["off", "on"],
                    help="S2 inject thin agent-cards + RAG instead of full skills (ablation arm)")
    ap.add_argument("--target-base", default=None,
                    help="loopback origin Juice Shop is published on (default "
                         "http://localhost:3000). Feeds the compose port publish, "
                         "the orchestrator's --target-base and the auth seeding, so "
                         "all three agree. Loopback only.")
    ap.add_argument("--greybox", action="store_true",
                    help="grey-box arm: read the Juice Shop source clone (--source-dir) "
                         "instead of running blind. Default (omitted) is the black-box "
                         "baseline, which runs --sandbox and asserts no source was read.")
    ap.add_argument("--resume", action="store_true",
                    help="localized re-eval: REUSE the attack surface a prior run mapped "
                         "(recon/crawl/battery output persisted in state.json) instead of "
                         "wiping and re-mapping it. Clears only events.jsonl + memory so "
                         "scoring stays fresh. Juice Shop is still reset to zero solved. "
                         "Pair with --from to choose where to resume.")
    ap.add_argument("--from", dest="from_phase", default=None, choices=list(config.PHASES),
                    help="resume the pipeline from this phase onward; earlier phases reuse "
                         "persisted state. E.g. --from hunt re-hunts the mapped surface "
                         "without re-running recon/fingerprint/triage. Honors --only (the "
                         "chosen phase must survive the focus pruning).")
    return ap


def main(argv=None) -> int:
    args = _build_argparser().parse_args(argv)

    from amaterasu.eval import adapters
    adapter = adapters.get(args.target)

    scope_file = adapter.scope_file
    source_clone = adapter.source_clone
    workdir = Path(__file__).resolve().parents[1] / "targets" / "localhost"
    base = _validated_base(args.target_base or adapter.default_base)

    def up_fn():
        adapter.up(base)

    def wait_healthy_fn():
        adapter.wait_healthy(base)

    # The solved-map source: a self-scoring API (juice-shop) or a behavioral oracle
    # closure (new targets) — the adapter decides, the harness samples it the same way.
    fetch_challenges_fn = adapter.make_fetch_challenges(base, workdir)

    def reset_fn():
        # PROVE 0 solved before the run; the adapter owns the soft/hard mechanism
        # (compose down/up, or VAmPI's /createdb). Raises if it will not zero.
        adapter.reset(
            base, reap=_kill_orphan_agents,
            fetch_solved=lambda: [c.get("name") for c in fetch_challenges_fn()
                                  if c.get("solved")])

    def read_state_fn():
        p = workdir / "localhost" / "state.json"
        return json.loads(p.read_text()) if p.exists() else {}

    def read_events_fn():
        # Orchestrator writes events.jsonl under <out-dir>/<apex>/, same level as
        # state.json (verified against a real --out-dir run), not at the out-dir root.
        p = workdir / "localhost" / "events.jsonl"
        return [json.loads(l) for l in p.read_text().splitlines() if l.strip()] if p.exists() else []

    def read_report_fn():
        reps = sorted(workdir.glob("**/report*.md"))
        return reps[-1].read_text() if reps else ""

    sc = run_benchmark(
        target=adapter.name,
        spec_path=adapter.spec_path, scope_dir=scope_file.parent,
        source_clone=source_clone, agent_workdir=workdir, out_dir=_HERE / "results",
        date=time.strftime("%Y-%m-%d"), up_fn=up_fn, wait_healthy_fn=wait_healthy_fn,
        reset_fn=reset_fn,
        run_pipeline_fn=_default_pipeline_fn(scope_file, workdir, provider=args.provider,
                                             payload_forge=args.payload_forge,
                                             crawl=args.crawl,
                                             recon_strategist=args.recon_strategist,
                                             verify=args.verify,
                                             senior_provider=args.senior_provider,
                                             thin_skills=args.thin_skills,
                                             browser_driver=args.browser_driver,
                                             sandbox=not args.greybox,
                                             source_dir=(str(source_clone)
                                                         if args.greybox else None),
                                             target_base=base,
                                             classes=args.only,
                                             max_hunts=args.max_hunts,
                                             resume=args.resume,
                                             from_phase=args.from_phase,
                                             seed_fn=adapter.seed_auth),
        fetch_challenges_fn=fetch_challenges_fn, read_state_fn=read_state_fn,
        read_events_fn=read_events_fn, read_report_fn=read_report_fn, pipeline_sha=args.sha,
        greybox=args.greybox,
        sampler_fn=thread_sampler() if adapter.samples_during_run else None,
        class_focus=_parse_focus(args.only),
    )
    print(f"impact-rate: {sc['impact_rate'] * 100:.0f}%  cost=${sc['cost_usd']:.4f}"
          + (f"  source-leads={sc.get('source_leads', 0)}" if args.greybox else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
