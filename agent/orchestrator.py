"""The impact-first phase machine + CLI. All external deps are injectable."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from concurrent.futures import TimeoutError as FuturesTimeoutError
from pathlib import Path
from urllib.parse import urlparse

from amaterasu.agent import analyst as analyst_mod
from amaterasu.agent import auth_hunt as auth_hunt_mod
from amaterasu.agent import api_version as api_version_mod
from amaterasu.agent import browser_transport as browser_transport_mod
from amaterasu.agent import consult as consult_mod
from amaterasu.agent import copilot_control
from amaterasu.agent import runlock
from amaterasu.agent import session_refresh
from amaterasu.agent import crawl as crawl_mod
from amaterasu.agent import lead_concretize as lead_concretize_mod
from amaterasu.agent import cve_analyst as cve_analyst_mod
from amaterasu.agent import cve_match as cve_match_mod
from amaterasu.agent import msf_match as msf_match_mod
from amaterasu.agent import payload_forge as pf
from amaterasu.agent import scanner_drive as scanner_drive_mod
from amaterasu.agent import technique_kb as tkb
from amaterasu.agent import tool_playbook as tool_playbook_mod
from amaterasu.agent import fingerprint as fingerprint_mod
from amaterasu.agent import recon as recon_mod
from amaterasu.agent import replay as replay_mod
from amaterasu.agent import revocation as revocation_mod
from amaterasu.agent import session_fixation as session_fixation_mod
from amaterasu.agent import subdomain_takeover as subdomain_takeover_mod
from amaterasu.agent import host_budget as host_budget_mod
from amaterasu.agent import session as session_mod
from amaterasu.agent import credentials as credentials_mod
from amaterasu.agent import login as login_mod
from amaterasu.agent import targeturl as targeturl_mod
from amaterasu.agent import impact_validation
from amaterasu.agent import xss_probe
from amaterasu.agent import xss_dom_oracle
from amaterasu.agent import xss_surface
from amaterasu.agent import validate_drain
from amaterasu.agent import race_validation
from amaterasu.agent import triage as triage_mod
from amaterasu.agent import evidence as evidence_mod
from amaterasu.agent.vector_feeder import propose_classes
from amaterasu.agent.endpoint_matrix import endpoint_vuln_classes, url_to_endpoint
from amaterasu.agent.finding_gate import (canonical_finding_class, finding_endpoint,
                                          is_duplicate_finding, find_primitive_match,
                                          primitive_signature, count_primitive_fanouts,
                                          probe_alive)
from amaterasu.agent.vuln_catalog import (always_on_leads, coerce_vuln_class,
                                          normalize_vuln_class)
from amaterasu.agent import class_focus as class_focus_mod
from amaterasu.agent import pivots as pivots_mod
from amaterasu.agent import wave as wave_mod
from amaterasu.agent.blackboard import Apex
from amaterasu.agent.config import (auth_hunt_turns, AUTH_HUNT_COMPACT,
                                     compute_auth_hunt_budget, AUTH_HUNT_LLM_CAP,
                                     compute_hunt_budget,
                                     CRAWL_UNAUTH_MAX_PAGES, CVE_PRO_ON_SIGNAL,
                                     cve_analyst_model,
                                     ESCALATION_ENDPOINTS_PER_CLASS,
                                     IMPACT_CLASSES, LEAD_ATTEMPT_CAP,
                                     MAX_HUNTS,
                                     MODEL_HEAVY, MODEL_MID,
                                     NO_PROGRESS_CAP, OPTIONAL_PHASES, PHASES, PROOF_REQUIRED,
                                     PIVOT_PRIORITY_CLASSES,
                                     PARAM_DISCOVERY_ENDPOINT_CAP, PARAM_DISCOVERY_HOST_CAP,
                                     scanner_drive_budget,
                                    UNREACHABLE_SURFACE_CAP, REACHABILITY_PROBE_TIMEOUT,
                                     HUNT_LEAD_PROBE, HUNT_TOKEN_MAX_AGE_S,
                                     SKILL_BUDGET_CHARS_DEDICATED,
                                     SPECIALIZED_PER_HOST, TARGETS_DIR,
                                     TRIAGE_PRO_HOST_CAP, TRIAGE_BATCH_SIZE, HUNT_COMPACTION,
                                     VALIDATE_MAX_TURNS,
                                     PRIMITIVE_DEDUP_ENABLED, PRIMITIVE_FANOUT_CAP,
                                     HUNT_LAP_MAX_TURNS, HUNT_WAVE_WIDTH, HUNT_WAVE_CAP,
                                     HUNT_EARLY_CUT_AFTER_TURNS, HUNT_EARLY_CUT_ENABLED,
                                     LEAD_CONCRETIZE_ENABLED,
                                     HUNT_WAVE_WIDTH_ARM_B, HUNT_WAVE_WALL_S,
                                     director_budget, hunt_max_turns,
                                     converter_lead_lap_cap,
                                     converter_max_turns, depth_ab_arm,
                                     model_for, thinking_for, triage_model_for)
from amaterasu.agent.dispatch import run_agent
from amaterasu.agent.fallback_provider import FallbackProvider
from amaterasu.agent.hunt_runner import run_hunt
from amaterasu.agent.personas import skill_dir_for
from amaterasu.agent.memory.run_context import RunContext
from amaterasu.agent.memory.live import build_run_memory
from amaterasu.agent.memory.writer import MemoryWriter, NullMemoryWriter
from amaterasu.agent.rank import rank_surface
from amaterasu.agent.scope_gate import ScopeGate, scope_audit
from amaterasu.agent.telemetry import EventLog
from amaterasu.agent.verdict import parse_verdict, proof_check as _proof_check


@dataclass
class RunState:
    """Carrier for one run(): injected config/seams, shared services, and the
    cross-phase mutable state. Built once in run()'s prologue; phases read and
    write it. Mutable cross-phase fields MUST be accessed as rs.<field>."""
    # --- immutable config / injected seams ---
    apex_host: str
    apex: "Apex"
    in_scope: list
    out_scope: list
    phases: list
    provider: object
    senior_provider: object
    senior_model: str | None
    model: str | None
    tier: str
    egress: str
    compaction: bool
    session: dict | None
    runner_fn: object            # already instrumented (_instrument_runner)
    query_fn: object
    vpn_check_fn: object
    seed_surface: list | None
    fingerprint_workers: int
    browser_driver: str
    crawl_anon: bool
    auth_transport: str
    auth_hunt_compact: bool
    always_on: bool
    class_focus: object          # frozenset of focus-family tokens (empty == hunt all)
    recon_strategist_enabled: bool
    param_discovery_enabled: bool
    scanner_drive_enabled: bool
    payload_forge: bool
    sandbox: bool
    context_text: str
    battery_enabled: bool        # run()'s `battery:` flag (renamed to avoid sd.state["battery"])
    battery_send_fn: object
    battery_refresh: bool        # F4: wire the orphaned refresh=True re-battering path
    reachability_send_fn: object
    verify_fn: object
    # --- shared services built in the run() prologue ---
    gate: "ScopeGate"
    elog: "EventLog"
    run_ctx: "RunContext"
    memory_writer: object
    mem_drain: object
    heavy: str
    strategist: object = None
    # --- cross-phase mutable state ---
    mock: bool = False                     # run()'s mock flag; triage re-derives it
    unattended: bool = False               # CI/eval: never block on the operator pause-gate
    policy_gate: object = None             # fail-open default bound pre-triage
    cve_analyst_hosts_ran: int = 0
    max_hunts: int | None = 0              # input budget in; computed budget after hunt setup
    hunts: int = 0
    unhunted: int = 0
    # R1 (ffuf-flood fix): the ONLY thing that may set harvest_requests'
    # `fuzz_ok=True` for core-tier hosts -- off by default (`--content-discovery
    # off`), so an autonomous run never fires ffuf's active wordlist brute at a
    # third-party target without an explicit operator opt-in.
    content_discovery_enabled: bool = False
    # B3b (IIV approach-B, Task 3): the phase-4 battery's own run-wide
    # WriteLedger, stashed here by `_phase_battery` so the post-explore_bot
    # IIV-only pass (`_phase_iiv_explore_battery`) can share it -- a genuine
    # run-wide BATTERY_MAX_WRITES_PER_RUN across BOTH passes, not two
    # independent 10-write budgets. None when `_phase_battery` never ran
    # (e.g. "battery" not in `--phases`); the IIV pass builds its own in
    # that case (see its own docstring for why a dedicated ledger is still a
    # genuine run-wide bound today).
    battery_write_ledger: object = None

    def set_phase(self, phase: str) -> None:
        old = self.apex.state.get("phase")
        self.apex.set_phase(phase)
        self.elog.note_position(phase=phase)
        self.elog.emit("phase_change", phase=phase, detail={"old": old, "new": phase})

    def pick(self, phase, **kw):
        return self.model if self.model else model_for(phase, **kw)


def _session_context_block(session: dict | None) -> str:
    """A prompt block telling the hunt agent to send the authenticated session's
    headers on every request it makes (Burp/MCP), so it acts as the logged-in user."""
    if not session:
        return ""
    from amaterasu.agent.session import header_args
    hdrs = header_args(session)
    if not hdrs:
        return ""
    lines = "\n".join(f"  {h}" for h in hdrs)
    return ("\n# AUTHENTICATED SESSION — send these headers on EVERY request "
            "(you are logged in as this user):\n" + lines + "\n")


CONFIRMED_BRIEF_MAX = 8   # entries; the brief informs the hunter, never floods it


def _confirmed_brief(confirmed: list[dict] | None) -> str:
    """Compact 'do not re-prove these' block for the hunt prompt.

    The hunter had no way to know what was already confirmed, so it kept
    abandoning its assigned lead to re-prove the one bug it had already found —
    five duplicate confirmations in a single run, each costing a full hunt and a
    full validate. Scoped deliberately to RE-PROVING: the same endpoint under a
    different class is still fair game, and so is this lead's own class."""
    rows = []
    for f in (confirmed or [])[:CONFIRMED_BRIEF_MAX]:
        if not isinstance(f, dict):
            continue
        cls = canonical_finding_class(f.get("vuln_class", "")) or "unknown"
        ep = finding_endpoint(f)
        rows.append(f"- {cls} @ {ep}" if ep else f"- {cls}")
    if not rows:
        return ""
    return ("ALREADY CONFIRMED ON THIS TARGET (do not re-prove these):\n"
            + "\n".join(rows) + "\n"
            "If your evidence for THIS lead is one of the above, it is not a new "
            'finding: return {"status":"killed"} naming it, and do not spend more '
            "turns on it. A DIFFERENT class at the same endpoint, or the same class "
            "at a different endpoint, IS still worth proving.\n\n")


def _hunt_body(item: dict, *, carry: str | None = None,
               allow_continue: bool = False, probe_memory: list[dict] | None = None,
               session: dict | None = None, briefing: str = "",
               scenarios: list[dict] | None = None,
               fingerprint: dict | None = None,
               confirmed: list[dict] | None = None) -> str:
    # Retrieval-first (spec §4): no probe_memory dump, no raw intel dump. The
    # hunter PULLS what it needs — analyst hits + prior probes are in RunMemory,
    # reachable via mcp__memory__recall.
    session_block = _session_context_block(session)
    app = str(item.get("app", "") or "").strip()
    app_line = ""
    if app:
        app_line = (f"IDENTIFIED APP (page title): {app!r}. Target THIS product's known "
                    "vulnerability classes; do not infer a different product from generic "
                    "libraries. ")
    seed = item.get("seed")
    seed_line = ""
    # A concretized-id tag (js_api_miner / lead_concretize) is routing metadata, not a
    # triage lead: it has no class/signal to start from, so it must not render an empty
    # "TRIAGE LEAD" block.
    if seed and not seed.get("concretized"):
        seed_line = (f"TRIAGE LEAD (start here): class={seed.get('vuln_class')} "
                     f"signal={seed.get('signal')!r} evidence={seed.get('evidence')!r}. ")
    source_line = ""
    _ev = item.get("evidence")
    if isinstance(_ev, dict) and _ev.get("file"):
        _loc = f"{_ev.get('file')}:{_ev.get('line')}"
        _snip = (_ev.get("snippet") or "").strip()
        _gated = item.get("gated_by")
        _repo = item.get("analog_repo")
        _origin = (f"the upstream OSS `{_repo}` the target runs (analog)"
                   if _repo else "the target's source")
        if item.get("sub_type") == "gated_off":
            _guidance = (
                f"This route is gated by `{_gated}` (server config/flag, OFF by "
                "default) and has no attacker-controlled toggle: the live probe will "
                "404/block. Do NOT treat that as a dead end — record a source-grounded "
                "HYPOTHESIS with this evidence (no live PoC is possible without enabling "
                "the flag), then move on. ")
        else:
            _hint = (f" It is gated by `{_gated}` — find the privilege/param that "
                     "reaches it." if _gated else "")
            _guidance = (
                f"This lead came from reading {_origin} — the sink is real. "
                f"Find the auth/param that reaches it and demonstrate a live PoC.{_hint} ")
        source_line = (f"SOURCE EVIDENCE ({_loc}): {_snip!r}. {_guidance}")
    carry_line = ""
    if carry:
        carry_line = (f"PRIOR PROGRESS (your own carry-forward from the last session) "
                      f"— continue from here, do not restart: {carry} ")
    escalation_line = ""
    if item.get("escalate"):
        _bev = item.get("battery_evidence") or {}
        _otype = _bev.get("otype") or "unspecified"
        _bev_detail = _bev.get("evidence")
        escalation_line = (
            f"BATTERY ESCALATION: {item.get('vuln_class')} at {item.get('url')} is "
            f"ALREADY deterministically confirmed on this host by the battery "
            f"(oracle evidence: {_otype}"
            + (f" — {_bev_detail!r}" if _bev_detail else "") +
            "). Do NOT spend turns re-proving this fact. Your job here is to CHAIN "
            "it to demonstrable impact (e.g. XSS -> session theft/account takeover, "
            "open redirect -> OAuth token leak, info-disclosure -> credential -> "
            "authed surface). ")
    continue_line = ""
    if allow_continue:
        continue_line = (
            "If you are making progress but need more turns (not stuck — just not "
            "done), you may instead return a JSON object "
            '{"status":"continue","carry_forward":"<concise: what you confirmed, '
            'what you ruled out, the exact next request to try>"} and you will '
            "resume with a fresh turn budget. ")
    pull_line = (
        "# ORIENT ONCE, then EXECUTE. You already carry the matching skill and the "
        "arsenal — your turns are for SENDING requests and reading responses, NOT for "
        "searching. Spend AT MOST one orientation step on this lead:\n"
        "- Optionally call mcp__memory__recall(\"<param/host/class>\") ONCE (did a "
        "prior lead die here? a `stale` hit is from an older run — re-check) and/or "
        "mcp__rag__rag_search(\"<tech + vuln_class>\") ONCE to choose your payloads.\n"
        "- Then STOP searching. Do NOT re-query memory or the knowledge base between "
        "payloads — pick the highest-signal payloads for this class and fire them.\n")
    # The forged TEST SCENARIOS block carries its own request budget ("execute these
    # in order, STOP at the first satisfied oracle"); a fixed 2-4 count here would
    # contradict it. Keep exactly one budget instruction in the prompt.
    budget_clause = ("Work the TEST SCENARIOS above in order, read each full "
                     "response, then decide"
                     if scenarios else
                     "Send 2-4 DECISIVE requests, read each full response, "
                     "then decide")
    objective_line = (
        f"# THIS LEAD: prove {item.get('vuln_class')} at {item.get('url')} "
        f"(param={item.get('param')}). {budget_clause}: confirmed / dead / continue. "
        "Do not wander to other classes or endpoints — this lead only.\n")
    # Technique-KB block (all classes, incl. idor/auth-bypass which the forge
    # does not cover): grounded injection points + success oracle + the EXPOSED
    # tool to run. Degrade-safe — empty string when the KB has no match.
    _vc = str(item.get("vuln_class") or "")
    _fp = fingerprint if fingerprint is not None else (item.get("fingerprint") or {})
    _tech = tkb.render_technique_block(tkb.lookup(_vc, _fp, lead=item))
    _rec = tkb.recommend_tools(_vc)
    technique_block = (_tech + "\n") if _tech else ""
    # 1b: the run-it directive is independent of a Technique-KB match.
    rec_line = (f"- RECOMMENDED TOOL (run it): {', '.join(_rec)}\n" if _rec else "")
    # 1: the matching per-tool playbooks (INVOKE/CONFIRM recipes) for this class.
    # Fail-open: any error degrades to no playbook section.
    try:
        _playbooks = tool_playbook_mod.render_playbooks(_vc, _fp)
    except Exception:
        _playbooks = ""
    playbook_section = (
        "\n# TOOL PLAYBOOKS (drive the matching tool to CONFIRM — reflection/detection "
        "is not the finish line):\n" + _playbooks + "\n") if _playbooks else ""
    technique_block += rec_line + playbook_section
    return (session_block +
            _confirmed_brief(confirmed) +
            pf.render_block(scenarios or []) +
            technique_block +
            (briefing + "\n" if briefing else "") +
            objective_line +
            f"{app_line}{seed_line}{source_line}{carry_line}{escalation_line}"
            + pull_line +
            "Send requests with whatever HTTP tool is available: mcp__burp if "
            "present, otherwise mcp__replay__replay (pass a raw-string body) or a "
            "shell `curl -i` — and read the full response. To check many URLs, use "
            "mcp__replay__probe_many in ONE call instead of one mcp__replay__replay "
            "per URL. "
            "A 403/406 whose body or headers name a WAF/edge product (Cloudflare, "
            "Akamai, envoy, Incapsula, Imperva, Sucuri, AWS WAF, etc.) was blocked "
            "at the edge, not by the app — it is NOT evidence the endpoint exists "
            "or that this vuln class applies; keep probing for a real app response "
            "before reporting a finding or surface_reached. "
            "RETURN THE MOMENT YOU HAVE ONE CONFIRMED PoC. One confirmed PoC = a single "
            "decisive request/observation that DEMONSTRATES this class's impact: for "
            "XSS / DOM-XSS that is OBSERVED EXECUTION in a browser (a benign marker, "
            "e.g. document.title, read back via evaluate_script), NOT mere unescaped "
            "reflection; for read-impact classes (SQLi, IDOR, auth-bypass, "
            "info-disclosure) it is one record, row, or schema that proves the read. "
            "A reflected-but-not-executed XSS and an injectable-but-not-dumped SQLi are "
            "leads, not finished PoCs — take the ONE decisive step that demonstrates "
            "impact, then STOP and return that ONE finding with its exact "
            "request+response as proof. Do NOT over-extract (one proof, not a full "
            "dump), wander to other classes or endpoints, or hunt beyond this lead — "
            "one proven, in-scope PoC IS a finding, and a hunt that ends without "
            "returning its proof scores nothing. If you have a real signal but need "
            "more turns to "
            'reach first proof, return {"status":"continue","carry_forward":"<what '
            'you confirmed, what is left, the next request>"} to earn a fresh turn '
            "budget instead of stopping empty. "
            "Return a JSON array of candidate findings, each with "
            "vuln_class, url, poc, proof_note, AND the exact request you sent + the "
            "response you got (fields `request`, `response`) — a confirmed impact-class "
            "finding without an attached response cannot be verified. "
            # The deterministic pivot queue reads reply_data["pivots"]; without this
            # sentence the hunter was never asked for it, so the queue took 26 laps
            # in one run and enqueued nothing.
            "If, while working THIS lead, you noticed other in-scope surface worth "
            "hunting later (an endpoint in a response, a sibling parameter, an "
            "interesting redirect), append ONE MORE element to that same array: "
            '{"pivots":[{"url":..., "param":..., "vuln_class":...}]}. '
            "Do NOT chase them now — report them and stay on this lead. "
            "You also have the curated arsenal via MCP: mcp__arsenal__arsenal_"
            "<tool> (nuclei, dalfox, ffuf, katana, arjun, interactsh-client, "
            "response-differ, byp4xx, jwt_tool, linkfinder, xsstrike, sspp-probe, "
            "cspt-finder, and sqlmap). Drive one to CONFIRM or EXPAND a specific "
            "lead instead of hand-crafting every request. Aggressive tools "
            "(sqlmap) need a `justification` arg and run enumeration-safe — "
            "destructive flags are refused. When a tool's output IS your proof "
            "(a nuclei match, an interactsh callback, a response-differ diff, an "
            "sqlmap injectable confirmation), attach that output as the finding's "
            "`response`, put the observed marker in `proof_note`, and name the "
            "tool in `evidence_tool`. "
            "When you are certain a lead is dead, return "
            '{"status":"killed","kill_reason":"<why>"} instead of a weak guess. '
            f"{continue_line}"
            "If you get stuck WITH real evidence (a concrete signal + what you tried), "
            "you may instead return a consult request object (see your persona) to ask "
            "the senior specialist for help.")


def _validate_body(cand: dict, impact: dict | None = None,
                   xss_evidence: dict | None = None,
                   battery_evidence: dict | None = None,
                   race_evidence: dict | None = None,
                   dom_evidence: dict | None = None) -> str:
    base = (f"Validate this candidate against the 7-Question Gate: {cand}. "
            "Re-test flaky signals. Return JSON "
            '{"confirmed": bool, "severity": str, "poc": str}.')
    block = ""
    if isinstance(impact, dict):
        ids = impact.get("identities_used") or {}
        top = impact.get("top")
        if top:
            verdict_line = (f"verdict: {top.get('vuln_class')} "
                            f"confidence={top.get('confidence')} — {top.get('why')}")
        else:
            verdict_line = "verdict: no unauthorized access observed (own/cross/unauth diff empty)"
        block += (
            "\nDETERMINISTIC REPLAY (authorization diff — ground truth, not a guess):\n"
            f"  identities: owner={ids.get('owner')}, cross={ids.get('other')}\n"
            f"  {verdict_line}\n"
            f"  theory impact_bet: {impact.get('bet_claim','')}\n"
            "Confirm ONLY if this deterministic evidence supports it; an empty/null diff "
            "is grounds to REJECT the claim.")
    if isinstance(xss_evidence, dict):
        _url = xss_evidence.get("probe_url")
        if (xss_evidence.get("reflected") and xss_evidence.get("html_context")
                and xss_evidence.get("executable_context")):
            # unescaped breakout in an executable HTML context = the reflected-XSS
            # PoC bar; no separate "script executed" proof is required to confirm.
            block += (
                "\nDETERMINISTIC REFLECTION PROBE (ground truth, not a guess):\n"
                f"  verdict: an inert context-breaking sequence `\"><xss-MARKER>` "
                f"round-tripped UNESCAPED into an executable text/html context at {_url}\n"
                "This is a demonstrable reflected-XSS injection point — reflected "
                "unescaped in an executable HTML context IS the PoC bar. CONFIRM.")
        elif xss_evidence.get("reflected") and xss_evidence.get("html_context"):
            # reflected unescaped in HTML, but inside a rawtext element or comment —
            # the `<` does not start a tag there, so it is not executable as-is.
            block += (
                "\nDETERMINISTIC REFLECTION PROBE (ground truth, not a guess):\n"
                f"  verdict: marker reflected UNESCAPED at {_url}, but inside an INERT "
                "HTML container (textarea/title/comment/script/style) — not executable as-is\n"
                "Confirm ONLY if you can show a breakout of that container; otherwise REJECT.")
        elif xss_evidence.get("reflected"):
            block += (
                "\nDETERMINISTIC REFLECTION PROBE (ground truth, not a guess):\n"
                f"  verdict: marker reflected UNESCAPED at {_url}, but the response is "
                f"non-HTML (Content-Type: {xss_evidence.get('content_type') or 'unknown'})\n"
                "A `\"><xss-..>` echoed into a non-HTML body is inert. Confirm ONLY if "
                "you can show it reaches an HTML render sink; otherwise REJECT.")
        elif xss_evidence.get("escaped"):
            block += (
                "\nDETERMINISTIC REFLECTION PROBE (ground truth, not a guess):\n"
                "  verdict: marker reflected but HTML-escaped — not vulnerable to this probe\n"
                "An escaped reflection is grounds to REJECT the claim.")
        else:
            block += (
                "\nDETERMINISTIC REFLECTION PROBE (ground truth, not a guess):\n"
                "  verdict: marker never came back — probe param may be wrong, or it's sanitized/dropped\n"
                "A non-reflecting probe is grounds to REJECT the claim.")
    if isinstance(battery_evidence, dict):
        block += (
            "\nDETERMINISTIC BATTERY ORACLE (code-verified, not a guess):\n"
            f"  oracle={battery_evidence.get('otype')} tier={battery_evidence.get('tier')} "
            f"at {battery_evidence.get('url')}\n"
            f"  evidence: {battery_evidence.get('evidence')}\n"
            "A strong battery oracle is deterministic proof this class fires here. "
            "Confirm if it supports the candidate, and use the remaining budget to "
            "escalate impact / chaining BEYOND what the oracle already proved.")
    if isinstance(race_evidence, dict):
        v = race_evidence.get("verdict") or {}
        block += (
            "\nDETERMINISTIC RACE BURST (read-only concurrency probe — ground truth):\n"
            f"  {v.get('why', '')}\n"
            "Confirm ONLY if this shows a genuine race window (confidence=strong); a "
            "no-signal or null burst is grounds to REJECT a race claim.")
    if isinstance(dom_evidence, dict):
        _url = dom_evidence.get("probe_url")
        if dom_evidence.get("executed"):
            # A benign execution-proof payload (an onerror that sets a unique window
            # global to a unique token) actually RAN in the live page — read back
            # out-of-band via Runtime.evaluate (or a real dialog fired). This is
            # OBSERVED EXECUTION, not reflected text, which the server-body
            # reflection probe structurally cannot see on a SPA.
            block += (
                "\nDETERMINISTIC DOM-RENDER PROBE (live-execution ground truth, not a guess):\n"
                f"  verdict: a benign execution-proof marker EXECUTED in the live page at "
                f"{_url} — its injected handler set a unique window global that was read "
                "back via the browser JS context (a real execution side-effect, not "
                "reflected text)\n"
                "This is observed client-side execution — the client-side/DOM-XSS PoC bar, "
                "which the server-body reflection probe cannot see on a SPA. CONFIRM.")
        else:
            block += (
                "\nDETERMINISTIC DOM-RENDER PROBE (live-execution ground truth, not a guess):\n"
                f"  verdict: the benign marker did NOT execute in the live page at {_url} "
                "(no execution side-effect observed — the global was never set). The marker "
                "merely appearing as reflected DOM text is NOT execution.\n"
                "A marker that does not execute in the live page is grounds to REJECT a "
                "client-side/DOM-XSS claim.")
    return base + block if block else base


def _safe_agent_id(elog, role: str, host: str | None) -> str | None:
    """elog.next_agent_id(role, host), tolerating a minimal elog test double that
    doesn't implement it. Telemetry identity is purely additive — a unit test's
    hand-rolled stub elog must keep working unchanged, so a missing method
    degrades to no identity rather than raising."""
    fn = getattr(elog, "next_agent_id", None)
    return fn(role, host) if fn is not None else None


def _validate_candidate(cand, *, sub, parent, in_scope, gate, provider, pick,
                        think, elog, sd, strategist, identities, replay_send_fn,
                        battery_evidence: dict | None = None,
                        dom_oracle_fn=None) -> bool:
    """Run the deterministic impact check (authz-class only), inject its verdict as
    evidence into the 7-Q gate, and promote on a confirmed + in-scope result. Returns
    True when the candidate was promoted. The 7-Q gate still owns the final decision;
    impact_check is deterministic evidence only, and None → pure-LLM validate."""
    # Telemetry identity (additive): one agent_id per validate call, tagging every
    # event this function emits (parent stays the caller's existing chain — the
    # hunt reasoning event id, or None for a residual-drain call).
    _agent_id = _safe_agent_id(elog, "validate", sub["host"])
    # Dedup BEFORE spending the validate LLM. The gate used to run only inside
    # sd.confirm(), i.e. after a full validate call, an impact check and (for impact
    # classes) a forced senior consult had already been paid for — one run re-proved
    # the same login SQLi five times, from five unrelated leads.
    _confirmed = list((getattr(sd, "state", {}) or {}).get("confirmed") or [])
    if is_duplicate_finding(cand, _confirmed):
        elog.emit("finding_deduped", host=sub["host"], phase="validate", parent=parent,
                  agent_id=_agent_id,
                  detail={"vuln_class": canonical_finding_class(cand.get("vuln_class", "")),
                          "confirmed": False, "reason": "duplicate_of_confirmed",
                          "endpoint": finding_endpoint(cand)})
        if isinstance(cand, dict):
            cand["_validated"] = True   # resolved — do not re-drain it next run
        return False
    if PRIMITIVE_DEDUP_ENABLED:
        # Second, narrower layer: the same technique (family + bypass signature +
        # parent path) on a sibling resource as an already-confirmed finding. The
        # verdict fans out with no validate LLM call, but only after a scope audit
        # and a read-only reachability probe of this candidate's own PoC.
        _match = find_primitive_match(cand, _confirmed)
        if _match is not None and scope_audit(str(cand.get("poc") or "") + " "
                                              + str(cand.get("url") or ""), gate):
            # cand's own PoC touches an out-of-scope host (layer 3, CLAUDE.md) —
            # never fan this one out. Fall through to the unchanged real-validate
            # path below, which enforces the identical touched_out check on its
            # own output and will refuse to promote it there too.
            _match = None
        if _match is not None and not probe_alive(cand, scope_gate=gate,
                                                   send_fn=replay_send_fn):
            # Technique matches, but THIS resource doesn't reply alive (404/
            # refused/etc) — the primitive doesn't prove this instance exists.
            # Fall through to the real validate call instead of either promoting
            # a dead resource or silently discarding it.
            _match = None
        if _match is not None:
            _sig = primitive_signature(cand)
            if count_primitive_fanouts(_sig, _confirmed) >= PRIMITIVE_FANOUT_CAP:
                # Cap reached: do NOT silently drop the instance (that would
                # reproduce the under-counting risk for per-resource scoring).
                # Record it as overflow on the canonical finding instead; still
                # zero LLM cost.
                _match["_primitive_fanout_overflow"] = _match.get("_primitive_fanout_overflow", 0) + 1
                sd.save()
                elog.emit("finding_deduped", host=sub["host"], phase="validate", parent=parent,
                          agent_id=_agent_id,
                          detail={"vuln_class": canonical_finding_class(cand.get("vuln_class", "")),
                                  "confirmed": False, "reason": "primitive_fanout_capped",
                                  "endpoint": finding_endpoint(cand),
                                  "canonical_endpoint": finding_endpoint(_match)})
                if isinstance(cand, dict):
                    cand["_validated"] = True
                return False
            echo = {"vuln_class": _match.get("vuln_class"),
                    "severity": _match.get("severity", "unknown"),
                    "poc": cand.get("poc"), "evidence": cand.get("evidence", ""),
                    "_primitive_of": _match.get("poc"), "_primitive_fanout": True}
            added = sd.confirm(echo)
            elog.emit("primitive_fanout", host=sub["host"], phase="validate", parent=parent,
                      agent_id=_agent_id,
                      detail={"vuln_class": echo["vuln_class"], "confirmed": added,
                              "primitive_signature": list(_sig),
                              "endpoint": finding_endpoint(cand),
                              "canonical_endpoint": finding_endpoint(_match)})
            if isinstance(cand, dict):
                cand["_validated"] = True
            return added
    theory = getattr(strategist, "current_theory", None) if strategist else None
    impact = None
    # Record the subsystem on EVERY candidate, including the skips. Grading it by
    # the impact_check event alone made a broken class matcher indistinguishable
    # from "no authz candidate arrived" — it stayed dead across two measured runs.
    _skip = impact_validation.skip_reason(cand, identities=identities,
                                          send_fn=replay_send_fn)
    elog.subsystem("impact_validation", host=sub["host"], phase="validate",
                   agent_id=_agent_id, parent=parent,
                   vuln_class=str(cand.get("vuln_class") or "")[:80],
                   ran=_skip is None, skipped=_skip or "")
    if _skip is None:
        impact = impact_validation.impact_check(
            cand, theory=theory, identities=identities,
            scope_gate=gate, send_fn=replay_send_fn)
        if impact is not None:
            elog.emit("impact_check", host=sub["host"], phase="validate", parent=parent,
                      agent_id=_agent_id,
                      detail={"vuln_class": cand.get("vuln_class"),
                              "verdict": (impact.get("top") or {}).get("vuln_class"),
                              "confidence": (impact.get("top") or {}).get("confidence"),
                              "identities": impact.get("identities_used"),
                              "refused": impact.get("refused")})
    xss_evidence = None
    # Same attributable-skip pattern as impact_validation above — a silent skip
    # here previously had no way to distinguish "no XSS candidate arrived" from
    # "the probe is broken", which is exactly how impact_validation stayed dark
    # across two measured runs before it got this same telemetry.
    _xss_skip = xss_probe.skip_reason(cand, send_fn=replay_send_fn)
    elog.subsystem("xss_probe", host=sub["host"], phase="validate",
                   agent_id=_agent_id, parent=parent,
                   vuln_class=str(cand.get("vuln_class") or "")[:80],
                   ran=_xss_skip is None, skipped=_xss_skip or "")
    if _xss_skip is None:
        xss_evidence = xss_probe.xss_check(cand, scope_gate=gate, send_fn=replay_send_fn)
        if xss_evidence is not None:
            elog.emit("xss_probe_check", host=sub["host"], phase="validate", parent=parent,
                      agent_id=_agent_id,
                      detail={"reflected": xss_evidence.get("reflected"),
                              "escaped": xss_evidence.get("escaped"),
                              "probe_url": xss_evidence.get("probe_url")})
    dom_evidence = None
    # Client-side / DOM XSS confirmation. The xss_probe above checks the raw HTTP
    # body, so a SPA that writes the payload into the DOM AFTER render is invisible
    # to it — exactly juice-shop's dom-xss/client-side challenges, which reached
    # `detect` and died there because the live confirmation path did not exist.
    # xss_dom_oracle navigates a scope-gated browser (dom_oracle_fn) to a benign
    # marker probe and asserts over the RENDERED DOM. Injected (None under --mock /
    # no browser -> skip), fail-closed on scope, never auto-confirms.
    _dom_skip = xss_dom_oracle.skip_reason(cand, dom_oracle_fn=dom_oracle_fn)
    elog.subsystem("xss_dom_oracle", host=sub["host"], phase="validate",
                   agent_id=_agent_id, parent=parent,
                   vuln_class=str(cand.get("vuln_class") or "")[:80],
                   ran=_dom_skip is None, skipped=_dom_skip or "")
    if _dom_skip is None:
        dom_evidence = xss_dom_oracle.xss_dom_check(
            cand, scope_gate=gate, dom_oracle_fn=dom_oracle_fn)
        if dom_evidence is not None:
            elog.emit("xss_dom_check", host=sub["host"], phase="validate", parent=parent,
                      agent_id=_agent_id,
                      detail={"executed": dom_evidence.get("executed"),
                              "probe_url": dom_evidence.get("probe_url")})
    race_evidence = None
    # Same attributable-skip pattern. A race/anti-automation candidate otherwise has
    # no deterministic evidence (impact_validation is authz-only), so it died at
    # `detect`; the read-only burst (confirm=False, never mutates) gives the gate
    # ground truth for a concurrency race.
    _race_skip = race_validation.skip_reason(cand, send_fn=replay_send_fn)
    elog.subsystem("race_validation", host=sub["host"], phase="validate",
                   agent_id=_agent_id, parent=parent,
                   vuln_class=str(cand.get("vuln_class") or "")[:80],
                   ran=_race_skip is None, skipped=_race_skip or "")
    if _race_skip is None:
        race_evidence = race_validation.race_check(cand, scope_gate=gate,
                                                   send_fn=replay_send_fn)
        if race_evidence is not None:
            _v = race_evidence.get("verdict") or {}
            elog.emit("race_check", host=sub["host"], phase="validate", parent=parent,
                      agent_id=_agent_id,
                      detail={"vuln_class": cand.get("vuln_class"),
                              "confidence": _v.get("confidence"),
                              "successes": _v.get("successes"),
                              "signal": _v.get("signal")})
    # NOTE: do not fall back to cand.get("battery_evidence") here — cand is the
    # hunt agent's own candidate dict, so a self-authored "battery_evidence" key
    # would render verbatim under "DETERMINISTIC BATTERY ORACLE (code-verified,
    # not a guess)" in _validate_body, letting an LLM-authored claim masquerade
    # as code-verified proof. Every production call site passes
    # battery_evidence= explicitly from the real battery brief.
    vres = run_agent("validate",
                     _validate_body(cand, impact=impact, xss_evidence=xss_evidence,
                                    battery_evidence=battery_evidence,
                                    race_evidence=race_evidence,
                                    dom_evidence=dom_evidence),
                     in_scope, provider=provider, model=pick("validate"),
                     thinking=think("validate"), max_turns=VALIDATE_MAX_TURNS)
    vdata = vres["data"] if isinstance(vres["data"], dict) else {}
    vdecision = elog.emit("decision", host=sub["host"], phase="validate", parent=parent,
                          agent_id=_agent_id,
                          detail={"action": "validate",
                                  "confirmed": vdata.get("confirmed", False)})
    touched_out = scope_audit(str(cand.get("poc", "")) + " " + str(vdata.get("poc", "")), gate)
    if isinstance(cand, dict):
        cand["_validated"] = True   # the gate ran on it (promote or not) — not unvalidated
    if vdata.get("confirmed") and not touched_out:
        added = sd.confirm({"vuln_class": cand.get("vuln_class"),
                            "severity": vdata.get("severity", "unknown"),
                            "poc": vdata.get("poc") or cand.get("poc"),
                            "evidence": ""})
        elog.emit("finding" if added else "finding_deduped",
                  host=sub["host"], phase="validate", parent=vdecision,
                  agent_id=_agent_id,
                  detail={"vuln_class": cand.get("vuln_class"), "confirmed": added,
                          "severity": vdata.get("severity", "unknown"),
                          "reason": "" if added else "duplicate_of_confirmed"})
        return True
    return False


def _record_off_lead(elog, *, host: str, assigned: str, returned: str) -> None:
    """Count a candidate that answers a DIFFERENT class than its lead asked for.

    This is the mechanism behind the duplicate confirmations: dispatched to hunt
    rce@/api/upload the hunter returned the login SQLi it already knew. Silent
    today, so there is no way to tell whether the confirmed-brief fixes it."""
    a = canonical_finding_class(assigned or "")
    r = canonical_finding_class(returned or "")
    if not a or not r or a == r:
        return
    elog.subsystem("off_lead", host=host, phase="hunt", assigned=a, returned=r)


def _senior_body(item: dict, req: dict, intel: list[dict], fp: dict) -> str:
    return (f"A hunter consulted you on {item.get('url')} (class={item.get('vuln_class')}).\n"
            f"CONSULT REQUEST: {req}\n"
            f"FINGERPRINT: {fp}\n"
            f"TRIAGE SEED: {item.get('seed')}\n"
            f"RAG INTEL: {intel}\n"
            "Investigate read-only (rag_search + mcp__burp read + evidence), then return "
            "the advice JSON object described in your persona.")


def _hunt_body_with_advice(item: dict, intel: list[dict], advice: dict, *,
                            session: dict | None = None) -> str:
    session_block = _session_context_block(session)
    np = (advice or {}).get("next_probe") if isinstance(advice, dict) else None
    if isinstance(np, dict) and str(np.get("request", "")).strip():
        directive = (f"SENIOR DIRECTIVE — execute this EXACT probe now, then report "
                     f"request + response:\n{np.get('request')}\n"
                     f"Expected proof: {np.get('expect', '')}. "
                     "Do NOT consult again on this lead — run it or return your candidate. ")
    else:
        directive = f"SENIOR ADVICE (follow this): {advice}. "
    return session_block + directive + _hunt_body(item)


def _is_impact(vuln_class) -> bool:
    classes = vuln_class if isinstance(vuln_class, (list, tuple)) else [vuln_class]
    return any(str(v).strip().lower() in IMPACT_CLASSES for v in classes if v)


def think(phase, *, case=None, seed=None):
    """(enabled, effort) tuple for a phase — mirrors the `pick` model helper."""
    return thinking_for(phase, case=case, seed=seed)


def _run_consult(item, req, key, apex, sub, sd, ledger, heavy, in_scope, provider, pick,
                 intel, set_phase, elog, *, session=None,
                 senior_provider=None, senior_model=None):
    """One senior engagement: gate -> (cached or opus dispatch) -> continued hunt.
    Returns the continued hunt's parsed reply (list of candidates) or [] if blocked.
    `intel` is the calling hunt's fresh RAG hits, not the run's full history."""
    if not ledger.admit(key, req):
        return []
    cached = ledger.cache_get(req)
    cache_hit = cached is not None
    advice = cached
    # Telemetry identity (additive): one agent_id per senior engagement, tagging
    # every event it causes; the dispatch marker is this engagement's own parent.
    # The senior consult is a per-lead SUB-STEP of hunt, not a top-level pipeline
    # stage -- every event below carries phase="hunt" (never "senior") and a
    # "role": "senior" detail marker instead, so the top-level pipeline phase
    # (apex.state["phase"], the TUI phase strip, and each host/agent entity's
    # displayed phase) stays stable at "hunt" through the whole engagement. This
    # used to flip via set_phase("senior") -> set_phase("hunt") (the top-level
    # phase_change channel) PLUS a literal phase="senior" on these three business
    # events (which also drives the per-host/per-agent entity phase shown in the
    # TUI roster, independently of phase_change) -- both landed the non-canonical
    # "senior" token outside config.PHASES in telemetry/state. The real senior
    # dispatch + continued hunt are unchanged; only the phase-channel flip and the
    # literal is removed, with "senior" preserved in each event's own detail.
    _agent_id = _safe_agent_id(elog, "senior", sub["host"])
    _dispatch_id = elog.emit("agent_dispatch", host=sub["host"], phase="hunt",
                             detail={"reason": req.get("reason"),
                                     "vuln_class": item.get("vuln_class"),
                                     "agent_id": _agent_id, "role": "senior"})
    if advice is None:
        fp = sd.state.get("fingerprint", {})
        senior_body = _senior_body(item, req, intel, fp)
        # Lever 1: route the senior gate to a distinct backend (Opus) when one
        # is injected; else the default provider + heavy tier (DS_PRO). Only the
        # senior dispatch switches — the continued hunt below stays on `provider`.
        _sp = senior_provider or provider
        _sm = senior_model if senior_provider else heavy
        from amaterasu.agent.config import SENIOR_TIMEOUT
        # Attribute the senior consult's OWN llm_call(s) to the senior agent
        # (agent_id "senior:...") so cost_report can break its cost back out of the
        # ambient "hunt" phase — set_phase("senior"), which used to do that, was
        # retired in b46fb54. Thread-isolated, and RESTORED in the finally so the
        # continued hunt below keeps the calling lead's identity rather than being
        # mis-attributed to the senior. A minimal elog double without note_position
        # (tests) simply skips this, leaving the behavior unchanged.
        _np = getattr(elog, "note_position", None)
        _prev_agent = getattr(elog, "_current_agent_id", None)
        _prev_parent = getattr(elog, "_current_parent_id", None)
        if _np is not None:
            _np(agent_id=_agent_id, parent=_dispatch_id)
        try:
            sres = run_agent("senior", senior_body,
                             in_scope, provider=_sp, model=_sm,
                             vuln_class=item.get("vuln_class"),
                             thinking=think("consult"), timeout=SENIOR_TIMEOUT)
        finally:
            if _np is not None:
                _np(agent_id=_prev_agent, parent=_prev_parent)
        advice = sres["data"] if isinstance(sres["data"], dict) else {}
        ledger.record(key)
        ledger.cache_put(req, advice)
    elog.emit("decision", host=sub["host"], phase="hunt",
              agent_id=_agent_id, parent=_dispatch_id,
              detail={"action": "consult_opus", "reason": req.get("reason"),
                      "vuln_class": item.get("vuln_class"), "role": "senior"})
    hres = run_agent("hunt", _hunt_body_with_advice(item, intel, advice, session=session),
                     in_scope, provider=provider,
                     model=pick("hunt", case=item.get("case"), seed=item.get("seed")),
                     vuln_class=item.get("vuln_class"),
                     thinking=think("hunt", case=item.get("case"), seed=item.get("seed")))
    cont = hres["data"] if isinstance(hres["data"], list) else []
    elog.emit("consult", host=sub["host"], phase="hunt",
              agent_id=_agent_id, parent=_dispatch_id,
              detail={
                  "reason": req.get("reason"),
                  "role": "senior",
                  "advice_summary": (str(advice.get("assessment") or advice.get("next_step")
                                         or advice or ""))[:200] if isinstance(advice, dict) else "",
                  "leads": [c.get("vuln_class") for c in cont if isinstance(c, dict)],
                  "cache_hit": cache_hit,
              })
    return cont


def _url_host(url: str) -> str:
    parts = url.split("/")
    return parts[2] if len(parts) > 2 else ""


def _host_of(target: str | None) -> str | None:
    if not target:
        return None
    netloc = urlparse(target).netloc if "//" in target else target
    return netloc.split("@")[-1].split(":")[0] or None


PROVIDER_ERROR = "provider_error"


def _lead_outcome(data, made_progress, *, cands_after, cands_before, no_progress,
                  had_reply: bool = True, surface_reached: bool | None = None):
    """Deterministic terminal classification of a closed lead → (outcome, cut_reason).
    W2 later refines 'killed'/'continue'; W1 only needs a faithful baseline that
    reproduces today's behavior (capped leads that produced no candidate).

    A candidate-count delta alone is NOT enough to promote: SP-A §1 measured 24
    promotions out of 85 leads that never reached the surface (a 404 guess, a
    dead endpoint) — budget wasted downstream in validate/consult even though
    the 7-Q gate correctly kills the resulting false positives. Promotion also
    requires `surface_reached` evidence. The caller passes the deterministic
    signal explicitly (`surface_reached=`) when it has one (real activity the
    orchestrator observed this lead — see `_verdict_reasoning`); absent that,
    fall back to reading it off `data` itself for direct/unit-test callers."""
    if cands_after > cands_before:
        reached = (surface_reached if surface_reached is not None
                   else bool(isinstance(data, dict) and data.get("surface_reached")))
        if reached:
            return ("confirmed", "candidate_promoted")
        # Falls through to the no_progress/no_candidate capped classification
        # below — hollow promotion, not a correctness issue (the 7-Q gate would
        # have caught it anyway), but a budget-waste one worth not triggering.
    if isinstance(data, dict) and data.get("status") == "continue":
        return ("continue", "agent_continue")
    if isinstance(data, dict) and data.get("status") == "killed":
        return ("killed", str(data.get("kill_reason") or "agent_killed"))
    if isinstance(data, dict) and data.get("kill_reason") == "surface_unreached_early_cut":
        # FIX 6: the deterministic first-checkpoint cut (hunt_runner.run_hunt). Still a
        # budget-closed capped lead, but the reason is distinct from a full-budget miss.
        return ("capped", "surface_unreached_early_cut")
    if not had_reply:
        # No completion at all: a rate limit, a dropped connection, an exhausted
        # balance. Scoring that as a hunt result burned three real Juice Shop
        # endpoints in one measured run — the lead was never actually hunted.
        return ("capped", PROVIDER_ERROR)
    if no_progress:  # stalled without a candidate
        return ("capped", "no_progress")
    return ("capped", "no_candidate")  # hunted, produced nothing — NOT a budget event


def _requeue_on_provider_error(key: str, seen: dict, *, outcome: str = PROVIDER_ERROR) -> bool:
    """Whether to put this lead back on the worklist instead of marking it tested.

    Bounded to ONE retry per lead: a persistent outage (an exhausted API balance)
    must not turn the worklist into an infinite retry loop."""
    if outcome != PROVIDER_ERROR:
        return False
    if seen.get(key):
        return False
    seen[key] = True
    return True


def _track_lateral_attempt(attempts: dict, lateraled: dict, surface_key: str,
                            cap: int) -> bool:
    """Pentest-playbook '3-attempt rule': count a no-progress/no-candidate close
    against `surface_key` (host + vuln_class — see the merge-loop call site) and
    report True the FIRST time the count reaches `cap`, so the caller spawns
    lateral-discovery pivots exactly once per surface. Every call after that for
    the same `surface_key` returns False (the `lateraled` guard), even though the
    count keeps climbing — a surface is only ever pivoted-away-from once.

    Counting per surface (not per exact Worklist lead key) is required because
    Worklist.push() rejects any key already tested, so a given lead key can only
    ever close through the merge loop once — per-key counting could never reach
    `cap`."""
    attempts[surface_key] = attempts.get(surface_key, 0) + 1
    if attempts[surface_key] >= cap and not lateraled.get(surface_key):
        lateraled[surface_key] = True
        return True
    return False


def _next_no_progress(prev: int, *, raw: bool, cand_gain: bool, pivots: int, probed: bool) -> int:
    """Update the consecutive no-progress counter for the hunt loop's spin-abort.

    The abort exists to stop rate-limit / empty-result SPIN — a provider returning
    nothing, over and over. It must NOT abandon a rich worklist mid-coverage. A hunt
    that actually RAN (produced a reply) is coverage even when it clears the endpoint
    with no finding: distinct leads are already guarded by `is_tested` (so the old
    hunt<->analyst same-lead oscillation can't recur) and the total is bounded by the
    hunt budget. So any of {a reply produced, a candidate promoted, new surface found,
    a fresh endpoint probed} resets the counter; only a genuinely empty hunt (no reply
    at all) increments it, and NO_PROGRESS_CAP then fires on true provider spin alone."""
    if raw or cand_gain or pivots or probed:
        return 0
    return prev + 1


def _carry_seed(s: dict) -> dict | None:
    """The seed a raw surface item should carry into its Lead: the full surface dict when
    it is source-grounded (so evidence/gated_by/sub_type survive the Lead->item rebuild,
    see _lead_to_item), else whatever seed the item already had (e.g. a concretized-id tag
    from js_api_miner) — never hard-nulled."""
    return s if s.get("source_grounded") else s.get("seed")


def _lead_to_item(lead, *, app_title: str = "") -> dict:
    """Build the hunt `item` dict from a worklist Lead, carrying source-grounded
    metadata (evidence / gated_by / sub_type / source_grounded) stashed on the
    lead's `seed`. Without this lift the Lead->item rebuild silently drops the
    grey-box fields, so the SOURCE EVIDENCE hunt-body line and the reachability
    exemption never fire on a real run (only in a hand-built-item unit test)."""
    item = {"url": lead.url, "host": lead.host, "param": lead.param,
            "vuln_class": lead.vuln_class, "seed": lead.seed, "case": lead.case,
            "app": app_title}
    meta = lead.seed or {}
    if meta.get("source_grounded"):
        item.update(source_grounded=True, evidence=meta.get("evidence"),
                    gated_by=meta.get("gated_by"), sub_type=meta.get("sub_type"))
    return item


def _lead_is_exempt(item: dict) -> bool:
    """Whether a lead is exempt from the unreachable-streak + quota demotion.
    ONLY a config-gated-off source lead qualifies: it is unreachable by
    construction (the feature is OFF, no attacker toggle). A `reachable` source
    lead is NOT exempt — if it is genuinely transport-blocked the streak/demotion
    must still fire (final-review: keying on source_grounded alone over-exempted
    reachable analog/own-source leads and suppressed the dead-host detector)."""
    return bool(item.get("source_grounded")) and item.get("sub_type") == "gated_off"


def _merge_hypotheses(existing: list[dict], new: list[dict]) -> list[dict]:
    """Append `new` source-grounded hypotheses to `existing`, deduped by
    (vuln_class, evidence.file, evidence.line, host). Idempotent so a report
    re-run on resume does not grow duplicate hypothesis entries (final-review)."""
    def _key(h):
        ev = h.get("evidence") or {}
        return (h.get("vuln_class"), ev.get("file"), ev.get("line"), h.get("host"))
    out = list(existing or [])
    seen = {_key(h) for h in out}
    for h in new or []:
        k = _key(h)
        if k not in seen:
            seen.add(k)
            out.append(h)
    return out


def _next_unreachable(prev: int, *, surface_reached: bool,
                      source_grounded: bool = False) -> int:
    """Consecutive hunts whose verdict never reached the surface. A hunt that reached
    it resets the streak; UNREACHABLE_SURFACE_CAP consecutive misses mean the
    transport to this host is blocked, not that the leads are bad.

    A `source_grounded` miss is EXEMPT: a config/flag-gated source lead looks
    unreachable by construction (the feature is OFF), so counting it would burn the
    streak — and, via the demotion that keys off the streak, starve the very host
    it was mined for. Such a miss leaves the streak unchanged."""
    if surface_reached:
        return 0
    if source_grounded:
        return prev
    return prev + 1


def _verdict_reasoning(verdict: dict, hres: dict, *, why_stopped: str,
                       probed: bool = False, responses: list | None = None) -> dict:
    """Structured reasoning for a hunt_verdict event, pulled from the hunter reply
    (NO new LLM call). The hunter almost never self-reports surface_reached /
    payloads_tried, which left every verdict's evidence blind, so we ALSO derive them
    deterministically from real activity the orchestrator observed this lead:
    `probed` (a fresh probe was recorded) proves the surface was reached, and the
    non-empty observed `responses` are the concrete payload/probe evidence. The LLM's
    own report wins when present; the deterministic signal is the fallback."""
    v = verdict or {}
    obs = [str(r)[:120] for r in (responses or []) if str(r or "").strip()]
    real_obs = [o for o in obs if not evidence_mod.is_waf_block_response(o)]
    llm_payloads = list(v.get("payloads_tried") or [])
    return {
        "payloads_tried": llm_payloads or obs,
        "surface_reached": bool(v.get("surface_reached", False)) or bool(probed) or bool(real_obs),
        "why_no_candidate": str(v.get("kill_reason") or v.get("reason") or ""),
        "why_stopped": why_stopped,
    }


def _maybe_seed_session(args, apex_dir, in_scope, out_scope, *, elog=None):
    """Auto-engaged Tier-1 session seed (agent/login.py). Engaged only when not --mock,
    not --no-seed-session, the credentials vault is valid (>=2 users with user+pass),
    and sessions/ is empty (never clobbers a captured session). Returns the seeded
    context names, or None when not engaged."""
    if getattr(args, "mock", False) or getattr(args, "no_seed_session", False):
        return None
    store = credentials_mod.load(apex_dir)
    if credentials_mod.validate(store) or session_mod.list_sessions(apex_dir):
        return None
    override = getattr(args, "login_descriptor", None)
    if override:
        try:
            desc = login_mod.load_descriptor_file(override)
        except (OSError, ValueError) as exc:
            if elog is not None:
                elog.emit("session_seed_failed",
                          detail={"reason": f"login descriptor unreadable: {type(exc).__name__}"})
            return []  # one failure event only; no fallthrough to seed_sessions
    else:
        desc = credentials_mod.login_descriptor(store)
    return login_mod.seed_sessions(
        apex_dir, targeturl_mod.target_url(args.apex), store, desc,
        send_fn=replay_mod.build_send_fn(), save_fn=session_mod.save,
        gate=ScopeGate(in_scope, out_scope or []), elog=elog)


def _seed_egress_allowed(eff_egress: str) -> bool:
    """Same egress gate as the js-mine block: skip the session seed when egress is off
    (no bare-IP login) unless the target is loopback (traffic never leaves the host)."""
    from amaterasu.agent.targeturl import loopback_host_egress as _loopback
    return eff_egress != "off" or _loopback()


def _host_seed_url(host: str) -> str:
    """Root URL for a host-level hunt lead/seed. Honors the --target-base override
    (AMATERASU_TARGET_BASE — loopback/HTTP/nonstandard-port) so the hunter probes
    the real target; falls back to https://<host>/ for normal internet targets
    (base unset), leaving multi-host runs unchanged."""
    return fingerprint_mod.target_url(host).rstrip("/") + "/"


def _bare_host(netloc: str) -> str:
    """A netloc's host without its port, IPv6-safe (`[::1]:3000` -> `[::1]`).
    A subdomain IS a host in amaterasu's model and the port comes from
    `--target-base`, so a port never belongs in a per-host key."""
    n = (netloc or "").strip()
    if n.startswith("["):                      # [::1] / [::1]:3000
        end = n.find("]")
        return n[:end + 1] if end != -1 else n
    return n.rsplit(":", 1)[0] if ":" in n else n


def _mined_catalog_rows(apex_dir) -> list[dict]:
    """The `catalog` rows of this run's mined `recon/api_catalog.json`
    (`js_api_miner.mine_site`), for the corpus harvest. Fail-open: a missing or
    unparseable catalog is simply no extra harvest source, never a hard error --
    same discipline as `api_version.catalog_paths`, which reads the same file for
    its own (path-set) purpose."""
    import json as _json
    try:
        raw = _json.loads((Path(apex_dir) / "recon" / "api_catalog.json").read_text())
    except Exception:
        return []
    rows = raw.get("catalog") if isinstance(raw, dict) else raw
    return [r for r in (rows or []) if isinstance(r, dict)]


def _explore_capture_rows(apex_dir) -> list[dict]:
    """The body-shape capture rows explore_bot persisted this run
    (`replay/explore/<host>.jsonl`: one JSON row per line — {method,url,headers,
    body_shape}, NEVER a raw body). Fed as `capture_rows` into the IIV corpus
    build so the post-explore_bot IIV battery pass can bind. Fail-open: a missing
    dir or an unparseable line is skipped, never a hard error."""
    import json as _json
    out: list[dict] = []
    try:
        d = Path(apex_dir) / "replay" / "explore"
        if not d.is_dir():
            return []
        for f in sorted(d.glob("*.jsonl")):
            try:
                for line in f.read_text(encoding="utf-8").splitlines():
                    try:
                        row = _json.loads(line)
                    except Exception:
                        continue
                    if isinstance(row, dict) and row.get("body_shape"):
                        out.append(row)
            except Exception:
                continue
    except Exception:
        return []
    return out


def _append_always_on(raw_items, seen, *, host, seed_url):
    """Append one lead per always-on catalog class, deduped by the worklist key.
    No priority floor: the Spec 3 breadth quota orders these behind real classes
    by coverage (best-class-first), so a floor is no longer needed."""
    for al in always_on_leads(host):
        lead = {"url": seed_url, "host": host, "param": "",
                "vuln_class": al["vuln_class"], "seed": al, "case": "always_on"}
        k = (lead["url"], lead["param"], lead["vuln_class"])
        if k not in seen:
            seen.add(k)
            raw_items.append(lead)
    return raw_items


def _persist_inflight(sd, *, lead_key, carry, lap):
    """Atomically record (or clear, when lead_key is None) the in-flight hunt so a
    crash between laps can resume from the last carry-forward instead of scratch."""
    if lead_key is None:
        sd.state.pop("inflight_hunt", None)
    else:
        sd.state["inflight_hunt"] = {"lead_key": lead_key, "carry": carry, "lap": lap}
    sd.save()


def _resume_carry(sd, lead_key):
    """Carry-forward to seed a resumed lead's first lap, or None if none matches."""
    inflight = sd.state.get("inflight_hunt")
    if isinstance(inflight, dict) and inflight.get("lead_key") == lead_key:
        return inflight.get("carry")
    return None


def _last_lap_made_progress(sd, cands_before):
    """Durable lap-progress signal: a candidate was promoted since the lead opened.
    (Surface-accept progress is captured by the outer `accepted` bookkeeping once
    the lead closes; mid-chain, candidate growth is the signal on the blackboard.)"""
    return len(sd.state.get("candidates", [])) > cands_before


def _tool_evidence_text(*, tool, target, command, exit_code, ran, scope_ok,
                        duration_ms, stdout, stderr) -> str:
    """Self-describing evidence record for one tool run: the exact command, how
    it exited, and BOTH streams. Persisted for every run (even empty/failed) so a
    tool that returns nothing is still debuggable from the dashboard Logs tab."""
    return (
        f"# tool: {tool}\n"
        f"# target: {target}\n"
        f"# command: {command}\n"
        f"# exit: {exit_code}  ran: {ran}  scope_ok: {scope_ok}  "
        f"duration_ms: {duration_ms}\n"
        f"# --- STDOUT ({len(stdout)} chars) ---\n{stdout}\n"
        f"# --- STDERR ({len(stderr)} chars) ---\n{stderr}\n"
    )


def _bare_egress_warning(tools: list[dict]) -> str | None:
    """The spec-mandated (§3 accepted-risk) one-line disclosure naming every
    tool that egresses on the operator's REAL IP regardless of --egress tier
    (third-party-passive sources refuse the rotating VPNGate pool). None when
    no such tool is in the registry. Pure — `tools` is an already-loaded
    registry list."""
    from amaterasu.arsenal.health import bare_egress_tools
    bare = sorted(bare_egress_tools(tools))
    if not bare:
        return None
    return (f"arsenal: {len(bare)} tool(s) egress on the REAL IP regardless of "
           "--egress tier (third-party sources refuse the VPN pool): "
           f"{', '.join(bare)}")


def _instrument_runner(runner_fn, elog, evidence_dir: Path, *,
                       registry=None, disabled=None):
    """Wrap a (tool, target, extra_args=())->ToolResult callable so every call lands on the
    timeline as a tool_run event. Every run — including ones that exit non-zero
    or produce no stdout — writes a full evidence/tool_<n>.txt (command + exit +
    both streams); the event keeps 200-char stdout/stderr summaries + a relative
    result_ref. The file is named by a lock-guarded counter (not the event id) so
    concurrent fingerprint-pool calls can't collide, and result_ref is computed
    BEFORE the emit so it is part of the persisted record.

    Also the runtime half of the health gate: a result that violates its tool's
    `runtime` contract emits one tool_degraded event and the tool is skipped for
    the rest of the run. Without this, trip-focus retried four dead tools 322
    times for nothing. `registry`/`disabled` are optional — omitted, the wrapper
    behaves exactly as before."""
    from amaterasu.arsenal.health import check_output
    evidence_dir = Path(evidence_dir)
    counter = {"n": 0}
    lock = threading.Lock()
    cards = {t["name"]: t for t in (registry or [])}
    dead = disabled if disabled is not None else set()

    def _skipped(tool, target):
        from amaterasu.arsenal.runner import ToolResult
        return ToolResult(tool, target, "", 123,
                          stderr="skipped: tool degraded earlier in this run",
                          scope_ok=True, ran=False)

    def wrapped(tool, target, extra_args=()):
        if tool in dead:
            res = _skipped(tool, target)
            # Emit the SAME tool_run shape a real execution gets (exit 123,
            # ran=False) so cost_report.health_section's "executions saved"
            # count — which matches on exactly this — is counted from a real
            # event instead of never firing at all (the skip used to return
            # before any emit() call, so the pipeline never produced the
            # record the consumer expects).
            elog.emit("tool_run", host=_host_of(target),
                      phase=elog._current_phase,
                      detail={"tool": tool, "target": target, "command": "",
                              "exit": res.exit_code, "ran": res.ran,
                              "scope_ok": res.scope_ok, "duration_ms": 0,
                              "summary": "", "stderr_summary": res.stderr[:200],
                              "stdout_bytes": 0, "result_ref": None})
            return res
        # extra_args must be forwarded, not swallowed: run() wraps the runner
        # before any phase sees it, so dropping it here would make every
        # extra_args-using dispatcher (nmap -oX, gowitness --write-jsonl) raise
        # TypeError inside its own fail-soft except and silently produce nothing.
        res = runner_fn(tool, target, extra_args=extra_args) if extra_args \
            else runner_fn(tool, target)
        stdout = getattr(res, "stdout", "") or ""
        stderr = getattr(res, "stderr", "") or ""
        tgt = getattr(res, "target", None) or target
        exit_code = getattr(res, "exit_code", None)
        ran = getattr(res, "ran", False)
        scope_ok = getattr(res, "scope_ok", True)
        command = getattr(res, "command", "") or ""
        duration_ms = int(round(getattr(res, "duration_s", 0.0) * 1000))

        with lock:
            n = counter["n"]
            counter["n"] += 1
        evidence_dir.mkdir(parents=True, exist_ok=True)
        fname = evidence_dir / f"tool_{n}.txt"
        fname.write_text(_tool_evidence_text(
            tool=getattr(res, "tool", None) or tool, target=tgt, command=command,
            exit_code=exit_code, ran=ran, scope_ok=scope_ok,
            duration_ms=duration_ms, stdout=stdout, stderr=stderr),
            encoding="utf-8")
        ref = str(fname.relative_to(evidence_dir.parent))

        detail = {
            "tool": getattr(res, "tool", None) or tool,
            "target": tgt,
            "command": command,
            "exit": exit_code,
            "ran": ran,
            "scope_ok": scope_ok,
            "duration_ms": duration_ms,
            "summary": stdout[:200],
            "stderr_summary": stderr[:200],
            "stdout_bytes": len(stdout),
            "result_ref": ref,
        }
        elog.emit("tool_run", host=_host_of(tgt),
                  phase=elog._current_phase, detail=detail)

        card = cards.get(tool)
        if card:
            verdict = check_output(card, res, contract="runtime")
            if verdict.degraded:
                with lock:
                    first = tool not in dead
                    dead.add(tool)
                if first:
                    elog.emit("tool_degraded", host=_host_of(tgt),
                              phase=elog._current_phase,
                              detail={"tool": tool, "reason": verdict.reason,
                                      "detail": verdict.detail,
                                      "disabled_for_run": True})
        return res

    return wrapped


def _is_first_run(apex_dir: Path) -> bool:
    """First run = the engagement has not fingerprinted anything yet. Used to
    fail-closed against an expensive `--tier all` on a fresh wide-scope program."""
    apex_dir = Path(apex_dir)
    if not apex_dir.exists():
        return True
    for child in apex_dir.iterdir():
        sp = child / "state.json"
        if child.is_dir() and sp.exists():
            try:
                if json.loads(sp.read_text(encoding="utf-8")).get("fingerprint"):
                    return False
            except (json.JSONDecodeError, OSError):
                continue
    return True


def resolve_apex_dir(apex_host: str, base: Path = TARGETS_DIR) -> str:
    """Map `apex_host` onto an existing target dir name, or pass it through
    if it's a genuinely new apex. Prevents the orchestrator from silently
    creating a duplicate sibling dir (e.g. `snapchat` next to `snapchat.com`)
    when the caller doesn't type the exact existing dir name."""
    if not Path(base).is_dir():
        return apex_host
    existing = [p.name for p in Path(base).iterdir() if p.is_dir()]
    for name in existing:
        if name.lower() == apex_host.lower():
            return name
    label = apex_host.split(".")[0].lower()
    conflicts = [name for name in existing if name.split(".")[0].lower() == label
                 and name.lower() != apex_host.lower()]
    if conflicts:
        raise SystemExit(
            f"apex '{apex_host}' looks like a duplicate of existing target "
            f"{conflicts!r} — use the exact existing dir name under "
            f"{base} instead of creating a new one.")
    return apex_host


def _resolve_auth_transport(args) -> str:
    if getattr(args, "mock", False):
        return "raw"
    return getattr(args, "auth_transport", "browser")


def _merge_feeder_suspected(suspected, *, host, fingerprint, endpoints,
                            provider, rag_query_fn, cache):
    """Union feeder-proposed KB classes into the suspected list (mock-safe)."""
    extra = propose_classes(
        host, fingerprint, endpoints, provider=provider, rag_query_fn=rag_query_fn,
        existing_classes={s["vuln_class"] for s in suspected}, cache=cache)
    return triage_mod.merge_suspected(suspected, extra) if extra else suspected


def _dedup_seen(raw_items) -> set[tuple[str, str, str]]:
    """The (url, param, vuln_class) key set the worklist uses to dedup leads."""
    return {(r.get("url", ""), r.get("param", ""), r.get("vuln_class", ""))
            for r in raw_items}


def _retain_suspected(suspected_all, cap, playbook_classes):
    """Top-`cap` non-sector suspected classes, plus any class sliced off by the cap
    that has a tool playbook (so an injected playbook is guaranteed a dispatch slot).
    Bounded: never exceeds cap + number of distinct playbook classes present."""
    non_sector = [s for s in suspected_all if s.get("vuln_class") != "sector-intel"]
    kept = non_sector[:cap]
    kept_classes = {s.get("vuln_class") for s in kept}
    for s in non_sector[cap:]:
        vc = s.get("vuln_class")
        if vc in playbook_classes and vc not in kept_classes:
            kept.append(s)
            kept_classes.add(vc)
    return kept


def _forge_scenarios(item, sd, *, ledger, in_scope, provider, model, elog, host) -> list[dict]:
    """Forged test scenarios for one lead, or []. Never raises: a forge failure must
    degrade to today's hunt, not break it."""
    if ledger is None:
        return []
    try:
        fp = sd.state.get("fingerprint", {}) or {}
        # Telemetry identity (additive): one agent_id per payload_smith dispatch.
        _agent_id = _safe_agent_id(elog, "payload_smith", host) if elog is not None else None
        scenarios = pf.forge(item, fp, host=host, provider=provider,
                             in_scope=in_scope, ledger=ledger, model=model,
                             thinking=think("payload_smith"), elog=elog,
                             agent_id=_agent_id)
        if scenarios:
            sd.set_scenarios(pf.forge_key(host, item.get("vuln_class") or "", fp),
                             scenarios)
        return scenarios
    except Exception:
        return []


def _hunt_one_lead(item, *, on_lap, resumed, host_mem, session, briefing,
                   in_scope, provider, model, max_turns, thinking, compaction,
                   scenarios=None, confirmed=None, lead_lap_cap=None) -> dict:
    """Run ONE lead's hunt (the blocking run_hunt lap-chain) and return its result.
    Pure w.r.t. shared state: no sd/worklist/elog mutation, no validate/consult — the
    main thread does all of that after the wave. This is the unit a wave runs in
    parallel. `on_lap` is injected: the sd-bound callback for width-1 (crash-durable,
    behavior-identical), a worker-local counter for width>1 (no shared-state read)."""
    _vc = item.get("vuln_class")
    from amaterasu.agent import routing_gate
    _route = routing_gate.resolve(_vc)          # class -> specialist skill + persona (gate)
    _dedicated = _route.specialist
    return run_hunt(
        lambda carry, _r=resumed: _hunt_body(
            item, carry=(carry if carry is not None else _r),
            allow_continue=compaction, probe_memory=host_mem,
            session=session, briefing=briefing, scenarios=scenarios,
            confirmed=confirmed),
        in_scope, provider=provider, model=model, max_turns=max_turns,
        lap_turns=HUNT_LAP_MAX_TURNS, compaction=compaction,
        vuln_class=_vc, on_lap=on_lap, thinking=thinking, lead_lap_cap=lead_lap_cap,
        dedicated=_dedicated, role=_route.persona,
        skill_budget=(SKILL_BUDGET_CHARS_DEDICATED if _dedicated else None),
        early_cut_after=(HUNT_EARLY_CUT_AFTER_TURNS if HUNT_EARLY_CUT_ENABLED else None))


def _battery_result_row(r: dict) -> dict:
    """JSON-serializable projection of a BatteryResult (OracleResult is a dataclass)."""
    o = r.get("oracle")
    return {"vuln_class": r.get("vuln_class"), "tier": r.get("tier"),
            "otype": getattr(o, "otype", None), "refused": r.get("refused"),
            "url": (r.get("request") or {}).get("url"),
            "evidence": getattr(o, "evidence", {})}


def _battery_brief(results: list[dict]) -> dict:
    """Classify battery results into the brief the hunt reads before dispatch.

    strong -> a staged candidate (+ confirmed class); weak -> a warm signal lead;
    a class that ran with neither -> cleared (so the hunt does not dogpile it).
    The 7-Q gate still owns promotion — nothing here lands in `confirmed`.
    """
    from amaterasu.agent.xss_probe import _is_xss
    confirmed: list[str] = []
    signals: list[dict] = []
    staged: list[dict] = []
    # Client-rendered (SPA / DOM) XSS the server-body reflection oracle is BLIND
    # to: the marker never lands in the HTTP body (so `_reflection` returns `none`
    # / "marker not reflected" or at most a server-inert `weak`), yet the SPA still
    # writes it into the DOM after render. Those rows carry a concrete, live
    # (endpoint_url, param) injection point — exactly what the already-wired
    # `xss_dom_oracle` needs to navigate. Collected here and routed through the DOM
    # oracle in `_battery_bridge`, which confirms ONLY on real in-DOM execution
    # (never a false positive) and still hands the gate the final promote. Without
    # this, no xss-class candidate ever reaches `_validate_candidate` on a SPA, so
    # the DOM oracle fired on nothing and every SPA XSS died at `detect`.
    dom_candidates: list[dict] = []
    ran: set[str] = set()
    # R9: a result row this stage never actually judged -- refused before
    # the oracle ran (payload-gate/scope denial) or refused BY the oracle's
    # own judgeability gate (a dead/archive URL, `evidence["why"]` starting
    # "not-judgeable:") -- must not count as "ran" at all. Before this fix
    # EVERY result's class landed in `ran`, including these, so a class
    # whose every single scenario was refused/unjudgeable still cleared --
    # the hunt brief told the LLM hunter "tested, negative" when nothing
    # was ever judged.
    refused_only: set[str] = set()
    for r in results:
        cls = r.get("vuln_class")
        o = r.get("oracle")
        why = str((getattr(o, "evidence", None) or {}).get("why", ""))
        not_judgeable = why.startswith("not-judgeable:")
        if r.get("refused") or not_judgeable:
            refused_only.add(cls)
            continue
        ran.add(cls)
        url = (r.get("request") or {}).get("url")
        otype = getattr(o, "otype", None)
        # SPA/DOM-XSS: a judged xss reflection row that did NOT prove out
        # server-side (anything but a `strong` server-body reflection) still
        # carries a live injection point the DOM oracle can confirm. Requires a
        # clean endpoint URL + param (never the payload-baked request URL).
        if (otype == "reflection" and _is_xss(cls) and r.get("tier") != "strong"
                and r.get("endpoint_url") and r.get("param")):
            dom_candidates.append({
                "vuln_class": "xss", "url": r.get("endpoint_url"),
                "param": r.get("param"), "source": "battery-dom-xss"})
        if r.get("tier") == "strong":
            if cls not in confirmed:
                confirmed.append(cls)
            staged.append({
                "vuln_class": cls, "url": url, "source": "battery",
                "oracle_type": getattr(o, "otype", None),
                "battery_evidence": {"tier": "strong", "otype": getattr(o, "otype", None),
                                     "evidence": getattr(o, "evidence", {}), "url": url},
            })
        elif r.get("tier") == "weak":
            # the hunt follows this lead — give it the CLEAN endpoint URL + param,
            # never the payload-injected request URL (which would bake an attack
            # string into the lead and drop the param name).
            signals.append({
                "url": r.get("endpoint_url") or url, "param": r.get("param", ""),
                "vuln_class": cls, "source": "battery-signal",
                "oracle_type": getattr(o, "otype", None),
            })
    signaled = {s["vuln_class"] for s in signals}
    cleared = sorted(ran - set(confirmed) - signaled)
    # A class is "refused" (untested, never "clear") only when it has ZERO
    # real verdicts -- a class with even one genuinely-judged row among its
    # other refused scenarios already has a real answer and belongs in
    # `ran`/`cleared` as before.
    refused_classes = sorted(refused_only - ran)
    return {"confirmed_classes": sorted(set(confirmed)), "signals": signals,
            "cleared_classes": cleared, "staged_candidates": staged,
            "dom_candidates": dom_candidates,
            "refused_classes": refused_classes,
            "results": [_battery_result_row(r) for r in results]}


def _battery_endpoints(sd, base_url: str) -> list[dict]:
    """Endpoint dicts for the battery: mined surface URLs + a root fallback."""
    from amaterasu.agent import endpoint_matrix
    eps: list[dict] = []
    by_url: dict[str, dict] = {}
    for s in sd.state.get("surface", []) or []:
        u = s.get("url")
        if not u:
            continue
        item_params = ([str(p) for p in (s.get("params") or [])]
                       + ([str(s.get("param"))] if s.get("param") else []))
        existing = by_url.get(u)
        if existing is not None:
            # Same URL seen again (e.g. /api/Challenges once bare, once with
            # ?key=): UNION its params instead of keep-first, so a param variant
            # is never dropped by dedup (that silently under-bound the battery).
            existing["params"] = list(dict.fromkeys(
                list(existing.get("params") or []) + item_params))
            for _k in ("body_shape", "content_type", "vuln_class"):
                if not existing.get(_k) and s.get(_k):
                    existing[_k] = s.get(_k)
            continue
        try:
            ep = endpoint_matrix.url_to_endpoint(u, s.get("method", "GET"))
        except Exception:
            continue
        by_url[u] = ep
        # `url_to_endpoint` parses ONLY the URL's query string, but mined / js /
        # openapi / crawl surface items carry their params (and body_shape /
        # content_type / vuln_class) in dedicated FIELDS, not baked into the URL
        # (e.g. {"url": "/api/Challenges", "params": ["key"]}). Merging them in is
        # what lets the battery bind param-profile templates (sqli/xss/ssti/redirect)
        # and body templates (IIV/XXE). Without this merge the battery saw
        # param-LESS endpoints and bound only tech-sig templates — the 2026-11-20
        # impact crash: 64 param-carrying surface items -> 0 battery params ->
        # no injection/IIV/XXE binding -> no authz candidates -> impact_validation
        # starved -> 2% (`_battery_endpoints` regression, proven deterministically).
        merged = list(dict.fromkeys(
            [str(p) for p in (ep.get("params") or [])]
            + [str(p) for p in (s.get("params") or [])]
            + ([str(s.get("param"))] if s.get("param") else [])))
        ep["params"] = merged
        for _k in ("body_shape", "content_type", "vuln_class"):
            if not ep.get(_k) and s.get(_k):
                ep[_k] = s.get(_k)
        eps.append(ep)
    if not eps:
        eps.append({"method": "GET", "path": "/", "params": [], "url": base_url})
    return eps


# Never forwarded from a corpus record's headers into a battery send, even
# though `agent/corpus.py`'s `RequestRecord` construction (`from_capture`)
# already strips these at the source: this is a self-contained defense-in-
# depth check at the battery seam itself (not a dependency on `corpus.py`'s
# own policy module, which is under separate, concurrent change this wave),
# so an arbitrary `RequestRecord`-shaped object (a differently-sourced
# producer, a test double) can never leak a session credential or an
# unaudited destination override into a probed request (review-focus item
# 5/19 — threading headers through must never also reopen this).
_CORPUS_DENY_HEADERS = frozenset({
    "cookie", "set-cookie", "authorization", "x-csrf-token", "x-xsrf-token",
    "x-auth-token", "x-api-key", "x-access-token", "host",
})


def _corpus_sanitize_headers(headers: dict | None) -> dict:
    return {k: v for k, v in (headers or {}).items()
            if str(k).lower() not in _CORPUS_DENY_HEADERS}


def _corpus_endpoints(sd, base_url: str, *, corpus_items: list[dict]) -> list[dict]:
    """Endpoint dicts built directly from the ranked corpus (Task 5's
    `rank_corpus` row shape: `{"record": RequestRecord, "inject_at", "param",
    "vuln_class", "tier", "why"}`).

    Unlike `_battery_endpoints` (which re-derives an endpoint from a bare URL
    via `endpoint_matrix.url_to_endpoint` — method+path+query-params only),
    each corpus item keeps its own `inject_at`/`param`/`content_type`/headers
    as a dict of its own, one-to-one. A corpus item is a *request*, not a
    URL: collapsing it back through `url_to_endpoint` would lose the body,
    header and path injection points Task 1's `RequestRecord` carries — the
    exact loss review-focus item 3 calls out.

    This endpoint dict's own `method` is the record's CAPTURED verb (may be
    non-idempotent) — it is NOT what the battery ends up sending: once this
    dict reaches `assemble()`/`loader.match_templates`, the method a matched
    scenario actually uses is the TEMPLATE's own `send.method` (always a
    safe read), never this one. `_run_battery`'s `_corpus_safe_endpoints`
    still drops a non-idempotent-method endpoint before it reaches
    `assemble()` at all, so it can never be misread as safe by some future
    path-matching branch that (unlike today's param-profile matching) does
    look at the endpoint's own method.
    """
    eps: list[dict] = []
    for idx, item in enumerate(corpus_items or []):
        rec = item.get("record")
        url = (getattr(rec, "url", None) if rec is not None else None) or item.get("url") or base_url
        method = (getattr(rec, "method", None) if rec is not None else None) or item.get("method", "GET")
        content_type = getattr(rec, "content_type", None) if rec is not None else item.get("content_type")
        raw_headers = getattr(rec, "headers", None) if rec is not None else None
        headers = _corpus_sanitize_headers(raw_headers)
        param = item.get("param") or ""
        eps.append({
            "method": str(method).upper(),
            "path": urlparse(url).path or "/",
            "url": url,
            "params": [param] if param else [],
            "param": param,
            "inject_at": item.get("inject_at") or "param",
            "vuln_class": item.get("vuln_class") or "generic",
            "content_type": content_type,
            "headers": headers,
            # R5: this item's own index in rank_corpus's output -- carried
            # through match_templates/to_scenarios onto the Scenario itself
            # so rank_scenarios can preserve corpus order instead of
            # re-sorting it away.
            "corpus_rank": idx,
        })
    return eps


def _corpus_safe_endpoints(endpoints: list[dict]) -> tuple[list[dict], int]:
    """Split corpus-sourced endpoint dicts into (safe-to-probe, refused-count).

    A non-idempotent method (POST/PUT/DELETE/PATCH) captured verbatim from a
    `RequestRecord` must never reach the battery sender unconfirmed: the
    battery has no `confirm` flag threaded through it today, unlike
    `agent/replay.py`'s `replay()`/`sweep()`, which refuse exactly these
    methods (`config.NON_IDEMPOTENT_METHODS`) without `confirm=True` (ROE,
    CLAUDE.md Safety layer 2: "no writes/deletes/spam/DoS"). Here a
    write-method corpus endpoint is simply dropped from the sendable set —
    counted, not silently discarded, so the brief's `scenario_stats` shows it
    was refused rather than never seen (review-focus items 1/12)."""
    from amaterasu.agent.config import NON_IDEMPOTENT_METHODS
    safe: list[dict] = []
    refused = 0
    for ep in endpoints:
        if str(ep.get("method", "GET")).upper() in NON_IDEMPOTENT_METHODS:
            refused += 1
            continue
        safe.append(ep)
    return safe, refused


def _identifier_from_jwt(ctx: dict) -> str | None:
    """A login identifier (email/username/sub) decoded from a JWT in the session's
    Authorization header or cookies. Generic: `jwt_forge.decode_jwt` reads any JWT's
    payload; we look top-level AND one level nested (e.g. juice-shop's `data.email`).
    None when no JWT or no identifier field is present. Never raises."""
    import re
    toks: list[str] = []
    auth = str((ctx.get("headers") or {}).get("Authorization") or "")
    m = re.search(r"[Bb]earer\s+(\S+)", auth)
    if m:
        toks.append(m.group(1))
    for v in (ctx.get("cookies") or {}).values():
        if isinstance(v, str) and v.count(".") == 2:
            toks.append(v)
    try:
        from amaterasu.agent.battery import jwt_forge as _jwt
    except Exception:
        return None
    _ID_FIELDS = ("email", "username", "preferred_username", "sub", "login", "user")
    for tok in toks:
        try:
            _h, payload, _s = _jwt.decode_jwt(tok)
        except Exception:
            continue
        if not isinstance(payload, dict):
            continue
        for container in (payload, payload.get("data"), payload.get("user")):
            if isinstance(container, dict):
                for f in _ID_FIELDS:
                    val = container.get(f)
                    if isinstance(val, str) and val.strip():
                        return val.strip()
    return None


def _session_valid_identifier(apex_dir) -> str | None:
    """A KNOWN-VALID login identifier (email/username) from a captured session, for
    the account-enum paired existence probe. Prefers a plain identity field on the
    session dict; else decodes a JWT in its cookies/headers (generic). None when
    nothing usable is present — the account-enum scenarios then self-skip. Never
    raises. This is the source that actually exists in the eval + CDP-capture flows,
    which write `targets/<apex>/sessions/*.json` (not credentials.json)."""
    try:
        from amaterasu.agent import session as _sess
        names = _sess.list_sessions(apex_dir)
    except Exception:
        return None
    _ID_FIELDS = ("email", "username", "login", "identity", "user")
    for name in names or []:
        try:
            ctx = _sess.load(apex_dir, name) or {}
        except Exception:
            continue
        for f in _ID_FIELDS:
            val = ctx.get(f)
            if isinstance(val, str) and val.strip():
                return val.strip()
        ident = _identifier_from_jwt(ctx)
        if ident:
            return ident
    return None


def _mass_assign_leads(results: list[dict]) -> list[dict]:
    """Turn a battery privileged-field IIV hit (the `iiv-privileged-field` probe
    accepted a privileged field on the agent's own object) into a mass-assignment
    authz candidate carrying the escalation descriptor. The candidate routes through
    the EXISTING impact_validation replay (needs a session), where `mass_assign_arm`
    re-issues the minimal-write and confirms ONLY on the before/after unlocked-
    privilege differential -- "field accepted" alone is never a confirm. This is the
    live battery->impact_validation seam for the mass-assignment class; a run with no
    session simply never confirms it (the arm self-skips without identities)."""
    out: list[dict] = []
    seen: set[tuple] = set()
    for r in results or []:
        if not str(r.get("scenario_id") or "").startswith("iiv-privileged-field"):
            continue
        o = r.get("oracle")
        tier = getattr(o, "tier", r.get("tier"))
        if tier not in ("strong", "weak"):
            continue
        ev = getattr(o, "evidence", {}) or {}
        field = ev.get("field")
        url = r.get("endpoint_url") or (r.get("request") or {}).get("url")
        if not field or not url:
            continue
        key = (url, field)
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "vuln_class": "privilege-escalation", "url": url, "seed_url": url,
            "method": "GET", "source": "battery-mass-assign",
            "escalation": {"field": field, "value": ev.get("injected_value"),
                           "method": (r.get("request") or {}).get("method") or "POST",
                           "url": url},
        })
    return out


def _run_battery(sd, *, base_url: str, in_scope: list[str], send_fn,
                  budget: int | None = None, pacer=None,
                  corpus_items: list[dict] | None = None, elog=None,
                  write_ledger=None, collaborator=None,
                  valid_identifier: str | None = None) -> dict:
    """Seed-only (zero-LLM) deterministic battery for one host; writes + returns the brief.

    `corpus_items` (Task 5's ranked corpus, when a run has one) is UNIONED
    with the mined-surface endpoints (`_battery_endpoints`) and handed to the
    SAME `assemble()` call, never a hand-built, template-bypassing scenario
    list: every corpus endpoint goes through real `loader.match_templates`
    binding, so a matched scenario carries a real payload and a judged
    oracle (sql-error/reflection/time/...), bound via the template's OWN safe
    method (`t.send.method`) rather than the corpus record's captured one.
    This is the fix for review-focus items 2/7/8/13/16/17: a hand-built
    `payload=""`/`oracle=diff(no expect)` scenario can never produce a
    verdict (baseline == primary, `oracle._diff` short-circuits on no
    `expect`) yet was displacing the WHOLE seed-template battery for any
    host that had a corpus. A corpus endpoint `assemble()` genuinely cannot
    match (most body/header injection points — no template's `param_profile`
    names them) is simply never sent, which the plan's own review-focus text
    calls "strictly better than no scenario" rather than sending an
    unjudgeable empty-value probe.

    `pacer` (Task 2), when given, routes every send through the ONE shared
    `Pacer.wrap()` seam (destination-host aware, respects a `Host:` header
    override) instead of a second, hand-rolled `urlparse(url).netloc` copy
    (review-focus item 6).
    """
    from amaterasu.agent import config as config_mod
    from amaterasu.agent.battery.assemble import assemble
    from amaterasu.agent.battery.executor import run as battery_run, DEFAULT_MAX_SCENARIOS
    fp = sd.state.get("fingerprint", {}) or {}
    suspected = [s.get("vuln_class") for s in sd.state.get("suspected", []) if s.get("vuln_class")]
    mined_endpoints = _battery_endpoints(sd, base_url)
    corpus_refused = 0
    if corpus_items:
        corpus_endpoints = _corpus_endpoints(sd, base_url, corpus_items=corpus_items)
        safe_corpus_endpoints, corpus_refused = _corpus_safe_endpoints(corpus_endpoints)
        endpoints = mined_endpoints + safe_corpus_endpoints
        # authz detection only classifies id-bearing endpoints, never sends —
        # a write-method corpus endpoint still belongs there so it's visible
        # as an authz-surface candidate for auth_hunt even though the
        # battery itself will never probe it.
        authz_endpoints = mined_endpoints + corpus_endpoints
    else:
        endpoints = mined_endpoints
        authz_endpoints = mined_endpoints
    # stats is assemble()'s pure out-parameter (Task 2) — filled in place with
    # matched/forged/deduped/budget/assembled/dropped counts; threaded through
    # the brief so _battery_phase can emit it without re-deriving it. The
    # corpus path's own refusal count is additive (its own key), never
    # reusing matched_total/deduped_total's vocabulary for an unjudged probe
    # (review-focus item 16).
    stats: dict = {}
    scenarios = assemble(host=base_url, fingerprint=fp, endpoints=endpoints,
                         suspected=suspected, in_scope=in_scope, forge_ctx=None,
                         budget=budget, valid_identifier=valid_identifier, stats=stats)
    stats["corpus_refused_destructive"] = corpus_refused
    if pacer is not None:
        send_fn = pacer.wrap(send_fn)
    # The assembly budget (up to config.BATTERY_SCENARIO_BUDGET=400) and the
    # executor's own send cap (DEFAULT_MAX_SCENARIOS=100) were previously
    # unrelated — assemble() could hand the executor 4x what it will ever send,
    # with no visible relationship between the two numbers. Pass the lower of
    # the two explicitly so today's effective bound is unchanged but the
    # relationship is visible in code, not accidental. This does NOT raise the
    # executor's cap — it is the only per-host pacing control that exists
    # until the spec's §9 cross-cutting pacer is built.
    eff_budget = stats.get("budget") or DEFAULT_MAX_SCENARIOS
    max_scenarios = min(eff_budget, DEFAULT_MAX_SCENARIOS)
    results = battery_run(scenarios, send_fn=send_fn, in_scope=in_scope,
                          max_scenarios=max_scenarios, elog=elog,
                          write_ledger=write_ledger, collaborator=collaborator)
    brief = _battery_brief(results)
    brief["scenario_stats"] = stats
    # Authz surface: id-bearing endpoints become authz candidates the hunt-entry
    # bridge routes to the EXISTING impact_validation replay (needs a session, so
    # detected pre-hunt, routed at the bridge). This is the missing lead source
    # behind broken-access-control 0/9 — not a second authz engine.
    try:
        from amaterasu.agent.battery.authz_leads import detect as _authz_detect
        from amaterasu.agent.battery.loader import host_tech as _host_tech
        brief["authz_candidates"] = (_authz_detect(authz_endpoints, host_tech=_host_tech(fp))
                                     + _mass_assign_leads(results))
    except Exception:
        brief["authz_candidates"] = []
    sd.set_battery(brief)
    return brief


def _battery_phase(apex, *, in_scope: list[str], send_fn, elog=None,
                    budget: int | None = None, refresh: bool = False,
                    pacer=None, corpus_items_by_host: dict | None = None,
                    write_ledger=None, collaborator=None,
                    valid_identifier: str | None = None) -> int:
    """Run the battery on every subdomain (idempotent: skips an already-battered
    host, unless refresh=True re-runs it and replaces the prior brief wholesale).

    `pacer`, when given, is threaded into every host's `_run_battery` call
    (one shared cross-cutting rate ceiling for the whole phase, not a
    per-host instance). `corpus_items_by_host` (keyed by subdomain host),
    when given, is this host's ranked corpus (Task 5's `rank_corpus`
    output). `_phase_battery` builds it via `_build_corpus_items_by_host`
    (the harvest -> probe -> rank pipeline, Tasks 6/4/5) and passes it here;
    a host missing from the mapping (empty corpus, or the pipeline failed
    open) still runs the unchanged mined-surface path -- see
    `_corpus_endpoints`/`_battery_endpoints`.

    `write_ledger`, when given, is used instead of a fresh one (B3b: lets
    `_phase_battery(rs)` stash the SAME ledger on `rs.battery_write_ledger`
    so the post-explore_bot IIV pass can share it) -- omitted, the prior
    behavior (a private ledger for this call) is unchanged."""
    ran = 0
    # ONE write ledger for the whole phase, threaded into every host's
    # executor.run: BATTERY_MAX_WRITES_PER_RUN is a run-wide ceiling, not a
    # per-host one (a per-call counter would allow 10 x hosts real writes).
    from amaterasu.agent.battery.executor import WriteLedger
    write_ledger = write_ledger if write_ledger is not None else WriteLedger()
    # The KNOWN-VALID identifier for the account-enum paired probe = the operator's
    # OWN account. Prefer a captured SESSION identity (the eval + every CDP-capture
    # flow seed sessions/, not credentials.json), falling back to the credentials
    # vault. Read once per phase; None when nothing usable exists (the account-enum
    # scenarios then self-skip — never fabricating an account).
    if valid_identifier is None:
        try:
            valid_identifier = _session_valid_identifier(apex.dir)
        except Exception:
            valid_identifier = None
    if valid_identifier is None:
        try:
            _store = credentials_mod.load(apex.dir)
            _u = credentials_mod.pick(_store)
            valid_identifier = ((_u or {}).get("username") or "").strip() or None
        except Exception:
            valid_identifier = None
    for sub in apex.state.get("subdomains", []):
        sd = apex.subdomain(sub["host"])
        if sd.state.get("battery") and not refresh:
            # Loud skip (not silent): without this, a host that never actually
            # re-ran its battery is indistinguishable from one that did — the
            # same class of gap that let arjun sit unfired with nobody noticing.
            if elog:
                elog.emit("battery_skipped", host=sub["host"], phase="battery",
                          detail={"reason": "already-battered"})
            continue  # default: keep the prior brief (resume/re-entry); refresh=True re-runs it
        base_url = _host_seed_url(sub["host"])
        host_corpus = (corpus_items_by_host or {}).get(sub["host"])
        try:
            brief = _run_battery(sd, base_url=base_url, in_scope=in_scope, send_fn=send_fn,
                                  budget=budget, pacer=pacer, corpus_items=host_corpus, elog=elog,
                                  write_ledger=write_ledger, collaborator=collaborator,
                                  valid_identifier=valid_identifier)
        except Exception as exc:  # noqa: BLE001 - a bad host never sinks the phase
            if elog:
                elog.emit("battery_error", host=sub["host"], phase="battery",
                          detail={"error": repr(exc)})
                elog.emit("battery_skipped", host=sub["host"], phase="battery",
                          detail={"reason": "error"})
            continue
        ran += 1
        if elog:
            for row in brief.get("results", []):
                elog.emit("battery_oracle", host=sub["host"], phase="battery",
                          detail={"vuln_class": row.get("vuln_class"), "tier": row.get("tier"),
                                  "otype": row.get("otype"), "url": row.get("url"),
                                  "refused": row.get("refused")})
            # not-judgeable count (Task 3): derived from the oracle's own refusal
            # string, never a counter bolted onto the oracle itself (it stays pure).
            not_judgeable = sum(
                1 for row in brief.get("results", [])
                if str((row.get("evidence") or {}).get("why", "")).startswith("not-judgeable:")
            )
            stats = brief.get("scenario_stats") or {}
            # scenarios_executed is what the executor ACTUALLY sent (bounded by
            # its own send cap, see _run_battery) — distinct from
            # scenarios_assembled (bounded by the assembly budget). Without
            # this split, a reader saw "scenarios_assembled=400, budget=400"
            # and concluded 400 scenarios cleared the host when only a fraction
            # ever sent. never_sent is the gap between the two: scenarios the
            # assembly budget admitted but the executor's send cap never reached.
            assembled_total = stats.get("assembled_total", 0)
            scenarios_executed = len(brief.get("results", []))
            scenarios_never_sent = max(0, assembled_total - scenarios_executed)
            elog.subsystem("battery", host=sub["host"], phase="battery",
                           confirmed=len(brief["confirmed_classes"]),
                           signals=len(brief["signals"]),
                           cleared=len(brief["cleared_classes"]),
                           staged=len(brief["staged_candidates"]),
                           scenarios_assembled=assembled_total,
                           scenarios_dropped_over_budget=stats.get("dropped_total", 0),
                           scenarios_executed=scenarios_executed,
                           scenarios_never_sent=scenarios_never_sent,
                           budget=stats.get("budget", 0),
                           not_judgeable=not_judgeable)
    return ran


def _battery_signals_to_surface(sd) -> list[dict]:
    """Turn the battery's weak-tier signals into warm hunt leads on the surface.

    add_surface dedups by (url, param, vuln_class), so a signal that duplicates
    an already-mined endpoint is dropped. The hunt's existing worklist ranking
    then picks these warm leads (carrying their originating oracle) above cold
    root guesses — the fix for the invented-API / surface_reached=False waste.
    """
    signals = (sd.state.get("battery") or {}).get("signals") or []
    items = []
    for s in signals:
        if not s.get("url"):
            continue
        items.append({"url": s["url"], "param": s.get("param", ""),
                      "vuln_class": s.get("vuln_class", ""),
                      "source": "battery-signal", "oracle_type": s.get("oracle_type")})
    if items:
        sd.add_surface(items)
    return items


_BATTERY_AUTHZ_CLASSES = {"idor", "broken-access-control", "bola",
                          "access-control", "authorization"}


def _battery_escalation(lead_class: str, capped: set, brief: dict) -> dict | None:
    """A lead whose class the battery already confirmed on this host is not an
    unknown to re-prove — it's a demonstrated low-severity fact (a reflection, an
    open redirect, an exposed file) that the LLM hunt is uniquely positioned to
    CHAIN into real impact (XSS -> session theft/ATO, open redirect -> OAuth
    token leak, info-disclosure -> credential -> authed surface). Returns the
    battery's oracle evidence for this class to carry into the hunt prompt, or
    None when the class was never confirmed on this host (nothing to escalate)."""
    from amaterasu.agent.vuln_catalog import normalize_vuln_class
    if not capped:
        return None
    cls = normalize_vuln_class(lead_class or "")
    if cls not in capped:
        return None
    for cand in (brief or {}).get("staged_candidates") or []:
        if normalize_vuln_class(cand.get("vuln_class", "")) == cls:
            ev = cand.get("battery_evidence")
            if ev:
                return ev
    # Confirmed (the class is in `capped`) but no staged candidate carries real
    # oracle evidence for it. Never synthesize a placeholder that would read as
    # proof to the hunter — drop the escalation; the lead is hunted as an
    # ordinary (non-escalation) lead instead, which is strictly safe.
    return None


def _build_iv_identities(apex_dir):
    """Build the (identities, replay send_fn) pair the deterministic impact_validation
    replay consumes — the SAME shape the hunt phase and the auth_hunt phase both need
    (factored out of the hunt phase so the two can't drift). `identities` are the
    registered AuthContexts as name-tagged dicts; `send_fn` is the egress replay
    transport, or None when no identity exists (impact_check self-skips on None)."""
    names = session_mod.list_sessions(apex_dir)
    ids: list[dict] = []
    for _n in names:
        _c = session_mod.load(apex_dir, _n)
        if isinstance(_c, dict):
            _c.setdefault("name", _n)
            ids.append(_c)
    send_fn = replay_mod.build_send_fn() if ids else None
    return ids, send_fn


def _route_authz_leads(cands, *, theory, identities, scope_gate, send_fn,
                       impact_fn=None, skip_fn=None) -> list[dict]:
    """Route battery authz leads to the EXISTING impact_validation replay (no new
    authz engine). A strong own/cross/unauth verdict becomes a staged candidate
    carrying authz-replay evidence for the 7-Q gate."""
    from amaterasu.agent import impact_validation
    impact_fn = impact_fn or impact_validation.impact_check
    skip_fn = skip_fn or impact_validation.skip_reason
    staged: list[dict] = []
    for cand in cands or []:
        if skip_fn(cand, identities=identities, send_fn=send_fn) is not None:
            continue
        impact = impact_fn(cand, theory=theory, identities=identities,
                           scope_gate=scope_gate, send_fn=send_fn)
        top = (impact or {}).get("top")
        if impact and impact.get("ran") and top and top.get("confidence") == "strong":
            staged.append({
                "vuln_class": top.get("vuln_class") or cand.get("vuln_class"),
                "url": cand.get("url"), "source": "battery-authz",
                "battery_evidence": {"tier": "strong", "otype": "authz-replay",
                                     "evidence": top, "url": cand.get("url")}})
    return staged


# Scanner-scale bundle-fetch cap for the xss_surface lane (mirrors
# `scanner_drive_budget`'s small per-run XSS-tool cap, not a bulk-scan budget).
XSS_SURFACE_BUNDLE_BUDGET = 12


def _xss_surface_body_fn(host):
    """Bundle-body fetch seam for the xss_surface lane (`xss_surface.run`'s
    `body_fn`): the SAME scope/egress-aware plain-HTTP fetcher `js_api_miner`
    uses for bundle text (`_direct_get` for a loopback base, `_proxy_get`
    over the egress proxy otherwise). JS bundles are static files -- no
    browser needed. None only if the fetcher can't be built (run() then
    degrades to reflected-only). `xss_surface.run` scope-gates each URL
    before calling it. Tests inject a fake directly."""
    try:
        from amaterasu.agent import js_api_miner as _jm
        from amaterasu.agent.targeturl import loopback_host_egress as _lb, target_url as _turl
        _base = _turl(host).rstrip("/")
        return _jm._direct_get if _lb(_base) else _jm._proxy_get
    except Exception:  # noqa: BLE001
        return None


def _route_dom_xss_leads(cands, *, scope_gate, dom_oracle_fn, check_fn=None,
                         budget_s=None, max_cands=None) -> list[dict]:
    """Route SPA/DOM-XSS leads (server-body-blind reflections) through the live
    DOM-render oracle and stage ONLY the ones whose benign marker actually
    executed in the rendered DOM. Mirrors `_route_authz_leads`: a real,
    code-verified oracle verdict becomes a staged candidate carrying that
    evidence for the 7-Q gate.

    Fail-closed and FP-free by construction: `xss_dom_check` enforces scope per
    URL before navigating, fires one non-destructive context-breaking marker,
    and returns executed=True only on real in-DOM execution; a non-executing
    marker, an out-of-scope URL, or no backend yields no staged candidate. The
    gate still owns the final promote.

    BOUNDED (2026-11-29): each non-executing candidate runs the full settle-gated
    payload battery (seconds each), so the surfaced dom-sink list (24+ per route x
    param) drove a multi-minute grind. Dedupe by (url,param), cap the count
    (`max_cands`), and stop the whole loop at a wall-clock budget (`budget_s`) — a
    slow/non-vuln battery can no longer eat the hunt. None of this changes WHAT
    confirms (the per-candidate oracle verdict is untouched); it bounds HOW MANY and
    HOW LONG. Backend-dead is handled upstream: `_dom_oracle_fn`'s DomOracleGuard
    latches after consecutive errors, so `check_fn` then returns fast (no execution)
    and the budget trims the rest."""
    import time as _time
    from amaterasu.agent import xss_dom_oracle
    from amaterasu.agent import config as _cfg
    check_fn = check_fn or xss_dom_oracle.xss_dom_check
    budget_s = _cfg.DOM_ROUTE_BUDGET_S if budget_s is None else budget_s
    max_cands = _cfg.DOM_ROUTE_MAX_CANDS if max_cands is None else max_cands
    staged: list[dict] = []
    if dom_oracle_fn is None:
        return staged
    # Dedupe by (url, param): the surfaced dom-sink list routinely repeats the same
    # injection point, and the full oracle battery on each dup is pure waste.
    seen: set = set()
    uniq: list[dict] = []
    for c in cands or []:
        key = (c.get("url"), c.get("param"))
        if key not in seen:
            seen.add(key)
            uniq.append(c)
    deadline = (_time.monotonic() + budget_s) if budget_s else None
    for i, cand in enumerate(uniq):
        if max_cands and i >= max_cands:
            break
        if deadline is not None and _time.monotonic() >= deadline:
            break
        res = check_fn(cand, scope_gate=scope_gate, dom_oracle_fn=dom_oracle_fn)
        if res and res.get("executed"):
            url = cand.get("url")
            staged.append({
                "vuln_class": "xss", "url": url, "param": cand.get("param"),
                "source": "battery-dom-xss",
                "battery_evidence": {"tier": "strong", "otype": "dom-xss",
                                     "evidence": res, "url": url}})
    return staged


def _battery_bridge(sd, *, validate_fn, identities=None, **vkw) -> dict:
    """The hunt's opening brief: read the battery result BEFORE the hunt dispatches.

    Promotes weak signals to warm leads, feeds strong staged candidates to the
    7-Q gate (carrying battery evidence; the gate still promotes), and records
    the classes it confirmed so the hunt escalates them (chains to impact)
    instead of re-proving them. A confirmed authz-routed candidate's real
    authz-replay evidence is persisted back into staged_candidates (not just
    depth_capped_classes) so a later _battery_escalation lookup for that class
    finds real evidence rather than nothing. Authz-class candidates are left to
    the session-aware impact_validation / auth_hunt path when no identities
    exist yet.
    """
    from amaterasu.agent.vuln_catalog import normalize_vuln_class
    brief = sd.state.get("battery") or {}
    staged = brief.get("staged_candidates") or []
    signals_promoted = len(_battery_signals_to_surface(sd))
    validated = 0
    confirmed = 0
    capped: list[str] = []
    for cand in staged:
        cls = normalize_vuln_class(cand.get("vuln_class", ""))
        if cls in _BATTERY_AUTHZ_CLASSES and not identities:
            continue  # needs a session — auth_hunt/impact_validation owns authz
        validated += 1
        ok = validate_fn(cand, sd=sd, identities=identities,
                         battery_evidence=cand.get("battery_evidence"), **vkw)
        if ok:
            confirmed += 1
            if cls not in capped:
                capped.append(cls)
    # authz leads: route id-bearing endpoints to impact_validation replay (needs a
    # session), then gate any strong cross/unauth verdict like any staged candidate.
    authz = brief.get("authz_candidates") or []
    confirmed_authz: list[dict] = []
    if authz and identities:
        theory = getattr(vkw.get("strategist"), "current_theory", None)
        for staged_authz in _route_authz_leads(
                authz, theory=theory, identities=identities,
                scope_gate=vkw.get("gate"), send_fn=vkw.get("replay_send_fn")):
            validated += 1
            if validate_fn(staged_authz, sd=sd, identities=identities,
                           battery_evidence=staged_authz.get("battery_evidence"), **vkw):
                confirmed += 1
                acls = normalize_vuln_class(staged_authz.get("vuln_class", ""))
                if acls not in capped:
                    capped.append(acls)
                # Persist the REAL authz-replay evidence into staged_candidates
                # (not just depth_capped_classes) so a later _battery_escalation
                # lookup for this class finds the actual verdict, not nothing.
                confirmed_authz.append(staged_authz)
    # JWT-forgery leads: forge a token (alg:none / weak-HS256) from a real
    # session JWT, then confirm it DIFFERENTIALLY through impact_validation —
    # the forged token must unlock privileged access the base token cannot
    # reach. Reuses the authz candidate surface (id-bearing privileged
    # endpoints) as forge targets; needs a session, like the authz path.
    if authz and identities:
        from amaterasu.agent.battery import jwt_forge as _jwt_forge
        _base_ident = next((c for c in identities
                            if isinstance(c, dict)
                            and _jwt_forge.extract_jwt_from_identity(c)), None)
        if _base_ident is not None:
            _specs = _jwt_forge.load_forge_specs()
            for staged_jwt in _jwt_forge.route_forge_leads(
                    authz, _specs, base_identity=_base_ident,
                    scope_gate=vkw.get("gate"), send_fn=vkw.get("replay_send_fn")):
                validated += 1
                if validate_fn(staged_jwt, sd=sd, identities=identities,
                               battery_evidence=staged_jwt.get("battery_evidence"), **vkw):
                    confirmed += 1
                    jcls = normalize_vuln_class(staged_jwt.get("vuln_class", ""))
                    if jcls not in capped:
                        capped.append(jcls)
                    confirmed_authz.append(staged_jwt)
    # SPA/DOM-XSS leads: drive the live DOM oracle, stage only real in-DOM
    # executions, and gate them like any staged candidate. This is the only
    # deterministic path that gets a client-rendered XSS candidate to the 7-Q
    # gate — the server-body probe is blind to it, so without this every SPA XSS
    # stalled at `detect`.
    dom_cands = (brief.get("dom_candidates") or []) + (sd.state.get("xss_dom_sink_candidates") or [])
    _dom_oracle_fn = vkw.get("dom_oracle_fn")
    if dom_cands and _dom_oracle_fn is not None:
        for staged_dom in _route_dom_xss_leads(
                dom_cands, scope_gate=vkw.get("gate"), dom_oracle_fn=_dom_oracle_fn):
            validated += 1
            if validate_fn(staged_dom, sd=sd, identities=identities,
                           battery_evidence=staged_dom.get("battery_evidence"), **vkw):
                confirmed += 1
                dcls = normalize_vuln_class(staged_dom.get("vuln_class", ""))
                if dcls not in capped:
                    capped.append(dcls)
    if capped:
        brief = dict(brief)
        brief["depth_capped_classes"] = sorted(
            set((brief.get("depth_capped_classes") or []) + capped))
        if confirmed_authz:
            brief["staged_candidates"] = list(staged) + confirmed_authz
        sd.set_battery(brief)
    return {"validated": validated, "confirmed": confirmed,
            "depth_capped_classes": capped, "signals_promoted": signals_promoted}


def run(apex_host: str, *, in_scope: list[str], out_scope: list[str] | None = None,
        base: Path = TARGETS_DIR, provider, runner_fn, query_fn,
        seed_surface: list[dict] | None = None, model: str | None = None,
        max_hunts: int | None = None, phases: list[str] | None = None,
        tier: str = "core", fingerprint_workers: int = 8,
        class_focus=None,
        event_log: EventLog | None = None,
        egress: str = "off",
        context_text: str = "",
        roe_text: str = "",
        compaction: bool = HUNT_COMPACTION,
        session: dict | None = None,
        vpn_check_fn=None,
        crawl_anon: bool = False, browser_driver: str = "agent-browser",
        memory_writer=None, strategist=None,
        auth_transport: str = "browser", always_on: bool = True,
        recon_strategist_enabled: bool = False,
        param_discovery_enabled: bool = True,
        scanner_drive_enabled: bool = True,
        wellknown_probe: bool = True,
        payload_forge: bool = True,
        auth_hunt_compact: bool = AUTH_HUNT_COMPACT,
        sandbox: bool = False,
        mock: bool = False,
        unattended: bool = False,
        notifier=None,
        session_refresh_probe_fn=None,
        session_refresh_refresh_fn=None,
        # battery: the deterministic pre-hunt exploit battery (seed-only/zero-LLM
        # by default). battery_send_fn mirrors reachability_send_fn — injected
        # seam so --mock/tests run it offline; None -> the real egress send_fn.
        battery: bool = True,
        battery_send_fn=None,
        # F4 (Stage-5 correction round): `_battery_phase`'s `refresh=True` re-
        # batters an already-battered host instead of skipping it, but had no
        # production caller — a resume could never apply a newly-harvested
        # corpus (or any other post-battery surface growth) to a host the
        # battery already touched. `--battery-refresh on` is the explicit,
        # operator-chosen escape hatch; default off keeps R3's "a resume costs
        # zero battery requests" behavior unchanged.
        battery_refresh: bool = False,
        # R1 (ffuf-flood fix, request-corpus-pipeline plan): off by default --
        # the corpus harvest's ffuf pass against core-tier hosts only fires
        # when an operator explicitly opts in (main()'s --content-discovery
        # on|off CLI flag; tests/--mock stay off unless they pass True).
        content_discovery: bool = False,
        # dead_tools: the SAME set object main()'s preflight arsenal-health gate
        # (Task 6) built from `disabled_tools(gate)`. Shared by reference with
        # _instrument_runner's runtime gate so a preflight-disabled tool and a
        # runtime-disabled tool both land in one source of truth. None (tests,
        # --mock, and any caller that never ran the preflight gate) -> a fresh
        # empty set, behavior-identical to before this gate existed.
        dead_tools: set | None = None,
        # reachability_send_fn: injected seam for the S0 host probe. None -> the real
        # egress-guarded replay.build_send_fn(). Tests and --mock pass a fake.
        reachability_send_fn=None,
        # Lever 1 (senior-as-Opus): optional distinct backend + model id used ONLY
        # at the senior-consult gate. None -> the default provider + heavy tier
        # (back-compat). Bounded by the same ConsultLedger budget + cache.
        senior_provider=None, senior_model: str | None = None,
        # Lever 2 (adversarial verify): injected per-candidate verify fn. None -> off
        # (back-compat). Advises only — annotates cand["verify"]; the 7-Q/finding gate
        # still owns promote. Tests inject a fake; main() builds the real agent fn.
        verify_fn=None) -> Apex:
    phases = phases or PHASES
    unknown = [p for p in phases if p not in PHASES and p not in OPTIONAL_PHASES]
    if unknown:
        raise SystemExit(
            f"--phases has unknown phase name(s) {unknown!r} — valid phases are "
            f"{PHASES!r} plus the opt-in {OPTIONAL_PHASES!r}. A typo here silently "
            f"no-ops that stage (e.g. a missing 'report' means no report.md is "
            f"ever written).")
    if vpn_check_fn is None:
        from amaterasu.agent.egress_guard import build_vpn_check_fn
        vpn_check_fn = build_vpn_check_fn(egress)

    gate = ScopeGate(in_scope, out_scope or [])
    apex_host = resolve_apex_dir(apex_host, base)
    apex = Apex(Path(base) / apex_host)
    # C5 belt-and-braces, hardened per F13 (Stage 5 correction round):
    # `runlock.acquire` is an ATOMIC check-and-write (`os.open(O_CREAT |
    # O_EXCL)`), not the old `is_running()` check followed much later by a
    # separate `write()` call. The old two-step version left a real race
    # window between them: two orchestrators started inside that window
    # both read "not running" and both wrote, the second clobbering the
    # first's pid, and the loser's later `runlock.clear()` then deleting
    # the SURVIVOR's still-live lock. `agent/tui/home/screen.py`'s
    # confirm-time re-check is the only OTHER guard against a second
    # concurrent orchestrator on one apex for a Home-screen-launched run --
    # any OTHER caller (a second TUI, a cron, a human invoking the CLI
    # directly) bypasses the TUI entirely, so this one atomic call is the
    # only thing standing between it and a doubled, interleaved run.
    # Acquired before any state mutation below (session_start, scope
    # assignment, env export) so a refused run leaves the survivor's own
    # state/lock untouched.
    if not runlock.acquire(apex.dir):
        raise SystemExit(
            f"'{apex_host}' already has a run in progress (pid {runlock.read(apex.dir)}) "
            "-- refusing a second concurrent orchestrator against the same apex "
            "(doubled attack traffic, interleaved state.json/events.jsonl writers)")
    apex.state["scope"] = {"in": in_scope, "out": out_scope or []}
    # Stash the program's ROE prose on the apex so a resumed run (which may not
    # re-read the scope dir) still has it for the policy gate.
    if roe_text:
        apex.state["roe_text"] = roe_text

    elog = event_log or EventLog(apex.dir, notifier=notifier)
    if session:
        elog.set_scrub(session)
    os.environ["AMATERASU_EVENTS_FILE"] = str(apex.dir / "events.jsonl")  # arsenal audit sink
    os.environ["AMATERASU_APEX_DIR"] = str(apex.dir)  # replay-mcp loads AuthContexts from here
    # Slice-2: mint a run-id + export it so the memory MCP server (and the DeepSeek
    # bridge that spawns it) resolves this run's RunMemory. Then build the live
    # writer unless a caller injected one (tests / --mock). Fail-safe: (None,None)
    # → hunt runs exactly as before.
    run_ctx = RunContext.begin(apex.dir, resume=apex.state.get("phase") not in (None, "init"))
    os.environ["AMATERASU_RUN_ID"] = run_ctx.run_id
    if memory_writer is None:
        _, memory_writer = build_run_memory(apex.dir, run_ctx.run_id)
    from amaterasu.agent.memory.drain import EventDrain
    mem_drain = EventDrain(memory_writer, apex.dir / "events.jsonl")
    from amaterasu.arsenal.registry import load_registry
    runner_fn = _instrument_runner(runner_fn, elog, apex.dir / "evidence",
                                   registry=load_registry(), disabled=dead_tools)
    # The run's own record of how it was configured. eval/health_report.py needs
    # it to tell "the operator disabled this subsystem" from "this subsystem
    # broke": without the flags, every optional subsystem reads as dead.
    elog.emit("session_start", detail={"apex": apex_host, "phases": phases, "tier": tier,
                                       "payload_forge": bool(payload_forge),
                                       "recon_strategist": bool(recon_strategist_enabled),
                                       "param_discovery": bool(param_discovery_enabled),
                                       "scanner_drive": bool(scanner_drive_enabled),
                                       "wellknown_probe": bool(wellknown_probe),
                                       "mock": bool(mock),
                                       "crawl": bool(crawl_anon) or bool(seed_surface),
                                       "egress": egress, "model": model,
                                       "provider": type(provider).__name__})
    # Lock already written atomically by `runlock.acquire` above -- no
    # separate `runlock.write` here (that second, later write was exactly
    # the race window F13 closes: a second call this far into `run()`
    # could still overwrite a concurrently-acquired lock with no refusal).
    if copilot_control.operator_paused(apex.dir):
        copilot_control.set_holder(apex.dir, "agent")
        elog.emit("pause_cleared", detail={"reason": "stale operator-hold reset at session_start"})
    if session:
        # Authed-session preflight: a live session is a no-op; a stale cookie is
        # self-healed by one headless refresh; a still-dead token holds the pause-gate
        # and emits a critical human_needed. A refresh rewrites the session file, so
        # the run adopts the refreshed AuthContext for the rest of the run.
        probe_fn = session_refresh_probe_fn or session_refresh.build_probe_fn(apex_dir=apex.dir)
        refresh_fn = session_refresh_refresh_fn or session_refresh.build_refresh_fn(
            apex_host, apex.dir)
        outcome = session_refresh.ensure_fresh(apex.dir, session, probe_fn=probe_fn,
                                               refresh_fn=refresh_fn, elog=elog)
        if outcome == "refreshed":
            session = session_mod.load(apex.dir, session.get("name", "")) or session
            elog.set_scrub(session)
    if seed_surface:
        # Seed surface is produced OUTSIDE run() (--crawl deep crawl + JS mining
        # in main()), so without this the whole pre-run harvest is invisible to
        # the trace that grades the run.
        elog.subsystem("crawl", phase="recon", source="seed_surface",
                       leads=len(seed_surface))
    elog.emit("run_memory", detail={"run_id": run_ctx.run_id,
                                    "enabled": memory_writer is not None})
    elog.start_heartbeat()
    if hasattr(provider, "event_log") and provider.event_log is None:
        provider.event_log = elog
    # The opus/fallback senior provider is constructed separately and never got
    # the main wiring — without this its loud fallback (provider_health) is silent.
    if senior_provider is not None and getattr(senior_provider, "event_log", None) is None:
        senior_provider.event_log = elog

    rs = RunState(
        apex_host=apex_host, apex=apex, in_scope=in_scope, out_scope=out_scope or [],
        phases=phases, provider=provider, senior_provider=senior_provider,
        senior_model=senior_model, model=model, tier=tier, egress=egress,
        compaction=compaction, session=session, runner_fn=runner_fn, query_fn=query_fn,
        vpn_check_fn=vpn_check_fn, seed_surface=seed_surface,
        fingerprint_workers=fingerprint_workers, browser_driver=browser_driver,
        crawl_anon=crawl_anon, auth_transport=auth_transport,
        auth_hunt_compact=auth_hunt_compact, always_on=always_on,
        class_focus=class_focus or frozenset(),
        recon_strategist_enabled=recon_strategist_enabled,
        param_discovery_enabled=param_discovery_enabled,
        scanner_drive_enabled=scanner_drive_enabled, payload_forge=payload_forge,
        sandbox=sandbox, context_text=context_text,
        battery_enabled=battery, battery_send_fn=battery_send_fn,
        battery_refresh=battery_refresh,
        reachability_send_fn=reachability_send_fn, verify_fn=verify_fn,
        content_discovery_enabled=content_discovery,
        gate=gate, elog=elog, run_ctx=run_ctx, memory_writer=memory_writer,
        mem_drain=mem_drain, heavy=model if model else MODEL_HEAVY,
        strategist=strategist, mock=mock, unattended=unattended, max_hunts=max_hunts,
    )
    # Fail-open ROE gate default, bound BEFORE the triage block so the hunt-loop
    # param-discovery/scanner-drive gates (which run even when `triage` is not in
    # phases) always see a policy_gate. The triage block reassigns it from the
    # program ROE when that phase runs.
    from amaterasu.agent.policy_gate import PolicyGate as _PolicyGate
    rs.policy_gate = _PolicyGate()

    rs.set_phase("recon")

    # recon: discover in-scope subdomains
    if "recon" in phases:
        _phase_recon(rs)

    # fingerprint: deterministic tech (server + client + JS) per live host, parallel,
    # tier-filtered, skip hosts already fingerprinted (cheap, idempotent re-runs)
    if "fingerprint" in phases:
        _phase_fingerprint(rs)

    # triage: deterministic signals + fast analyst agent -> suspected classes.
    # On runs with many hosts, only the top TRIAGE_PRO_HOST_CAP by deterministic
    # signal confidence get the pro tier; the rest get the flash tier, so triage
    # can't burn the whole phase budget on a wide-scope program.
    if "triage" in phases:
        _phase_triage(rs)

    # battery: deterministic, seed-only (zero-LLM) exploit battery. Runs AFTER
    # triage (so it has fingerprint + suspected) and BEFORE cve_analyst/hunt, so
    # its brief (confirmed / warm signals / cleared classes + staged candidates)
    # is what the hunt reads before it dispatches — not a side channel.
    if "battery" in phases and rs.battery_enabled:
        _phase_battery(rs)

    # explore_bot (Task 8): cheap, qwen-driven active exploration (agent/explore_bot.py)
    # — wanders a few screens then attempts one create->view->edit flow, looking
    # for business-logic abuse. Runs AFTER battery (both pre-hunt signal
    # producers) and BEFORE cve_analyst/hunt so its surface/suspected output is
    # visible to them. Uses a DEDICATED HybridProvider instance — never the
    # run's shared `provider`, which may be a wholly different backend — built
    # with alternate_fallback=True HARDCODED. This is the operator's decision
    # (docs/superpowers/specs/2026-10-21-qwen-active-exploration-bots-design.md,
    # "Decisions" — Circuit-breaker fallback), scoped specifically to
    # explore_bot's own calls, not a pipeline-wide default; it is NOT exposed as
    # a CLI flag and never defaults to False here. Under --mock (FakeProvider),
    # skip the real HybridProvider construction entirely and hand explore_bot
    # the injected FakeProvider directly, so tests/--mock stay offline. One
    # host's exploration failure is swallowed — never aborts the run.
    if "explore_bot" in phases:
        _phase_explore_bot(rs)

        # B3b (IIV approach-B, Task 3): the post-explore_bot IIV-only battery
        # pass. Gated on the SAME "explore_bot" phase token (not a separate
        # one) -- it is the explore_bot phase's own captured bodies it
        # consumes, and running it without explore_bot having just run would
        # only ever see stale/absent capture rows from an earlier run. ALSO
        # gated on `rs.battery_enabled` (architect F3): this pass sends live
        # minimal-write POSTs through the same `battery.executor.run` path as
        # the phase-4 battery, so `--battery off` must disable it too -- that
        # flag's whole documented purpose is "no exploit-battery traffic at
        # all", and without this check it was defeated for the IIV templates.
        if rs.battery_enabled:
            _phase_iiv_explore_battery(rs)
            # The XML/SOAP twin: the XXE battery class (content-type-gated to
            # xml/soap endpoints) can only match a LIVE endpoint once an
            # observed XML/SOAP request body exists -- and explore_bot's
            # capture rows are the only source of one, exactly like IIV. Gated
            # on the SAME "explore_bot" phase token + `rs.battery_enabled`
            # (sends live minimal-write POSTs through the same executor path).
            _phase_xxe_explore_battery(rs)

    # cve_analyst: tool-enabled confirmation of the deterministic CVE candidates +
    # the tool playbook -> definitive CVEs (confirmed ones seed the hunt).
    # Task 2.3 (SP-D): hosts cve_analyst actually ran on (non-empty candidates/
    # fp_products — the same condition that skips the phase below) proportionally
    # shrink the senior-consult budget below, via ConsultLedger(cve_analyst_hosts=).
    rs.cve_analyst_hosts_ran = 0
    if "cve_analyst" in phases:
        _phase_cve_analyst(rs)

    # Steering: drain operator directives at the hunt boundary. Each pending
    # directive whose seed_host is in scope bumps that host's suspected classes
    # (so the existing ranking/dispatch picks it up first — no separate dispatch
    # path, existing budgets still bound it). Out-of-scope directives are
    # consumed + logged as rejected, never dispatched (fail-closed).
    _phase_hunt(rs)

    # auth_hunt (SP3 §4.8): authenticated, multi-account testing. Precondition-gated —
    # a logged no-op when no live AuthContext exists (never silently missing). Its own
    # budget (compute_auth_hunt_budget) isolates it from unauth churn.
    if "auth_hunt" in phases:
        _phase_auth_hunt(rs)

    # strix_exploit (SP-C): default phase (2026-10-18) — commands strix against the
    # apex, ONLY once this run already has at least one candidate/hypothesis
    # for it (never loose on raw scope — see the design doc's SP-C §5.1).
    # Its own findings become hypotheses only (agent/strix_integration.py),
    # scope-audited, never auto-confirmed — amaterasu never trusts strix's
    # own "fully-verified" claim directly.
    if "strix_exploit" in phases:
        _phase_strix_exploit(rs)

    # Slice 1: validate-phase candidate drain. The inline hunt-loop validate only
    # sees candidates while a host still has hunt budget; residual candidates (added
    # after budget, by auth_hunt, or by staged paths that were skipped) otherwise end
    # the run unexamined (`unvalidated_candidates` > 0). Drain each host's residual
    # candidates through the SAME 7-Q gate, impact-ranked, deduped, hard-capped.
    if "validate" in phases:
        _phase_validate_drain(rs)

    if rs.strategist is not None:
        rs.strategist.distill(confirmed_count=len(apex.state.get("confirmed", [])),
                              apex_host=apex_host)

    apex.rollup()
    elog.note_position(host=None)   # per-host work done — report llm_calls are global
    if "report" in phases:
        _phase_report(rs)
    apex.save()
    elog.stop_heartbeat()
    reason = "budget_exhausted" if rs.hunts >= rs.max_hunts and rs.unhunted else "done"
    runlock.clear(apex.dir)
    elog.emit("session_end", detail={"reason": reason, "unhunted": rs.unhunted})
    return apex


def _phase_recon(rs: RunState) -> None:
    """recon: discover in-scope subdomains; egress fail-closed; tag language variants."""
    if rs.egress != "off" and not rs.vpn_check_fn():
        # Egress pool down + host has no VPN. Fail closed: skip recon rather
        # than dispatch tools that would leak the bare real IP. No hosts exist
        # yet, so nothing to mark — just skip with a clear next step.
        print("orchestrator: egress down — recon skipped (fail-closed, no "
              "bare-IP dispatch). Bring the pool up: arsenal/docker/egress-up.sh")
        hosts = []
    else:
        hosts = recon_mod.discover(
            rs.apex_host, rs.gate, runner_fn=rs.runner_fn, log=print,
            known_hosts={s["host"] for s in rs.apex.state["subdomains"]})
    for host, host_tier in hosts:
        rs.apex.add_subdomain(host, live=True, tech=[], tier=host_tier)
    # Group language variants (pt./de.<apex>) under the canonical apex so the
    # SAME app isn't fingerprinted/hunted N times and doesn't clutter the map.
    vmap = rs.apex.tag_language_variants(rs.apex_host)
    if vmap:
        from collections import Counter
        for canon, n in Counter(vmap.values()).items():
            rs.elog.emit("lang_group", host=canon, phase="recon",
                         detail={"canonical": canon, "variant_count": n,
                                 "variants": sorted(k for k, v in vmap.items() if v == canon)})
        print(f"recon: grouped {len(vmap)} language-variant host(s) under "
              f"{len(set(vmap.values()))} canonical(s) — hunting the canonical only")
    if not hosts:
        print("orchestrator: recon found 0 in-scope hosts — nothing to rank or "
              "hunt. (scope patterns? arsenal container down? no egress?)")


def _phase_fingerprint(rs: RunState) -> None:
    """fingerprint: deterministic tech per live host, parallel, tier-filtered,
    skipping hosts already fingerprinted. Egress-down fails closed."""
    rs.set_phase("fingerprint")
    wanted_tiers = {"core", "internal"} if rs.tier == "all" else {rs.tier}
    targets = [s["host"] for s in rs.apex.state["subdomains"]
               if s.get("tier", "core") in wanted_tiers
               and not s.get("variant_of")            # skip language variants
               and not rs.apex.subdomain(s["host"]).state.get("fingerprint")]
    # Active content discovery (ffuf brute + gau) is reserved for core-tier
    # assets — never the internal wildcard-zone infra (lower value, higher
    # noise/ban risk). Reachability is gated inside collect().
    core_hosts = {s["host"] for s in rs.apex.state["subdomains"]
                  if s.get("tier", "core") == "core"}

    if rs.egress != "off" and not rs.vpn_check_fn():
        # Host has no VPN; egress is down. Fail closed: mark this run's
        # fingerprint targets failed (durable, queryable) and skip the sweep
        # rather than dispatch tools that would leak the bare real IP.
        for s in rs.apex.state["subdomains"]:
            sd = rs.apex.subdomain(s["host"])
            if not sd.state.get("fingerprint"):
                sd.state["fingerprint_failed"] = True
                sd.state["fingerprint"] = None   # null (not {}) — explicit: not collected
                sd.save()
        print("orchestrator: egress down — fingerprint skipped, hosts marked "
              "fingerprint_failed (fail-closed, no bare-IP dispatch)")
    else:
        def _job(host: str):
            # _job must never raise: ex.map() propagates the first exception it
            # hits when the consuming loop reaches that item, which would abort
            # fingerprinting for every host ordered after it. runner_fn is an
            # injected callable (real subprocess calls in production) that can
            # raise on timeout/IO errors, so catch here and return a sentinel —
            # the host is left unfingerprinted and naturally retried on a later run.
            try:
                return host, fingerprint_mod.collect(host, runner_fn=rs.runner_fn,
                                                      in_scope_fn=rs.gate.allows,
                                                      fuzz_ok=host in core_hosts)
            except Exception as exc:
                return host, exc

        if targets:
            with ThreadPoolExecutor(max_workers=rs.fingerprint_workers) as ex:
                for host, fp in ex.map(_job, targets):
                    if isinstance(fp, Exception):
                        print(f"fingerprint {host}: ERROR {fp}")
                        continue
                    sd = rs.apex.subdomain(host)
                    sd.set_fingerprint(fp)
                    recon_surf = _fingerprint_endpoint_surface(fp, host)
                    if recon_surf:
                        sd.add_surface(recon_surf)
                    # The matrix is the shared endpoint->vuln-class classifier
                    # every surface producer routes through; if it silently
                    # stops classifying, the hunt quietly narrows to root
                    # guesses. `in`>0 with `out`==0 is that break.
                    _fp_eps = (fp.get("js", {}) or {}).get("endpoints") or []
                    if _fp_eps:
                        rs.elog.subsystem("endpoint_matrix", host=host,
                                          phase="fingerprint",
                                          endpoints=len(_fp_eps), leads=len(recon_surf))
                    secs = (fp.get("js", {}) or {}).get("secrets", []) or []
                    if secs:
                        if rs.memory_writer is not None:
                            try:
                                from amaterasu.agent.memory.intel_ingest import secret_records
                                rs.memory_writer.store.add(secret_records(host, secs))
                            except Exception:
                                pass
                        cred_surf = _credential_surface(secs, host)
                        if cred_surf:
                            sd.add_surface(cred_surf)
                    maps = (fp.get("js", {}) or {}).get("sourcemaps", []) or []
                    if maps:
                        try:
                            from amaterasu.agent import js_api_miner as _jm
                            from amaterasu.agent.targeturl import (
                                loopback_host_egress as _lb, target_url as _turl)
                            _base = _turl(host).rstrip("/")
                            _fetch = _jm._direct_get if _lb(_base) else _jm._proxy_get
                            sm_surf, sm_libs = _sourcemap_surface(
                                maps, host, base_url=_base, fetch_fn=_fetch)
                            if sm_surf:
                                sd.add_surface(sm_surf)
                            if sm_libs:
                                _merge_js_libs(fp, sm_libs)
                                sd.set_fingerprint(fp)
                            rs.elog.subsystem("js_api_miner", host=host,
                                              phase="fingerprint",
                                              sourcemaps=len(maps), leads=len(sm_surf or []))
                        except Exception as _jm_exc:
                            # The miner is best-effort, but a miner that throws
                            # on every host is the difference between a mapped
                            # API and five root guesses — name it in the trace.
                            rs.elog.subsystem("js_api_miner", host=host,
                                              phase="fingerprint",
                                              sourcemaps=len(maps), leads=0,
                                              error=repr(_jm_exc)[:200])
                    # Persist the resolved <script src> bundle-URL list (the actual
                    # .js/.mjs bundle locations, distinct from fp["js"]["endpoints"]
                    # -- those are API PATHS mined FROM INSIDE a bundle's text, not
                    # bundle URLs themselves). `js_api_miner.mine_site` already
                    # computes this list (`extract_script_srcs` + `_resolve`) but
                    # discards it; stash it on fp["js"]["bundles"] so the xss_surface
                    # lane (Task 4) has real bundle URLs to fetch+scan, instead of
                    # starving on the wrong field.
                    #
                    # I2 fix: gate on the presence of resolved in-scope <script src>
                    # bundle URLs THEMSELVES, NOT on mined-API-endpoint count
                    # (`_fp_eps`). A pure client-side SPA (DOM sinks, in-bundle
                    # routing, NO API calls) has `_fp_eps == []` yet is exactly the
                    # DOM-XSS target this lane exists for -- the old `if _fp_eps:`
                    # guard starved the DOM-sink scan on precisely those hosts. We
                    # always do the <script src> fetch+resolve and persist whenever
                    # it yields any in-scope .js/.mjs URL, independent of `_fp_eps`.
                    # Still best-effort/guarded, and egress/scope-safe (M2: the root
                    # GET is scope-gated too, defense-in-depth).
                    try:
                        from amaterasu.agent import js_api_miner as _jm2
                        from amaterasu.agent.targeturl import (
                            loopback_host_egress as _lb2, target_url as _turl2)
                        _bbase = _turl2(host).rstrip("/")
                        _bundle_urls: list[str] = []
                        if rs.gate.allows(_bbase):  # M2: scope-gate the root GET
                            _bfetch = _jm2._direct_get if _lb2(_bbase) else _jm2._proxy_get
                            _bhtml = _bfetch(_bbase + "/")
                            _bsrcs = [_jm2._resolve(s, _bbase)
                                     for s in _jm2.extract_script_srcs(_bhtml)]
                            _bundle_urls = [u for u in dict.fromkeys(_bsrcs)
                                           if rs.gate.allows(u)
                                           and u.lower().endswith((".js", ".mjs"))]
                        if _bundle_urls:
                            fp.setdefault("js", {})["bundles"] = _bundle_urls
                            sd.set_fingerprint(fp)
                        rs.elog.subsystem("js_bundle_urls", host=host,
                                          phase="fingerprint",
                                          bundles=len(_bundle_urls))
                    except Exception as _bu_exc:
                        rs.elog.subsystem("js_bundle_urls", host=host,
                                          phase="fingerprint", bundles=0,
                                          error=repr(_bu_exc)[:200])
                    tech = fingerprint_mod.flat_tech(fp)
                    sub = next(s for s in rs.apex.state["subdomains"] if s["host"] == host)
                    sub["tech"] = tech
                    rs.apex.save()
                    # Everything downstream (cve_match -> msf_match ->
                    # cve_analyst, triage, hunt surface) consumes these
                    # counters, so they are also the upstream signal the
                    # health report uses to decide whether a silent
                    # downstream subsystem is dead or merely starved.
                    rs.elog.subsystem(
                        "fingerprint", host=host, phase="fingerprint",
                        products=len(cve_match_mod.fp_products(fp)),
                        endpoints=len((fp.get("js") or {}).get("endpoints") or []),
                        secrets=len(secs), sourcemaps=len(maps),
                        cves=len((fp.get("server") or {}).get("cve") or []),
                        tech=len(tech))
                    print(f"fingerprint {host}: tech={tech} "
                          f"cve={fp['server']['cve']} js={len(fp['js']['endpoints'])}")

    _subdomain_takeover_scan(rs)


def _subdomain_takeover_scan(rs: RunState) -> None:
    """Deterministic dangling-CNAME subdomain-takeover sweep over every enumerated
    in-scope host (runs once at the end of fingerprint). A confirmed takeover is a
    complete 2-fact detection-only finding on its own — no exploitation to hunt, no
    LLM judgment to apply — so a scope-audited confirm is promoted directly, the
    same spirit as the other deterministic oracles. Fail-open: any error leaves the
    phase untouched; never claims/registers the dangling resource (ROE)."""
    hosts = [s["host"] for s in rs.apex.state["subdomains"]
             if not s.get("variant_of")]
    # Always emit a subsystem event (wiring doctrine): a silent "0 findings" must be
    # distinguishable from "the scan never ran / errored". `ran`/`error` carry that.
    def _emit(ran: bool, *, scanned: int, findings: int, promoted: int, error=None):
        try:
            rs.elog.subsystem("subdomain_takeover",
                              host=getattr(rs, "apex_host", None) or "",
                              phase="fingerprint", ran=ran, hosts_scanned=scanned,
                              findings=findings, promoted=promoted, error=error)
        except Exception:
            pass
    if not hosts:
        _emit(False, scanned=0, findings=0, promoted=0, error="no-hosts")
        return
    egress_ok = rs.egress == "off" or rs.vpn_check_fn()
    try:
        findings = subdomain_takeover_mod.run_scan(
            hosts, in_scope_fn=rs.gate.allows, egress_ok=bool(egress_ok))
    except Exception as exc:  # fail-open: the sweep never sinks fingerprint
        print(f"subdomain-takeover: scan failed ({exc!r}); skipped")
        _emit(False, scanned=len(hosts), findings=0, promoted=0, error=repr(exc)[:200])
        return
    promoted = 0
    for f in findings:
        fhost = f.get("host") or ""
        # Layer-3 scope audit on the finding's OWN poc+url before promoting.
        if scope_audit(str(f.get("poc", "")) + " " + str(f.get("url", "")), rs.gate):
            continue
        try:
            added = rs.apex.subdomain(fhost).confirm({
                "vuln_class": "subdomain-takeover",
                "severity": f.get("severity", "medium"),
                "poc": f.get("poc", ""),
                "evidence": f.get("evidence", ""),
            })
        except Exception:
            added = False
        if added:
            promoted += 1
        rs.elog.emit("subdomain_takeover", host=fhost, phase="fingerprint",
                     detail={"confirmed": added, "provider": f.get("provider"),
                             "detection_path": f.get("detection_path"),
                             "severity": f.get("severity")})
    if findings:
        print(f"subdomain-takeover: {promoted}/{len(findings)} confirmed "
              f"dangling-CNAME takeover(s) promoted")
    _emit(True, scanned=len(hosts), findings=len(findings), promoted=promoted)


def _build_corpus_items_by_host(rs: RunState, *, pacer, send_fn,
                                _capture: dict | None = None) -> dict[str, list[dict]]:
    """Harvest -> probe -> rank the request corpus (Tasks 6/4/5,
    request-corpus-pipeline plan) for every subdomain this run has already
    enumerated, producing the per-host ranked rows `_battery_phase`'s
    `corpus_items_by_host` consumes via `_corpus_endpoints`.

    This is the one production call site that wires `harvest_requests` /
    `probe_corpus` / `rank_corpus` together -- without it those three
    functions never run outside their own tests (fix-round findings
    1/14/16), and `_run_battery` silently stays on the old mined-`surface`
    path forever. Active ffuf discovery inside `harvest_requests` is reserved
    for core-tier hosts (`fuzz_ok=True` only for `core_hosts`), the same
    reservation `fingerprint.collect`'s own `fuzz_ok` already applies a phase
    earlier -- never the wildcard/internal tier. The run's single `pacer`
    (built in `_phase_battery`) is threaded into both the harvest's ffuf pass
    and the probe pass, so this stage's active traffic shares the same
    cross-cutting rate ceiling as the battery executor.

    Fail-open: any stage raising leaves `out` at its already-computed value
    (`{}` if the raise happened before any host was ranked -- `out` is never
    reset on exception, only ever populated forward by the per-host ranking
    loop) so a corpus-pipeline bug degrades to `_battery_endpoints`' existing
    surface-only fallback, it never sinks the battery phase. The per-host
    telemetry-only computation (`dropped_over_budget`'s `injection_points`
    expansion) is isolated in its OWN try/except, nested inside the ranking
    loop, so a fault there can never discard a host's `out[host]` that was
    already assigned moments earlier (fix-round finding 1, round 2) -- it
    only degrades that one counter to the string `"unknown"`.

    Task 8 (request-corpus-pipeline plan): also emits one "corpus" subsystem
    event (`rs.elog`) on EVERY exit path -- the happy path, an empty-hosts or
    empty-harvest early-out (`reason="no_hosts"`/`"no_records"`), and a
    mid-pipeline exception (`error=repr(exc)`) -- so "every harvest tool
    errored" or "the scope gate denied everything" is never indistinguishable
    from "the corpus stage never ran" (fix-round findings 1/4/6/9: the
    original only emitted on the all-succeeded path). `detail` is now built
    INCREMENTALLY -- each stage's keys are assigned into it the moment that
    stage completes, not assembled into one dict literal only on the
    all-succeeded path -- so an exception partway through still emits
    whatever actually ran instead of all-zero counts (fix-round finding 1,
    round 2). The event carries every stage's count -- harvested/by_source/
    dispatch_failed/ffuf_calls (straight from `harvest_requests`' own
    `stats=`, the one source of truth), merge_skipped/merge_collapsed (both
    per-batch `harvest_requests` merges AND this function's own cross-batch
    `corpus.merge` call -- fix-round findings 1/3/10), deduped,
    probed/requests_sent/not_sent/live/dead/param_echo/probe_refused
    (`probe_corpus`'s own row shape, keyed off its explicit `sent`/
    `baseline_sent` booleans rather than a `refused`-string classification
    that drifted from `corpus_probe`'s own vocabulary -- fix-round findings
    2/5/6/7, round 2: `probed` is ROWS sent, not wire requests -- a live row
    with query params costs a second baseline GET -- `requests_sent` is the
    real wire volume, counted where the sends happen, never estimated here;
    `not_sent` is a row that never reached the wire at all; `dead` is only a
    row that WAS sent and came back neither live nor refused),
    probe_cap_dropped (`probe_corpus`'s own per-host cap truncation count,
    filled via its injected `stats=` -- fix-round findings 4/8, round 2: never
    subtracted here, which would be unattributable against its own internal
    merge), ranked/by_bucket/generic_tail (`rank_corpus`'s own `vuln_class`
    field on each selected item -- never recomputed), dropped_over_budget
    (the same `corpus.injection_points` count `rank_corpus._expand` itself
    expands minus what it actually selected, or the string `"unknown"` if
    that telemetry-only computation faulted), and paced_waits_s (the one
    shared `Pacer.stats()`). So a stage that silently truncates or a tool
    that silently contributed nothing stays visible, never indistinguishable
    from "found nothing" (spec acceptance). Finally, when hosts genuinely
    existed (`reason != "no_hosts"`) AND the stage genuinely shipped zero
    ranked items (`detail.get("ranked", 0) == 0`), an `error` is stamped on
    the event so `eval/health_report.py`'s existing `detail.error` ERROR
    escalation catches a dead-but-silent corpus instead of reading it as
    healthy (fix-round findings 3/9, round 2). The stamp is gated on
    `ranked == 0` itself, never on `dispatch_failed > 0` alone (Task 9
    fix-round-2 findings 1/4/10): a single archive-tool dispatch failure
    (one missing binary, one rate-limited lookup) is the common case on a
    real target and must not re-create the false ERROR alarm ruling 1 set
    out to remove when the corpus ranked fine regardless. A partial tool
    failure on an otherwise-healthy corpus is surfaced instead as the
    non-escalating `detail["degraded"]` field, never as `error`.

    The emit itself is wrapped in its own `try/except: pass`, OUTSIDE the
    computation `try`, so a telemetry fault (a bad `elog.emit` stub, a
    `_scrub_session` bug, a `pacer.stats()` shape drift) can never discard
    the already-computed `out` -- fix-round findings 2/5/8, mirroring the
    same discipline `EventLog.emit` already applies to its own notifier.

    `_capture` (R7, request-corpus-pipeline plan): this function runs
    BEFORE the battery itself (`_battery_phase`) ever sends a request, so
    it genuinely cannot know how many corpus items actually bound a
    template or were sent -- that is only knowable once `assemble()`/the
    executor run, moments later. By default (`_capture=None`, every
    existing direct caller) this function still emits its own "corpus"
    event immediately, with no `bound`/`sent` fields -- an honest answer
    for "what did harvest/probe/rank alone produce". `_phase_battery`
    (the one production caller) passes a dict here instead: this function
    fills it with the computed `detail`/`harvest_stats`/`reason`/`error`
    and SKIPS its own emit, so `_phase_battery` can add the real
    `bound`/`sent` (read back from each battered host's own
    `scenario_stats`, which `agent/battery/assemble.py`'s `corpus_bound`/
    `corpus_sent` counters now carry) and emit ONE final, complete event
    after battery has actually run."""
    harvest_stats: dict = {
        "harvested": 0, "dispatch_failed": 0, "dispatch_refused": 0,
        "ffuf_calls": 0, "by_source": {}, "merge_skipped": 0,
        "merge_collapsed": 0, "gate_denied": 0, "hosts_gate_denied": 0,
        "hosts_invalid": 0,
    }
    out: dict[str, list[dict]] = {}
    detail: dict = {}
    reason: str | None = None
    error: str | None = None
    _except_error: str | None = None
    total_hosts = 0

    def _merge_harvest_stats(batch_stats: dict) -> None:
        harvest_stats["harvested"] += batch_stats.get("harvested", 0)
        harvest_stats["dispatch_failed"] += batch_stats.get("dispatch_failed", 0)
        harvest_stats["dispatch_refused"] += batch_stats.get("dispatch_refused", 0)
        harvest_stats["ffuf_calls"] += batch_stats.get("ffuf_calls", 0)
        harvest_stats["gate_denied"] += batch_stats.get("gate_denied", 0)
        harvest_stats["hosts_gate_denied"] += batch_stats.get("hosts_gate_denied", 0)
        harvest_stats["hosts_invalid"] += batch_stats.get("hosts_invalid", 0)
        for tool, n in (batch_stats.get("by_source") or {}).items():
            harvest_stats["by_source"][tool] = harvest_stats["by_source"].get(tool, 0) + n
        merge_stats = batch_stats.get("merge") or {}
        harvest_stats["merge_skipped"] += merge_stats.get("skipped", 0)
        harvest_stats["merge_collapsed"] += merge_stats.get("merged", 0)

    try:
        from amaterasu.agent import recon_dispatch as recon_dispatch_mod
        from amaterasu.agent.corpus import merge as _corpus_merge
        from amaterasu.agent.corpus_probe import probe_corpus
        from amaterasu.agent.corpus_probe import _host_of as _corpus_host_of
        from amaterasu.agent.corpus_rank import CORPUS_BUDGET_PER_HOST, rank_corpus

        # R3: restrict to the host set `_battery_phase` will actually batter
        # -- a host already carrying a battery brief is skipped there
        # (orchestrator.py's own "already-battered" loud skip, `refresh`
        # never True in production today). Before this filter, an ordinary
        # resume ran the WHOLE harvest -> probe -> rank pipeline (a full
        # archive harvest, any content-discovery ffuf pass, and up to
        # PROBE_CAP_PER_HOST live probes PER HOST) for every subdomain, then
        # handed the result to a phase that discarded every bit of it
        # because every host was already battered -- real traffic spent on
        # work whose outcome was thrown away before it was ever used.
        all_subs = rs.apex.state.get("subdomains", [])
        subs = [s for s in all_subs if not rs.apex.subdomain(s["host"]).state.get("battery")]
        hosts = [s["host"] for s in subs]
        total_hosts = len(hosts)
        if not all_subs:
            reason = "no_hosts"
        elif not hosts:
            # Distinct from `no_hosts` (no subdomains exist at all): every
            # subdomain exists AND was already battered -- the resume case
            # this fix targets. Same honesty discipline as every other
            # early-exit reason this event already carries.
            reason = "all_hosts_battered"
        else:
            core_hosts = {s["host"] for s in subs if s.get("tier", "core") == "core"}
            core_list = [h for h in hosts if h in core_hosts]
            other_hosts = [h for h in hosts if h not in core_hosts]

            # The API catalog mined out of this run's own JS bundles
            # (recon/api_catalog.json) is a harvest source like gau/katana --
            # and on an SPA it is the ONLY one that yields params, since the
            # archive tools return static bundle URLs. Without it the
            # 2026-11-04 juice-shop benchmark harvested 6 param-less records,
            # ranked 0 injection points and battered an empty corpus. Pinned by
            # `test_phase_battery_feeds_the_mined_js_catalog_into_the_corpus`.
            _catalog_rows = _mined_catalog_rows(rs.apex.dir)
            _catalog_base = _host_seed_url(
                rs.apex.state.get("name") or rs.apex.dir.name).rstrip("/")

            records = []
            if core_list:
                _batch_stats: dict = {}
                records += recon_dispatch_mod.harvest_requests(
                    core_list, apex_dir=rs.apex.dir, gate=rs.gate, runner_fn=rs.runner_fn,
                    catalog_rows=_catalog_rows, base_url=_catalog_base,
                    fuzz_ok=getattr(rs, "content_discovery_enabled", False),
                    pacer=pacer, stats=_batch_stats)
                _merge_harvest_stats(_batch_stats)
            if other_hosts:
                _batch_stats = {}
                records += recon_dispatch_mod.harvest_requests(
                    other_hosts, apex_dir=rs.apex.dir, gate=rs.gate, runner_fn=rs.runner_fn,
                    fuzz_ok=False, pacer=pacer, stats=_batch_stats)
                _merge_harvest_stats(_batch_stats)

            if not records:
                reason = "no_records"
            else:
                # Final cross-batch dedup, ahead of `probe_corpus` (which
                # merges again internally -- idempotent on an already-deduped
                # list), so this function has its own `deduped` count to
                # report rather than estimating it from the two per-batch
                # harvests. `stats=` surfaces this merge's own skipped/
                # collapsed counts too (fix-round finding 10), not just the
                # per-batch ones already folded in above.
                _cross_merge_stats: dict = {}
                deduped_records = _corpus_merge(records, stats=_cross_merge_stats)
                harvest_stats["merge_skipped"] += _cross_merge_stats.get("skipped", 0)
                harvest_stats["merge_collapsed"] += _cross_merge_stats.get("merged", 0)

                _probe_stats: dict = {}
                rows = probe_corpus(deduped_records, send_fn=send_fn, scope_gate=rs.gate,
                                      pacer=pacer, stats=_probe_stats)
                detail["deduped"] = len(deduped_records)
                detail["probe_cap_dropped"] = _probe_stats.get("cap_dropped", 0)

                live_rows = [row for row in rows if row.get("live")]
                # `row["sent"]`/`row["baseline_sent"]` are set by
                # `corpus_probe._probe_one` itself at the one place each leg's
                # real wire send is attempted -- this consumer never has to
                # re-derive "was this sent" by classifying a `refused` string
                # (fix-round findings 2/6: a pre-send refusal set duplicated
                # here used to drift from corpus_probe's own vocabulary, and
                # a `probe-error:*` raised by a pre-send seam -- pacer.
                # acquire, scope_gate.allows -- was miscounted as sent
                # traffic).
                not_sent = sum(1 for row in rows if not row.get("sent"))
                sent_rows = [row for row in rows if row.get("sent")]
                probe_refused = sum(1 for row in sent_rows if row.get("refused"))
                dead = sum(1 for row in sent_rows if not row.get("live") and not row.get("refused"))
                param_echo_count = sum(1 for row in rows if row.get("param_echo"))
                # `probed` counts ROWS that were sent, not wire requests -- a
                # live row with query params costs a second (baseline) GET.
                # `requests_sent` is the real wire volume, counted where the
                # sends happen (`_probe_one`'s own `sent`/`baseline_sent`
                # flags), never estimated here -- fix-round findings 5/7.
                requests_sent = (sum(1 for row in rows if row.get("sent"))
                                  + sum(1 for row in rows if row.get("baseline_sent")))

                detail["probed"] = len(sent_rows)
                detail["requests_sent"] = requests_sent
                detail["not_sent"] = not_sent
                detail["live"] = len(live_rows)
                detail["dead"] = dead
                detail["param_echo"] = param_echo_count
                detail["probe_refused"] = probe_refused

                # A subdomain host (`localhost`, `a.t.com`) and the host its
                # URLs actually carry can DIFFER: `--target-base` resolves
                # `localhost` to `127.0.0.1:<port>` (every loopback eval), so
                # every harvested/catalog/probed URL is keyed under `127.0.0.1`
                # while `_battery_phase` -- and the bound/sent summation in
                # `_emit_corpus_event_with_bound_sent` -- look the corpus up by
                # the subdomain's OWN host (`localhost`). `_bare_host` strips the
                # PORT but not this name-vs-resolved-host difference, so the whole
                # ranked corpus landed under a host that was never battered and
                # `corpus_bound` stayed 0 despite a healthy ranked corpus (the
                # 2026-11-20/21 juice-shop `by_bucket{xss:4,sqli:1} ... bound:0`
                # signature). Map each URL's bare host back to the subdomain host
                # whose own seed URL resolves to it; fall back to the bare URL
                # host when nothing matches, so an unrelated/third-party host
                # stays keyed by itself and multi-host runs are unchanged.
                _host_alias: dict[str, str] = {}
                for _s in subs:
                    _sh = _s["host"]
                    _host_alias.setdefault(_bare_host(_sh), _sh)
                    try:
                        _seed_netloc = urlparse(_host_seed_url(_sh)).netloc
                    except Exception:  # noqa: BLE001 - never let keying crash the stage
                        _seed_netloc = ""
                    if _seed_netloc:
                        _host_alias.setdefault(_bare_host(_seed_netloc), _sh)

                by_host: dict[str, list[dict]] = {}
                for row in rows:
                    rec = row.get("record")
                    url = getattr(rec, "url", None) if rec is not None else None
                    if not url:
                        continue
                    # Bare host (never the netloc: `_host_of` keeps the port, so a
                    # nonstandard-port target would key under "localhost:3003").
                    # In amaterasu's model a subdomain IS a host and the port comes
                    # from `--target-base`, so the port is never part of a host's
                    # identity. (`_host_of` itself is left alone: corpus_probe uses
                    # it for per-netloc rate pacing, where the port is harmless.)
                    # Then alias the resolved host back to its subdomain host.
                    # Pinned by `test_corpus_reaches_a_nonstandard_port_host_not_
                    # just_the_default_port` and `test_corpus_bound_live.py`.
                    _url_host = _bare_host(_corpus_host_of(url))
                    by_host.setdefault(_host_alias.get(_url_host, _url_host), []).append(row)

                by_bucket: dict[str, int] = {}
                generic_tail = 0
                ranked_total = 0
                dropped_over_budget = 0
                dropped_over_budget_unknown = False
                # Task 9 fix-round-2 (findings 1/2/3): count a host whose
                # `rank_corpus` call itself raises -- that host's entire
                # ranked corpus is lost (no battery injection points for it),
                # and the only other trace was `dropped_over_budget_unknown`,
                # a flag already overloaded by the OTHER, benign case (a
                # `rank_corpus` whose stats dict just omitted the counter).
                # This counter is the one that can distinguish "a host
                # crashed" from "a counter was not reported" -- see the
                # degraded-folding below and `_publish_rank_detail`.
                rank_failed_hosts = 0

                # Task 9 fix-round-2 (findings 2/5/8/12): the four counters
                # below are published through this one helper, called from
                # BOTH the success tail of the loop AND the except branch
                # before its `continue` -- never only from the success tail.
                # The earlier shape set `dropped_over_budget_unknown = True`
                # in the except branch and then `continue`d straight past the
                # `detail[...] =` assignments, so the "unknown" marker only
                # ever reached the emitted event if a LATER host succeeded
                # and re-published it; a fault on the last host (or the only
                # host) left `detail["dropped_over_budget"]` at whatever a
                # prior host measured -- a hard, previously-measured number
                # presented as current, which is exactly the "never a hard
                # 0/number that reads as measured" case ruling 2 forbids.
                # Calling this after every iteration, success or fault, means
                # the published state always reflects the current
                # `dropped_over_budget_unknown` flag.
                def _publish_rank_detail() -> None:
                    detail["ranked"] = ranked_total
                    detail["by_bucket"] = dict(by_bucket)
                    detail["generic_tail"] = generic_tail
                    detail["dropped_over_budget"] = ("unknown" if dropped_over_budget_unknown
                                                       else dropped_over_budget)
                    detail["rank_failed_hosts"] = rank_failed_hosts

                for host, host_rows in by_host.items():
                    # `rank_corpus`'s own `stats=` out-param is now the one
                    # source of truth for this host's selection counts --
                    # never re-derived by re-running `corpus.injection_points`
                    # over the live rows a second time (Task 9 folded minor:
                    # that duplicated `_expand`'s own selection logic across
                    # two modules and would silently drift the moment
                    # `_expand` changes it).
                    host_stats: dict = {}
                    try:
                        ranked = rank_corpus(host_rows, budget=CORPUS_BUDGET_PER_HOST,
                                              stats=host_stats)
                    except Exception:  # noqa: BLE001 - one host's rank fault must not cost the rest
                        dropped_over_budget_unknown = True
                        rank_failed_hosts += 1
                        _publish_rank_detail()
                        continue
                    if ranked:
                        out[host] = ranked
                    ranked_total += len(ranked)
                    for vuln_class, n in host_stats.get("by_bucket", {}).items():
                        by_bucket[vuln_class] = by_bucket.get(vuln_class, 0) + n
                    generic_tail += host_stats.get("generic_tail", 0)
                    host_dropped = host_stats.get("dropped_over_budget")
                    if isinstance(host_dropped, int):
                        dropped_over_budget += host_dropped
                    else:
                        dropped_over_budget_unknown = True
                    _publish_rank_detail()
    except Exception as exc:  # noqa: BLE001 - a corpus bug must never sink the battery phase
        # Deliberately does NOT reset `out` to `{}` -- `out` only ever gains
        # entries from the per-host ranking loop above, so if the raise
        # happened before that loop ran it is already `{}`, and if it
        # happened partway through (e.g. the now-isolated telemetry-only
        # except above no longer reaches here at all) the hosts already
        # ranked must survive, matching this function's own docstring
        # ("leaves `out` at its already-computed value") instead of
        # contradicting it.
        error = repr(exc)
        # R7: captured separately from the alarm-condition `error` below
        # (which never overwrites this -- the alarm block is gated on
        # `error is None`) so `_phase_battery`'s deferred re-derivation
        # can tell "the pipeline itself crashed" (always an error,
        # regardless of ranked/bound) from "the alarm's own broad rule
        # fired" (which R7 replaces with a narrower one).
        _except_error = error

    # The stage genuinely ran (hosts existed) but shipped nothing rankable --
    # every harvest tool raised/overran (`dispatch_failed`), every harvest
    # tool returned but never really ran (`dispatch_refused` -- Task 10
    # Ruling 1 amendment: a down container, a missing/PATH-shadowed binary,
    # an egress refusal or a runner-side scope reject all come back as a
    # real `ToolResult` with `ran=False`/a non-zero `exit_code`, never a
    # raise, so the pre-amendment condition -- which only ever counted
    # `dispatch_failed` -- read this exact outage as the sanctioned clean-
    # empty case), every host was denied pre-dispatch by the scope gate
    # (`hosts_gate_denied == total_hosts` -- Task 10 Ruling 6: the mis-
    # anchored/carve-out-scope shape; NOTE this deliberately does NOT use
    # the per-URL `gate_denied` counter any more -- Ruling 6 found that
    # counter fires on the single most common katana/gau output shape
    # (third-party CDN/analytics URLs in otherwise-healthy stdout) with no
    # real defect present, and can never fire for the actual mis-anchored-
    # scope case because a host-level deny drops the host before a single
    # URL is ever parsed), or every probed record came back dead. Stamp an
    # `error` so eval/health_report.py's existing ERROR escalation (which
    # only ever looks at `detail.error`) catches this instead of reading
    # FIRED/healthy identically to a corpus that shipped 1200 ranked items
    # (fix-round findings 3/9). `reason == "no_hosts"` is excluded: no
    # subdomains existed yet, which is not this stage's own defect --
    # upstream recon/fingerprint specs already alarm on that absence of
    # input. `detail.get("ranked", 0) == 0` is ANDed in (never ORed with
    # `dispatch_failed > 0` alone, Task 9 fix-round-2 findings 1/4/10): a
    # single archive-tool dispatch failure is the common real-target case
    # and must never stamp `error` while the corpus still ranked something
    # -- that re-creates the exact false ERROR alarm ruling 1 was written to
    # kill, with a message ("zero ranked items") that directly contradicts
    # the event's own `ranked` counter.
    _all_hosts_gate_denied = (total_hosts > 0
                               and harvest_stats.get("hosts_gate_denied", 0) == total_hosts)
    if error is None and reason != "no_hosts" and detail.get("ranked", 0) == 0 and (
            harvest_stats["dispatch_failed"] > 0
            or harvest_stats.get("dispatch_refused", 0) > 0
            or harvest_stats["harvested"] > 0
            or _all_hosts_gate_denied):
        _why = [f"reason={reason}"] if reason else []
        if harvest_stats.get("dispatch_refused", 0) > 0 and harvest_stats["harvested"] == 0:
            _why.append(f"{harvest_stats['dispatch_refused']} harvest call(s) returned "
                        f"without running")
        if _all_hosts_gate_denied:
            _why.append(f"scope gate denied all {total_hosts} host(s) pre-dispatch")
        error = "corpus produced zero ranked items" + (f" ({', '.join(_why)})" if _why else "")
    else:
        # Task 9 fix-round-2 (findings 1/2/3/4/10): partial, non-escalating
        # faults -- a harvest-tool dispatch failure and/or a per-host
        # `rank_corpus` crash -- alongside a corpus that still ranked
        # something are visible but never stamped as `error` (that would
        # re-create the exact false ERROR alarm ruling 1 was written to
        # kill: a single missing/rate-limited archive tool, or one bad host
        # among many, is the common real-target case, not a corner case).
        _degraded_bits = []
        if harvest_stats["dispatch_failed"] > 0 and detail.get("ranked", 0) > 0:
            _degraded_bits.append(f"{harvest_stats['dispatch_failed']} harvest call(s) failed")
        if harvest_stats.get("dispatch_refused", 0) > 0 and detail.get("ranked", 0) > 0:
            _degraded_bits.append(
                f"{harvest_stats['dispatch_refused']} harvest call(s) returned without running")
        # Task 10 Ruling 6: `gate_denied` (distinct out-of-scope URLs seen)
        # never escalates to `error` on its own any more -- it is the
        # single most common katana/gau output shape (third-party CDN/
        # analytics URLs mixed into otherwise-healthy stdout) -- but it is
        # still worth a non-escalating note when the corpus ranked fine
        # regardless.
        if harvest_stats.get("gate_denied", 0) > 0 and detail.get("ranked", 0) > 0:
            _degraded_bits.append(
                f"{harvest_stats['gate_denied']} out-of-scope url(s) seen")
        _rank_failed_hosts = detail.get("rank_failed_hosts", 0)
        if _rank_failed_hosts > 0 and detail.get("ranked", 0) > 0:
            _degraded_bits.append(f"{_rank_failed_hosts} host(s) failed to rank")
        if _degraded_bits:
            detail["degraded"] = "; ".join(_degraded_bits)

    if rs.elog is not None:
        try:
            paced_waits_s = pacer.stats().get("total_wait_s", 0.0) if pacer is not None else 0.0
        except Exception:  # noqa: BLE001 - telemetry must never raise
            paced_waits_s = 0.0
        _harvest_detail = {
            "name": "corpus",
            "harvested": harvest_stats["harvested"],
            "by_source": harvest_stats["by_source"],
            "dispatch_failed": harvest_stats["dispatch_failed"],
            "dispatch_refused": harvest_stats.get("dispatch_refused", 0),
            "ffuf_calls": harvest_stats["ffuf_calls"],
            "gate_denied": harvest_stats["gate_denied"],
            "hosts_gate_denied": harvest_stats.get("hosts_gate_denied", 0),
            "hosts_invalid": harvest_stats.get("hosts_invalid", 0),
            "merge_skipped": harvest_stats["merge_skipped"],
            "merge_collapsed": harvest_stats["merge_collapsed"],
            "paced_waits_s": paced_waits_s,
        }
        if reason is not None:
            # `no_hosts`/`no_records`: a legitimate, fully-completed early
            # exit -- the stage was entered and genuinely had no further
            # work to do, so 0 is an honest account of every downstream
            # counter, not a measured-zero masking a stage that never ran
            # (that is the OTHER case, below).
            full_detail = {
                **_harvest_detail,
                "deduped": 0, "probed": 0, "requests_sent": 0, "not_sent": 0,
                "live": 0, "dead": 0, "param_echo": 0, "probe_refused": 0,
                "ranked": 0, "by_bucket": {}, "generic_tail": 0,
                "dropped_over_budget": 0, "probe_cap_dropped": 0,
            }
        else:
            # Task 9 fix-round-2 (finding 7): no pre-seeded zeros here -- a
            # counter whose stage never ran because of a mid-pipeline
            # exception (e.g. `probe_corpus` raising before `detail["probed"]`
            # etc. are ever assigned) stays ABSENT from the event, so
            # `cost_report._format`'s `?` rendering fires instead of a
            # measured-looking 0 that would understate real wire traffic
            # already sent (e.g. `requests_sent: 0` after probes already hit
            # the target). The pre-seed previously made every one of these
            # keys always present, so that `?` branch had no live path.
            full_detail = dict(_harvest_detail)
        full_detail.update(detail)
        if reason is not None:
            full_detail["reason"] = reason
        if error is not None:
            full_detail["error"] = error
        if _capture is not None:
            # R7: defer to `_phase_battery`, which adds bound/sent (only
            # knowable once battery has actually run) and emits once.
            _capture["detail"] = full_detail
            _capture["harvest_stats"] = dict(harvest_stats)
            _capture["reason"] = reason
            _capture["error"] = error
            _capture["except_error"] = _except_error
            _capture["total_hosts"] = total_hosts
        else:
            try:
                rs.elog.emit("subsystem", phase="battery", detail=full_detail)
            except Exception:  # noqa: BLE001 - telemetry must never raise
                pass

    return out


def _build_oob_collaborator(rs: RunState):
    """Build the battery's out-of-band collaborator, EGRESS-GATED and
    FAIL-CLOSED. An OOB callback travels the network, so the real
    interactsh-backed collaborator is built only when egress is actually on and
    masking the operator's IP (`rs.vpn_check_fn`); every other case -- egress
    off, an offline/mock run, no interactsh server configured, or any error --
    yields a NullCollaborator (every OOB arm stays weak, a lead never EVIDENCE).
    `build_collaborator` itself never raises; this wrapper adds the egress
    verdict + proxy routing and is belt-and-braces wrapped too."""
    try:
        from amaterasu.agent.battery.collaborator import build_collaborator
        from amaterasu.agent.provider import FakeProvider
        offline = bool(getattr(rs, "mock", False)) or isinstance(
            getattr(rs, "provider", None), FakeProvider)
        tier = getattr(rs, "egress", "off") or "off"
        egress_safe = False
        if not offline and tier != "off":
            vcf = getattr(rs, "vpn_check_fn", None)
            try:
                egress_safe = bool(vcf()) if callable(vcf) else False
            except Exception:
                egress_safe = False
        # Route interactsh register/poll through the egress proxy (never the
        # operator's bare IP) when on the proxy tier.
        proxy = None
        if egress_safe and tier == "proxy":
            try:
                from amaterasu.arsenal.egress.config import PROXY_URL
                proxy = PROXY_URL
            except Exception:
                proxy = None
        return build_collaborator(egress_safe=egress_safe, proxy=proxy)
    except Exception:
        from amaterasu.agent.battery.oracle import NullCollaborator
        return NullCollaborator()


def _run_xss_surface_lane(rs: RunState) -> None:
    """XSS-surface lane (Task 4): deterministic injection-point enumeration +
    DOM-sink bundle scan. Run at the START of the battery phase -- BEFORE each
    host's `_battery_endpoints` reads `sd.state["surface"]` (`_run_battery` ->
    `_battery_endpoints`), so the enumerated param-bearing `xss` leads are
    already present for the reflected-XSS battery templates to bind (zero-LLM
    reflected confirmation).

    This is the I1 relocation fix: the lane used to run inside `_phase_hunt`,
    AFTER the battery had already assembled its endpoints (battery runs before
    hunt and re-assembly is guarded off), so its appended `source="xss-surface"`
    reflected items reached NO consumer in-run. The dom-sink candidates it
    stashes on `sd.state["xss_dom_sink_candidates"]` are saved to state and
    consumed LATER by `_battery_bridge`'s dom-xss routing during the (always-run)
    hunt phase -- a single callsite feeds BOTH consumers.

    - bundle_urls: fp["js"]["bundles"] (resolved <script src> URLs the
      fingerprint phase persists) + fp["js"]["sourcemaps"]; NOT
      fp["js"]["endpoints"] (API paths mined FROM INSIDE a bundle's text).
    - routes: this host's slice of `crawl-routes.json` (the live --crawl
      route list `_crawl_seed_surface` now persists from `crawl_live`'s own
      `result["routes"]`, when --crawl ran) merged by `xss_surface.run`
      itself with bundle-text-derived routes (its inline route-table token
      path). `--crawl` is opt-in, so this file is often absent/empty -- the
      bundle-text path is what keeps the lane fed on a run without it.
    - body_fn: `_xss_surface_body_fn(host)` (js_api_miner plain-HTTP bundle
      fetcher; direct for loopback, egress proxy otherwise). run() scope-gates
      each URL first. Tests inject a fake body_fn directly.

    Guarded per host: a failure never breaks the battery phase.
    """
    _xss_crawl_routes: list[str] = []
    try:
        import json as _xss_json
        _routes_path = Path(rs.apex.dir) / "crawl-routes.json"
        if _routes_path.exists():
            _xss_crawl_routes = _xss_json.loads(_routes_path.read_text(encoding="utf-8")) or []
    except Exception:
        _xss_crawl_routes = []
    for sub in rs.apex.state.get("subdomains", []):
        host = sub["host"]
        sd = rs.apex.subdomain(host)
        try:
            _xss_fp = sd.state.get("fingerprint") or {}
            _xss_js = _xss_fp.get("js", {}) or {}
            _xss_bundle_urls = list(dict.fromkeys(
                (_xss_js.get("bundles") or []) + (_xss_js.get("sourcemaps") or [])))
            # Parsed-netloc match, not a substring test -- `host in r` would
            # also match an unrelated route on "xh.test" for host "h.test".
            # scope_gate re-filters downstream too, so this was never a
            # safety issue, just a correctness one worth tightening.
            _xss_host_routes = [r for r in _xss_crawl_routes
                                if isinstance(r, str) and urlparse(r).netloc == host]
            xss_surface.run(
                sd, bundle_urls=_xss_bundle_urls, routes=_xss_host_routes, fingerprint=_xss_fp,
                body_fn=_xss_surface_body_fn(host), scope_gate=rs.gate,
                budget=XSS_SURFACE_BUNDLE_BUDGET, elog=rs.elog,
                host_tech=_xss_fp.get("server"))
        except Exception as exc:  # noqa: BLE001 - degrade, never break the battery phase
            try:
                rs.elog.subsystem("xss_surface", ran=False, fired=False,
                                  error=repr(exc)[:160])
            except Exception:
                pass


def _phase_battery(rs: RunState) -> None:
    """battery: the deterministic pre-hunt exploit battery (seed-only, zero-LLM).

    One `Pacer` per run (not per host) so the cross-cutting rate ceiling
    (agent/pacer.py, spec §9) actually bounds total volume across every
    subdomain this phase touches, using the repo-default rates
    (config.RATE_PER_HOST_RPS/RATE_PER_APEX_RPS). `corpus_items_by_host` is
    now built by `_build_corpus_items_by_host` (the harvest -> probe -> rank
    pipeline, Task 6/4/5) and threaded into `_battery_phase` -- see that
    function's docstring for the per-host endpoint shape it produces.
    """
    rs.set_phase("battery")
    # XSS-surface lane (I1): enumerate reflected injection points + scan DOM
    # sinks BEFORE any host's `_battery_endpoints` reads sd.state["surface"],
    # so the appended param-bearing `xss` leads are templated by the battery
    # (the dom stash it also sets is consumed later by `_battery_bridge`).
    _run_xss_surface_lane(rs)
    bsend = rs.battery_send_fn or replay_mod.build_send_fn()
    from amaterasu.agent import config as config_mod
    from amaterasu.agent.pacer import Pacer
    from amaterasu.agent.provider import FakeProvider
    # Offline-run detection: `rs.mock` (set directly, or re-derived from
    # isinstance(provider, FakeProvider) at `_phase_triage` -- but triage
    # does not run in every `phases=` list, e.g. a battery-only test) OR the
    # provider being a FakeProvider directly, checked again here so a
    # battery-only phase list still gets it right. Either signal means no
    # real traffic is being sent (fake runner_fn/send_fn), so the real
    # clock/sleep here would only burn WALL-CLOCK time for no safety
    # benefit -- R2's archive-crawl budget alone is ~60s/host of real sleep
    # at the repo-default rate. A genuinely real run (real provider, real
    # runner_fn) keeps the real clock/sleep -- the whole point of the pacer.
    _offline = bool(getattr(rs, "mock", False)) or isinstance(getattr(rs, "provider", None), FakeProvider)
    pacer = Pacer(per_host_rps=config_mod.RATE_PER_HOST_RPS,
                  per_apex_rps=config_mod.RATE_PER_APEX_RPS,
                  sleep_fn=(lambda _s: None) if _offline else time.sleep)
    _capture: dict = {}
    corpus_items_by_host = _build_corpus_items_by_host(rs, pacer=pacer, send_fn=bsend,
                                                        _capture=_capture)
    # B3b: stash the phase's own WriteLedger on `rs` so the post-explore_bot
    # IIV-only pass (`_phase_iiv_explore_battery`) can share it -- a genuine
    # run-wide BATTERY_MAX_WRITES_PER_RUN across BOTH passes.
    from amaterasu.agent.battery.executor import WriteLedger as _WriteLedger
    rs.battery_write_ledger = _WriteLedger()
    collaborator = _build_oob_collaborator(rs)
    n_battery = _battery_phase(rs.apex, in_scope=rs.in_scope, send_fn=bsend, elog=rs.elog,
                                refresh=rs.battery_refresh, pacer=pacer,
                                write_ledger=rs.battery_write_ledger,
                                corpus_items_by_host=corpus_items_by_host,
                                collaborator=collaborator)
    print(f"battery: ran on {n_battery} host(s)")
    _emit_corpus_event_with_bound_sent(rs, _capture, corpus_items_by_host)


def _emit_corpus_event_with_bound_sent(rs: RunState, capture: dict,
                                        corpus_items_by_host: dict) -> None:
    """R7 (request-corpus-pipeline plan): finishes the "corpus" subsystem
    event `_build_corpus_items_by_host` deferred (via `_capture`) once
    battery has actually run, adding `bound`/`sent` -- the one pair of
    numbers that would have surfaced R5/R6 being broken on the first real
    run (`bound>0, sent==0` reads as "we harvested/ranked/probed real
    surface and then sent none of it", instead of `ranked=1200` alone
    reading as a triumph) -- and re-deriving the error/degraded split on
    the narrower, stage's-own-defect rule this task fixes:

    error (escalating) iff reason is a genuine mid-run defect (not an
    early, legitimate "nothing to do" exit) AND one of: a harvest-tool
    dispatch itself failed/was refused, every host was scope-gate-denied
    pre-dispatch, OR (`live > 0 and bound == 0`) -- the stage genuinely
    had live surface and bound none of it to a template, the signature a
    broken R5/R6 seam would leave. `harvested > 0 and ranked == 0` (the
    ordinary mostly-dead-archive-history outcome) and `live == 0` are no
    longer escalating on their own -- they become a non-escalating
    `degraded` note with the counters still visible, never `error`
    (Ruling 1's false-alarm problem, which `harvested > 0` alone used to
    re-create here)."""
    detail = capture.get("detail")
    if detail is None or rs.elog is None:
        return  # rs.elog was None at build time -- nothing was captured to finish
    harvest_stats = capture.get("harvest_stats") or {}
    reason = capture.get("reason")
    total_hosts = capture.get("total_hosts", 0)
    # A genuine mid-pipeline CRASH (harvest/probe/rank itself raised) is
    # always a real defect, independent of the ranked/bound counters below
    # -- captured separately from the alarm-condition `error`
    # (`_build_corpus_items_by_host`'s own `except_error`, set ONLY inside
    # its except block, never by the old broad alarm rule) so it is never
    # discarded by the narrower re-derivation here.
    except_error = capture.get("except_error")

    bound = 0
    sent = 0
    for host in corpus_items_by_host or {}:
        sd = rs.apex.subdomain(host)
        scenario_stats = (sd.state.get("battery") or {}).get("scenario_stats") or {}
        bound += scenario_stats.get("corpus_bound", 0)
        sent += scenario_stats.get("corpus_sent", 0)
    detail["bound"] = bound
    detail["sent"] = sent

    if except_error is not None:
        detail["error"] = except_error
        detail.pop("degraded", None)
        try:
            rs.elog.emit("subsystem", phase="battery", detail=detail)
        except Exception:  # noqa: BLE001 - telemetry must never raise
            pass
        return

    # Below here the pipeline ran to completion (no crash) -- the OLD
    # (pre-R7) alarm-condition `error`, if any, is cleared: it used a
    # broader rule (ORing in `harvested > 0` alone, Ruling 1's exact
    # false-alarm shape) that this task replaces. Any `degraded` string
    # `_build_corpus_items_by_host` already computed (partial, non-
    # escalating faults alongside a healthy corpus: a single dispatch
    # failure, a gate-denied URL, a host that failed to rank -- all still
    # correct and unchanged by R7) is KEPT and appended to, never wiped.
    detail.pop("error", None)
    existing_degraded = detail.get("degraded")

    all_hosts_gate_denied = (total_hosts > 0
                             and harvest_stats.get("hosts_gate_denied", 0) == total_hosts)
    live = detail.get("live", 0)
    ranked = detail.get("ranked", 0)
    harvested = harvest_stats.get("harvested", 0)
    # A legitimate, fully-completed early exit (no subdomains yet at all,
    # or every host already battered -- R3) is never this stage's OWN
    # defect -- it is upstream absence of input, or not even an attempt
    # this call. "no_records" (a real but empty harvest) is NOT in this
    # set -- a dispatch failure that produced zero records is still this
    # stage's own defect, same as before R7.
    _legitimate_early_exit = reason in ("no_hosts", "all_hosts_battered")

    error = None
    degraded_bits: list[str] = [existing_degraded] if existing_degraded else []
    if not _legitimate_early_exit:
        _why = []
        if ranked == 0 and harvest_stats.get("dispatch_failed", 0) > 0:
            _why.append(f"{harvest_stats['dispatch_failed']} harvest call(s) failed")
        if ranked == 0 and harvest_stats.get("dispatch_refused", 0) > 0:
            _why.append(f"{harvest_stats['dispatch_refused']} harvest call(s) returned "
                        f"without running")
        if ranked == 0 and all_hosts_gate_denied:
            _why.append(f"scope gate denied all {total_hosts} host(s) pre-dispatch")
        if live > 0 and bound == 0:
            _why.append(f"{live} live record(s) but 0 bound a battery template")
        if _why:
            error = "corpus stage defect (" + ", ".join(_why) + ")"
        else:
            if harvested > 0 and ranked == 0:
                degraded_bits.append(
                    f"{harvested} harvested but 0 ranked (likely all-dead archive history)")
            if live == 0 and harvested > 0:
                degraded_bits.append("0 live records")
    if error is not None:
        detail["error"] = error
        detail.pop("degraded", None)
    elif degraded_bits:
        detail["degraded"] = "; ".join(degraded_bits)
    else:
        detail.pop("degraded", None)
    try:
        rs.elog.emit("subsystem", phase="battery", detail=detail)
    except Exception:  # noqa: BLE001 - telemetry must never raise
        pass


def _phase_explore_bot(rs: RunState) -> None:
    """explore_bot (Task 8): cheap, qwen-driven active exploration per fingerprinted
    host. Dedicated alternate_fallback HybridProvider; offline under --mock."""
    rs.set_phase("explore_bot")
    from amaterasu.agent import explore_bot as explore_bot_mod
    from amaterasu.agent.provider import FakeProvider as _FakeProviderCls
    _explore_mock = isinstance(rs.provider, _FakeProviderCls)
    if _explore_mock:
        explore_provider = rs.provider
        # Keep --mock/tests fully offline. Whether a REAL CDPBackend()
        # construction succeeds here is environment-dependent (it quietly
        # succeeds in any sandbox where chrome-devtools-mcp is reachable),
        # and when it does, run_loop proceeds to call provider.complete()
        # for real — silently consuming a FakeProvider test's tightly
        # scripted response queue out of order and corrupting unrelated
        # call-order assertions elsewhere in the pipeline. Force a backend
        # that always fails fast instead, same deterministic-offline
        # promise every other --mock/test seam in this file already makes.
        def _explore_backend_factory():
            raise RuntimeError("explore_bot backend disabled under --mock")
    else:
        from amaterasu.agent.config import OLLAMA_BASE_URL, OLLAMA_MODEL
        from amaterasu.agent.deepseek.provider import DeepSeekProvider
        from amaterasu.agent.ollama_provider import HybridProvider
        _explore_ds = DeepSeekProvider(rs.in_scope, event_log=rs.elog)
        explore_provider = HybridProvider(
            _explore_ds, base_url=OLLAMA_BASE_URL, model=OLLAMA_MODEL,
            alternate_fallback=True)
        # IIV needs REQUEST BODIES, and the bare default selector prefers
        # LightpandaBackend (LPD_TOKEN set), whose get_request() returns no body --
        # that left explore_bot's capture inert (battery_iiv_bodies=0) in the
        # preferred prod config. So whenever the post-explore_bot IIV pass will run
        # (battery on) or the operator asked for `--browser-driver chrome-devtools`,
        # explore_bot opens a real chrome-devtools-mcp CDPBackend instead.
        _want_cdp = bool(getattr(rs, "battery_enabled", False)
                         or getattr(rs, "browser_driver", None) == "chrome-devtools")
        rs.explore_backends = {}      # backend class name -> captures_request_body

        def _explore_backend_factory():
            from amaterasu.agent import browser_backend as _bb
            backend = None
            if _want_cdp:
                try:
                    backend = _bb.open_cdp_backend(rs.apex_host, rs.apex.dir, rs.in_scope)
                except Exception as exc:  # noqa: BLE001 - degrade, but loudly
                    print(f"WARNING: explore_bot could not open a body-capable "
                          f"chrome-devtools backend ({exc!r}); falling back to the "
                          f"default backend -- IIV request bodies will NOT be captured")
                    if rs.elog is not None:
                        rs.elog.subsystem("explore_bot_backend", phase="explore_bot",
                                          status="cdp_unavailable", error=repr(exc))
            if backend is None:
                backend = _bb.get_browser_backend()
            rs.explore_backends[type(backend).__name__] = bool(
                getattr(backend, "captures_request_body", False))
            return backend
    n_explore_bot = 0
    for sub in rs.apex.state["subdomains"]:
        sd = rs.apex.subdomain(sub["host"])
        # Liveness/surface gate: same signal cve_analyst's dispatch already
        # uses to skip a host (sd.state["fingerprint"] unset/empty) -- a host
        # with no fingerprint has no confirmed live surface to spend a real
        # browser-driven LLM loop on. Without this, a wide-scope target means
        # an unbounded number of real multi-iteration explore_host() runs.
        if not sd.state.get("fingerprint"):
            continue
        # Telemetry identity (additive): one agent_id per explore_host() dispatch
        # (it may run several flow_cap attempts internally — one agent, one id),
        # with a dispatch marker as its causal parent. Especially load-bearing
        # here: run_loop's per-iteration "explore_step" events (perceive_think_act)
        # are the only way to tell this agent "thinking" (a slow LLM call between
        # browser actions) apart from "stalled", since the wrap-up subsystem event
        # below fires only once, after the whole host is done.
        _agent_id = _safe_agent_id(rs.elog, "explore_bot", sub["host"])
        _dispatch_id = rs.elog.emit("agent_dispatch", host=sub["host"], phase="explore_bot",
                                    detail={"agent_id": _agent_id})
        try:
            result = explore_bot_mod.explore_host(
                sub["host"], scope_gate=rs.gate, provider=explore_provider,
                sd=sd, event_log=rs.elog, backend_factory=_explore_backend_factory,
                apex_dir=rs.apex.dir,
                agent_id=_agent_id, parent=_dispatch_id)
        except Exception as exc:  # noqa: BLE001 - a bad host never sinks the phase
            rs.elog.emit("explore_bot_error", host=sub["host"], phase="explore_bot",
                         agent_id=_agent_id, parent=_dispatch_id,
                         detail={"error": repr(exc)})
            continue
        n_explore_bot += 1
        rs.elog.subsystem("explore_bot", host=sub["host"], phase="explore_bot",
                          agent_id=_agent_id,
                          status=result.get("status"),
                          surface_added=result.get("surface_added", 0),
                          suspected_added=result.get("suspected_added", 0))
    print(f"explore_bot: ran on {n_explore_bot} host(s)")


def _merge_battery_brief(prior: dict | None, new: dict | None,
                          *, results_key: str = "iiv") -> dict:
    """Merge a second battery pass's brief INTO a prior one -- additive,
    never a replacement (`sd.set_battery` itself just assigns
    `self.state["battery"] = brief` wholesale, so a caller that wants to
    layer a second pass on top of an existing brief must do this merge
    itself before calling `set_battery` again).

    `confirmed_classes`/`refused_classes` union+sort; `signals`/
    `staged_candidates` union with a (url, param, vuln_class)/(url,
    vuln_class, source) dedup key so the same lead surfacing twice doesn't
    duplicate; `cleared_classes` is recomputed the same way `_battery_brief`
    derives it (union minus whatever either pass confirmed or signaled) so a
    class the IIV pass newly confirms/signals is dropped from `cleared` even
    if the phase-4 pass had cleared it. `authz_candidates` is left as
    whatever the prior brief already carried -- the IIV pass never produces
    any. `results`/`scenario_stats` are kept under the second pass's own
    `<results_key>_results`/`<results_key>_scenario_stats` keys (default
    `iiv_*`; the XXE explore pass passes `results_key="xxe"`), so a second
    pass's raw rows/stats are never confused with -- or silently overwrite --
    the phase-4 battery's own OR a sibling explore pass's own (IIV and XXE
    both merge onto the SAME phase-4 brief, each under its own key).
    """
    prior = dict(prior) if prior else {}
    new = new or {}

    merged = dict(prior)
    merged["confirmed_classes"] = sorted(
        set(prior.get("confirmed_classes", [])) | set(new.get("confirmed_classes", [])))

    def _dedup(existing: list[dict], incoming: list[dict], key_fields: tuple[str, ...]) -> list[dict]:
        out = list(existing)
        seen = {tuple(item.get(f) for f in key_fields) for item in existing}
        for item in incoming:
            k = tuple(item.get(f) for f in key_fields)
            if k not in seen:
                seen.add(k)
                out.append(item)
        return out

    merged["signals"] = _dedup(prior.get("signals", []) or [], new.get("signals", []) or [],
                               ("url", "param", "vuln_class"))
    merged["staged_candidates"] = _dedup(
        prior.get("staged_candidates", []) or [], new.get("staged_candidates", []) or [],
        ("url", "vuln_class", "source"))

    confirmed_set = set(merged["confirmed_classes"])
    signaled_set = {s.get("vuln_class") for s in merged["signals"]}
    cleared = ((set(prior.get("cleared_classes", []) or [])
                | set(new.get("cleared_classes", []) or []))
               - confirmed_set - signaled_set)
    merged["cleared_classes"] = sorted(cleared)
    merged["refused_classes"] = sorted(
        set(prior.get("refused_classes", []) or []) | set(new.get("refused_classes", []) or []))

    # Never overwrite the phase-4 battery's own `results`/`scenario_stats`
    # (not even when prior has none yet -- a pre-explore_bot resume still
    # must not read "iiv ran" as "the main battery ran").
    if "results" in prior:
        merged["results"] = prior["results"]
    if "scenario_stats" in prior:
        merged["scenario_stats"] = prior["scenario_stats"]
    merged[f"{results_key}_results"] = new.get("results", [])
    merged[f"{results_key}_scenario_stats"] = new.get("scenario_stats", {})
    return merged


def _content_type_is_non_json(content_type: str | None) -> bool:
    """True only for an OBSERVED, non-JSON content-type (architect F4): the
    four IIV templates are all `content_type: application/json` and mutate a
    parsed JSON body, so a captured urlencoded/multipart/xml body sent under
    that header would be a wasted write + a likely 4xx, not a real probe.
    An absent/unknown content-type still passes (the common case for a
    capture that omitted the header -- same "try JSON, it's the common case
    left" default `corpus._body_shape_for` already applies)."""
    if not content_type:
        return False
    return "json" not in str(content_type).lower()


def _content_type_is_xml_soap(content_type: str | None) -> bool:
    """True only for an OBSERVED XML or SOAP request content-type -- the two
    XXE templates (`agent/battery/templates/xxe/*.yaml`) are
    `content_type_profile: [xml, soap]` and bind SOLELY on this signal
    (`loader.match_templates`' content-type gate; XXE reads no `body_shape`,
    `param`, or `class_profile`). This is the exact inverse of
    `_content_type_is_non_json`: the XXE explore route keeps precisely the
    records IIV skips. An absent/unknown content-type does NOT qualify -- XXE
    must never fire on a host that never spoke XML (the content-type gate is
    the whole reason the class is safe to run unsupervised: it fires only
    where the server actually parses XML, never on the bare apex)."""
    if not content_type:
        return False
    ct = str(content_type).lower()
    return "xml" in ct or "soap" in ct


def _explore_xxe_records(host: str, rows: list[dict], *,
                          gate=None) -> tuple[list, int]:
    """The deduped, XML/SOAP-body `RequestRecord`s explore_bot captured for
    ONE host, from `_explore_capture_rows`' flat output -- plus a count of
    records skipped for a non-XML/SOAP observed content-type, so the caller
    can fold it into the `battery_xxe` telemetry instead of silently dropping
    it.

    The exact XML/SOAP twin of `_explore_iiv_records` (see its docstring for
    why this bypasses both `_build_corpus_items_by_host`'s
    classify()-by-param-name harvest and `_corpus_endpoints`/
    `_corpus_safe_endpoints`, the latter of which refuses every POST outright
    before `assemble()` ever sees it regardless of a template's own
    `safety=="minimal-write"`). `from_capture` (one record per row) + `merge`
    (cross-row dedup/union) is the whole pipeline the XXE class needs: it
    binds on the request's observed content-type alone, and the real
    write-safety gate lives in `executor.run` (`_write_gate`, keyed on the
    template's own `safety`), never here.

    Keeps ONLY records whose observed content-type is XML/SOAP AND that
    carried a real body (`body_shape` -- a bodyless request under an XML
    content-type is not an XML submission worth probing). `gate`, when given,
    re-checks each record's URL (defense in depth -- explore_bot's own
    dispatch is already scope-gated pre-capture)."""
    from amaterasu.agent import corpus as corpus_mod

    host_rows = [r for r in rows
                 if _bare_host(urlparse(r.get("url") or "").netloc) == host]
    records = corpus_mod.merge(
        corpus_mod.from_capture(row, source="explore") for row in host_rows)
    out = []
    skipped_non_xml = 0
    for rec in records:
        if not _content_type_is_xml_soap(getattr(rec, "content_type", None)):
            skipped_non_xml += 1
            continue
        if not rec.body_shape:
            continue
        if gate is not None and not gate.allows(rec.url):
            continue
        out.append(rec)
    return out, skipped_non_xml


def _xxe_endpoint_from_record(rec, idx: int) -> dict:
    """One XXE-bindable endpoint dict from an XML/SOAP-body `RequestRecord`.

    The XXE templates bind SOLELY on `content_type` (`loader.match_templates`'
    content-type gate), so `content_type` + `inject_at: body` are the fields
    that matter; `vuln_class`/`param`/`params`/`body_shape` are not read on
    the XXE binding path (no XXE template declares a `class_profile`/
    `param_profile`), but `content_type` and a body injection point ARE. The
    template supplies its own payload body on the wire, never the captured
    one, so no captured user data leaves this process. `corpus_rank` carries
    order the same way a corpus-sourced item does."""
    return {
        "method": rec.method,
        "path": urlparse(rec.url).path or "/",
        "url": rec.url,
        "inject_at": "body",
        "content_type": rec.content_type,
        "vuln_class": "xxe",
        "corpus_rank": idx,
    }


def _explore_iiv_records(host: str, rows: list[dict], *,
                          gate=None) -> tuple[list, int]:
    """The deduped, body-carrying `RequestRecord`s explore_bot captured for
    ONE host, from `_explore_capture_rows`' flat (every host in one list)
    output -- plus a count of records skipped for a non-JSON observed
    content-type (architect F4), so the caller can fold it into the
    `battery_iiv` telemetry instead of silently dropping it.

    Deliberately NOT `_build_corpus_items_by_host`'s harvest -> probe ->
    rank pipeline: that pipeline's own `corpus_rank._expand` classifies every
    injection point by `param_patterns.classify(param_name)`, which can
    never produce `vuln_class=improper-input-validation` (it is a
    method+body-shape class, not a param-NAME bucket -- see
    `agent/battery/loader.py`'s module comment) -- the IIV templates would
    never bind no matter how rich the harvested corpus. Also deliberately
    NOT `_corpus_endpoints`/`_corpus_safe_endpoints`: that gate refuses any
    endpoint whose own captured method is POST/PUT/PATCH/DELETE outright,
    with no exception for a template's own `safety=="minimal-write"`
    declaration -- it predates the IIV templates and would silently drop
    every IIV endpoint before `assemble()` ever saw it. `from_capture` (one
    record per row) + `merge` (cross-row dedup/union) is the whole pipeline
    this class actually needs; the real write-safety gate lives where it
    belongs, in `executor.run` (`_write_gate`/`_leg_gate`, keyed on the
    template's own `safety`), not here.

    `gate`, when given, re-checks each record's URL (defense in depth --
    explore_bot's own dispatch is already scope-gated pre-capture; this is
    the same belt-and-suspenders the harvest pipeline applies to every
    capture row via `gate.allows`)."""
    from amaterasu.agent import corpus as corpus_mod

    host_rows = [r for r in rows
                 if _bare_host(urlparse(r.get("url") or "").netloc) == host]
    records = corpus_mod.merge(
        corpus_mod.from_capture(row, source="explore") for row in host_rows)
    out = []
    skipped_non_json = 0
    for rec in records:
        if not rec.body_shape:
            continue
        if _content_type_is_non_json(getattr(rec, "content_type", None)):
            skipped_non_json += 1
            continue
        if gate is not None and not gate.allows(rec.url):
            continue
        out.append(rec)
    return out, skipped_non_json


def _iiv_endpoint_from_record(rec, idx: int) -> dict:
    """One IIV-bindable endpoint dict (`loader.match_templates`'
    `class_profile` shape) from a body-carrying `RequestRecord` -- the exact
    fields `loader._iv_can_bind`/`executor.to_scenarios` read:
    `vuln_class=improper-input-validation` (so ONLY the four IIV templates'
    `class_profile` binds here), `body_shape` (the observed-body gate), and
    `corpus_rank` (so `_order_iiv`'s endpoint-major ordering/per-endpoint cap
    sees distinct endpoints as distinct, same as a corpus-sourced item).

    `headers`/`params`/`param` were dropped (architect F5): verified against
    every `ep.get(...)` read in `loader.py`/`assemble.py`/`executor.py` --
    `params`/`param` are read only inside `match_templates`' `param_profile`
    branch, which no IIV template populates (IIV templates declare
    `class_profile` only), so `ep.get("params")` there always sees the same
    empty set whether the key is absent or `[]`, and `ep.get("param")` the
    same `None` whether absent or explicitly set. `headers` IS read
    (`executor.to_scenarios`' `base_headers`) and does reach the wire via
    `Scenario.base_headers` -- but `rec.headers` is always a vetted
    NAME -> "" mapping (`corpus._vet_headers`'s own invariant), so the only
    live effect of keeping it was sending a handful of blank-value headers
    that `_inject` doesn't need (Content-Type for a body injection is always
    overwritten by the template's own declared `content_type` right after).
    Dropping it removes that dead weight with no scenario-binding change."""
    return {
        "method": rec.method,
        "path": urlparse(rec.url).path or "/",
        "url": rec.url,
        "inject_at": "body",
        "vuln_class": "improper-input-validation",
        "body_shape": dict(rec.body_shape or {}),
        "corpus_rank": idx,
    }


def _openapi_iiv_endpoints(apex_dir, host: str, *, gate=None,
                           rank_base: int = 0) -> list[dict]:
    """Deterministic IIV body feed from the recon OpenAPI/Swagger catalog --
    independent of explore_bot's flaky live capture. Reads
    `recon/openapi_catalog.json`'s `body_endpoints` (written by
    `_openapi_seed_surface` -> `openapi_miner.mine_host`), keeps the ones on
    THIS host that the scope gate allows, and shapes each into the exact
    `_iiv_endpoint_from_record` dict the `improper-input-validation` templates
    bind to. Fail-open: a missing/malformed catalog yields [].

    Why this exists: a reachable spec is a machine-readable list of every write
    body the app accepts (`POST /api/Users` etc.), so the privileged-field
    (mass-assignment) / negative-zero / oversize / empty-required templates can
    bind with no browser and no LLM -- the live 19% eval opened a body-capable
    CDP backend yet captured 0 bodies because the qwen bot never completed a
    real form POST (`battery_iiv_bodies=0`)."""
    try:
        path = Path(apex_dir) / "recon" / "openapi_catalog.json"
        if not path.exists():
            return []
        import json as _json
        data = _json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return []
    beps = (data or {}).get("body_endpoints") or []
    out: list[dict] = []
    seen: set[str] = set()
    for bep in beps:
        if not isinstance(bep, dict):
            continue
        url = str(bep.get("url") or "")
        shape = bep.get("body_shape")
        if not url or not isinstance(shape, dict) or not shape:
            continue
        if _bare_host(urlparse(url).netloc) != host:
            continue
        if gate is not None:
            try:
                if not gate.allows(url):
                    continue
            except Exception:
                continue
        if url in seen:
            continue
        seen.add(url)
        out.append({
            "method": str(bep.get("method") or "POST").upper(),
            "path": urlparse(url).path or bep.get("path") or "/",
            "url": url,
            "inject_at": "body",
            "vuln_class": "improper-input-validation",
            "body_shape": dict(shape),
            "corpus_rank": rank_base + len(out),
        })
    return out


def _js_mined_iiv_endpoints(apex_dir, host: str, *, base_url: str,
                            gate=None, rank_base: int = 0) -> list[dict]:
    """Deterministic IIV body feed from the JS-bundle API catalog --
    independent of BOTH explore_bot's flaky live capture AND an OpenAPI spec
    the target may not publish. Reads `recon/api_catalog.json`'s `catalog`
    (written by `_js_catalog_seed_surface` -> `js_api_miner.mine_site` at recon
    time, so it is already on disk by the time this post-explore_bot pass runs),
    keeps the state-changing endpoints whose request-body FIELD NAMES the bundle
    actually revealed (`js_api_miner.mine_body_shapes` -> `body_shape`), and
    shapes each into the exact `_iiv_endpoint_from_record` dict the four
    improper-input-validation templates bind to.

    Why this exists: a real SPA defines the body it POSTs in its own client JS
    (`http.post('/api/Feedbacks', {comment, rating, UserId})`), so the IIV
    templates (privileged-field mass-assignment / negative-zero / oversize /
    empty-required) can bind with NO browser, NO LLM, and NO OpenAPI spec -- the
    common case the 21% eval left on the table (broken-access-control 1/9 +
    improper-input-validation 1/10 both stalled at `detect`, hunted-but-no-
    oracle, largely because this class had no observed body to run on).

    Paths carrying an unresolved `{id}` placeholder are skipped: a body-POST
    needs a concrete target and this feed deliberately does NOT invent an id
    (that is lead_concretize's job, out of scope here). The mined catalog's
    paths are relative to the APEX origin it was mined from, so the CALLER only
    invokes this for the apex host (never replaying an apex path at a sibling
    subdomain). Scope-gated + deduped; fail-open on a missing/malformed catalog.

    FP-safety: emits LEADS only -- each flows through the unchanged
    `assemble()`/`executor.run()`/`invalid-accepted` oracle + shared
    WriteLedger, which still own confirmation. A wrong/incomplete mined shape
    merely fails to confirm, never promotes."""
    try:
        path = Path(apex_dir) / "recon" / "api_catalog.json"
        if not path.exists():
            return []
        import json as _json
        data = _json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return []
    catalog = (data or {}).get("catalog") or []
    base = str(base_url or "").rstrip("/")
    out: list[dict] = []
    seen: set[str] = set()
    for e in catalog:
        if not isinstance(e, dict):
            continue
        method = str(e.get("method") or "").upper()
        if method not in ("POST", "PUT", "PATCH"):
            continue
        shape = e.get("body_shape")
        if not isinstance(shape, dict) or not shape:
            continue
        p = str(e.get("path") or "")
        if not p or "{" in p:  # unresolved path placeholder -> no concrete body target
            continue
        url = base + "/" + p.lstrip("/")
        if gate is not None:
            try:
                if not gate.allows(url):
                    continue
            except Exception:
                continue
        if url in seen:
            continue
        seen.add(url)
        out.append({
            "method": method,
            "path": p,
            "url": url,
            "inject_at": "body",
            "vuln_class": "improper-input-validation",
            "body_shape": dict(shape),
            "corpus_rank": rank_base + len(out),
        })
    return out


def _phase_iiv_explore_battery(rs: RunState) -> None:
    """B3b (IIV approach-B, Task 3): the post-explore_bot IIV-only battery
    pass. explore_bot's capture rows (`replay/explore/<host>.jsonl`, B1/B2)
    are the only source of an OBSERVED request body in this pipeline -- the
    improper-input-validation templates cannot bind without one
    (`loader._iv_can_bind`), and nothing upstream of `explore_bot` ever
    captures a real body (the phase-4 battery runs BEFORE `explore_bot`/
    `auth_hunt`/`crawl` ever submit a form). This pass runs AFTER
    `explore_bot` for exactly that reason -- never a reorder of the phase-4
    battery itself.

    Builds each host's IIV corpus DIRECTLY from the capture rows
    (`_explore_iiv_records`/`_iiv_endpoint_from_record` -- see the former's
    docstring for why this bypasses both `_build_corpus_items_by_host` and
    `_corpus_endpoints`/`_corpus_safe_endpoints`), then runs the SAME
    `assemble()`/`executor.run()` machinery `_run_battery` uses, so IIV
    scenarios bind through the real loader/executor path and are judged by
    the real `invalid-accepted` oracle -- never a hand-built scenario.

    Shares the run-wide `WriteLedger` with the phase-4 battery
    (`rs.battery_write_ledger`, stashed there by `_phase_battery`) so
    `BATTERY_MAX_WRITES_PER_RUN` is a genuine ceiling across BOTH passes.
    When `_phase_battery` never ran (e.g. "battery" not in `--phases`),
    builds its own fresh ledger -- still a genuine run-wide bound over
    everything THIS pass sends, and in practice the only writer in the
    whole battery system either way: every non-IIV template in the library
    is `safety: read-only` today (see the template audit in the plan's
    review focus), so the phase-4 pass never spends a single write of its
    own ledger -- a dedicated IIV ledger bounds the real total exactly as a
    shared one would, unless a future non-IIV template adds its own
    minimal-write (at which point sharing, which this function already
    does whenever a ledger IS available, is what keeps the bound honest).

    MERGES into the phase-4 brief (`_merge_battery_brief`) -- never replaces
    it; a host's SSRF/CORS/host-header signals from phase 4 survive.

    Loud 0-capture (the green-but-dead guard): always emits a
    `battery_iiv` subsystem event carrying `battery_iiv_bodies` -- the
    run-wide count of distinct captured bodies this pass worked from --
    even when it is 0. A run with no captured body is then a clean,
    visible no-op, never a silent one. Also carries `bodies_skipped_non_json`
    (architect F4 -- captured bodies whose observed content-type wasn't JSON,
    never sent since all four IIV templates are `application/json`) and
    `bodies_without_scenarios` (bug-hunter -- `hosts_with_bodies - hosts_ran`:
    hosts that had a captured body but it bound zero IIV scenarios, loud
    instead of a human having to subtract the two numbers themselves).

    Idempotency (red-team F7): a host whose brief ALREADY carries
    `iiv_results` is skipped unless `rs.battery_refresh` is set -- same
    `already-ran -> skip unless refresh` semantics `_battery_phase` applies
    via `sd.state.get("battery") and not refresh`. Without this, the explore
    capture jsonl (which persists across runs/resumes) plus a per-process
    WriteLedger meant N resumes of the same target re-fired the SAME IIV
    write-pairs at the SAME already-captured endpoints every time -- the
    per-run write cap held, but the ROE "minimal writes" intent eroded
    across resumes.

    Deliberately does NOT call `rs.set_phase(...)` -- like `rank` (see
    `config.PHASES`'s own docstring), this is an internal deterministic
    sub-step of the `explore_bot` phase, not a new top-level phase token;
    the apex's own recorded `.state["phase"]` stays "explore_bot" through
    this pass. Every event this function emits still tags its own
    `phase="battery_iiv"` explicitly, so it stays distinguishable in
    telemetry without repurposing the apex-wide phase marker."""
    send_fn = rs.battery_send_fn or replay_mod.build_send_fn()
    write_ledger = getattr(rs, "battery_write_ledger", None)
    if write_ledger is None:
        from amaterasu.agent.battery.executor import WriteLedger as _WriteLedger
        write_ledger = _WriteLedger()
        rs.battery_write_ledger = write_ledger

    from amaterasu.agent.battery.assemble import assemble
    from amaterasu.agent.battery.executor import run as battery_run

    refresh = getattr(rs, "battery_refresh", False)
    all_rows = _explore_capture_rows(rs.apex.dir)
    total_bodies = 0
    openapi_bodies = 0
    js_mined_bodies = 0
    hosts_with_bodies = 0
    hosts_ran = 0
    scenarios_executed_total = 0
    bodies_skipped_non_json = 0
    hosts_skipped = 0

    for sub in rs.apex.state.get("subdomains", []):
        host = sub["host"]
        sd = rs.apex.subdomain(host)
        existing_brief = sd.state.get("battery") or {}
        if "iiv_results" in existing_brief and not refresh:
            hosts_skipped += 1
            # Loud skip (not silent) -- mirrors `_battery_phase`'s own
            # "already-battered" skip event.
            if rs.elog is not None:
                rs.elog.emit("battery_iiv_skipped", host=host, phase="battery_iiv",
                              detail={"reason": "already-ran"})
            continue
        records, skipped_non_json = _explore_iiv_records(
            host, all_rows, gate=getattr(rs, "gate", None))
        bodies_skipped_non_json += skipped_non_json
        # Deterministic spec-derived body feed (bot-independent): a reachable
        # OpenAPI/Swagger spec supplies the request bodies explore_bot's live
        # capture routinely misses on a real SPA. Ranked AFTER the explore
        # records so they never displace a genuinely-observed body.
        spec_endpoints = _openapi_iiv_endpoints(
            rs.apex.dir, host, gate=getattr(rs, "gate", None),
            rank_base=len(records))
        base_url = _host_seed_url(host)
        # Third deterministic body feed (bot- AND spec-independent): request-body
        # FIELD NAMES mined straight from the SPA's JS bundles
        # (`_js_mined_iiv_endpoints` -> `recon/api_catalog.json`). Gated to the
        # apex host the catalog was mined from -- its paths are relative to that
        # origin, so replaying them at a sibling subdomain would be wrong.
        # Ranked AFTER the explore + OpenAPI feeds so a genuinely-observed body
        # always sorts first. Scope-gated + deduped inside the reader itself.
        js_endpoints = (_js_mined_iiv_endpoints(
            rs.apex.dir, host, base_url=base_url, gate=getattr(rs, "gate", None),
            rank_base=len(records) + len(spec_endpoints))
            if host == getattr(rs, "apex_host", None) else [])
        if not records and not spec_endpoints and not js_endpoints:
            continue
        total_bodies += len(records) + len(spec_endpoints) + len(js_endpoints)
        openapi_bodies += len(spec_endpoints)
        js_mined_bodies += len(js_endpoints)
        hosts_with_bodies += 1

        iiv_endpoints = [_iiv_endpoint_from_record(rec, idx)
                         for idx, rec in enumerate(records)]
        iiv_endpoints += spec_endpoints
        iiv_endpoints += js_endpoints
        fp = sd.state.get("fingerprint", {}) or {}
        stats: dict = {}
        scenarios = assemble(host=base_url, fingerprint=fp, endpoints=iiv_endpoints,
                             suspected=[], in_scope=rs.in_scope, forge_ctx=None, stats=stats)
        # IIV-ONLY: `assemble()` also matches every path/no-profile template
        # (cors-reflect-origin, host-header-xfh-reflect, the info-disclosure
        # path_profile trio) unconditionally, regardless of what endpoints
        # this pass hands it — phase 4 already covers those; this pass's own
        # job is strictly the four improper-input-validation templates that
        # could not bind until a real captured body existed.
        scenarios = [s for s in scenarios if s.vuln_class == "improper-input-validation"]
        if not scenarios:
            continue
        results = battery_run(scenarios, send_fn=send_fn, in_scope=rs.in_scope,
                              elog=rs.elog, write_ledger=write_ledger)
        hosts_ran += 1
        scenarios_executed_total += len(results)

        iiv_brief = _battery_brief(results)
        iiv_brief["scenario_stats"] = stats
        merged = _merge_battery_brief(sd.state.get("battery"), iiv_brief)
        sd.set_battery(merged)

    bodies_without_scenarios = hosts_with_bodies - hosts_ran
    # Loud diagnosis of 0 bodies (not just a quiet `battery_iiv_bodies=0`): when no
    # host was skipped-as-already-ran and nothing was captured, say WHY if we can.
    # A body-blind explore_bot backend (Lightpanda/agent-browser return no request
    # body) is a backend-capability problem, not "the target has no writes".
    if total_bodies == 0 and hosts_skipped == 0:
        backends = dict(getattr(rs, "explore_backends", None) or {})
        body_blind = sorted(n for n, ok in backends.items() if not ok)
        if body_blind and not any(backends.values()):
            reason = "explore_bot_backend_body_blind"
            msg = (f"WARNING: battery_iiv captured 0 bodies because explore_bot ran on "
                   f"body-blind backend(s) {body_blind} (get_request returns no request "
                   f"body); IIV is inert. Use a chrome-devtools (CDP) backend.")
        else:
            reason = "no_bodies_captured"
            msg = ("WARNING: battery_iiv captured 0 request bodies "
                   f"(explore_bot backends: {backends or 'none opened'}); IIV did not run.")
        print(msg)
        if rs.elog is not None:
            rs.elog.subsystem("battery_iiv_warning", phase="battery_iiv", reason=reason,
                              explore_backends=backends, body_blind_backends=body_blind)
    if rs.elog is not None:
        rs.elog.subsystem("battery_iiv", phase="battery_iiv",
                          battery_iiv_bodies=total_bodies,
                          openapi_bodies=openapi_bodies,
                          js_mined_bodies=js_mined_bodies,
                          hosts_with_bodies=hosts_with_bodies,
                          hosts_ran=hosts_ran,
                          scenarios_executed=scenarios_executed_total,
                          bodies_skipped_non_json=bodies_skipped_non_json,
                          bodies_without_scenarios=bodies_without_scenarios,
                          writes_used=write_ledger.used)
    print(f"battery_iiv: {total_bodies} captured bod"
          f"{'y' if total_bodies == 1 else 'ies'}, ran on {hosts_ran} host(s)")


def _phase_xxe_explore_battery(rs: RunState) -> None:
    """The post-explore_bot XXE-only battery pass -- the XML/SOAP twin of
    `_phase_iiv_explore_battery`.

    explore_bot's capture rows (`replay/explore/<host>.jsonl`) are the only
    source of an OBSERVED request content-type in this pipeline, and the two
    XXE templates (`agent/battery/templates/xxe/*.yaml`) bind SOLELY on an
    endpoint whose observed content-type is XML/SOAP
    (`loader.match_templates`' content-type gate). Nothing upstream routed
    such an endpoint into `assemble()`: `_corpus_safe_endpoints` drops every
    non-idempotent (POST) corpus endpoint, and `_explore_iiv_records` skips
    every non-JSON observed body -- so the XXE class, though fully wired +
    tested through match/scenario/run, never matched a LIVE endpoint. This
    pass closes that gap.

    Builds each host's XXE corpus DIRECTLY from the capture rows
    (`_explore_xxe_records`/`_xxe_endpoint_from_record`), keeping ONLY the
    XML/SOAP records, then runs the SAME `assemble()`/`executor.run()`
    machinery `_run_battery`/`_phase_iiv_explore_battery` use, filtering the
    assembled scenarios to `vuln_class == "xxe"` (assemble() also emits the
    path/no-profile templates -- cors/host-header/info-disclosure -- that
    phase 4 already owns).

    Safety: the XXE POST is declared `safety: minimal-write`; the executor's
    fail-closed `_write_gate` permits exactly a minimal-write POST (the single
    bounded, non-destructive external-entity read probe) and still refuses
    DELETE / any non-minimal-write verb. No gate is loosened here -- scope is
    enforced by `battery_run(in_scope=...)` + `_explore_xxe_records`' per-URL
    gate re-check, and the write-safety decision stays in `executor.run`,
    keyed on the template's own `safety`.

    Shares the run-wide `WriteLedger` (`rs.battery_write_ledger`) with the
    phase-4 battery + the IIV pass so `BATTERY_MAX_WRITES_PER_RUN` bounds all
    three together. MERGES into the existing brief under its own `xxe_results`
    key (`_merge_battery_brief(..., results_key="xxe")`) -- never replaces the
    phase-4 or IIV rows. Per-host idempotent (a brief already carrying
    `xxe_results` is skipped unless `rs.battery_refresh`), so a resume never
    re-fires the same XXE probe at the same captured endpoint. Emits a loud
    `battery_xxe` subsystem event carrying `battery_xxe_bodies` even at 0, so
    a run with no XML surface is a visible no-op, never a silent one.

    Like `rank`/the IIV pass, a deterministic sub-step of the explore_bot
    phase -- does NOT call `rs.set_phase(...)`; the apex's recorded phase stays
    "explore_bot" (events still tag `phase="battery_xxe"` for telemetry)."""
    send_fn = rs.battery_send_fn or replay_mod.build_send_fn()
    write_ledger = getattr(rs, "battery_write_ledger", None)
    if write_ledger is None:
        from amaterasu.agent.battery.executor import WriteLedger as _WriteLedger
        write_ledger = _WriteLedger()
        rs.battery_write_ledger = write_ledger

    from amaterasu.agent.battery.assemble import assemble
    from amaterasu.agent.battery.executor import run as battery_run

    refresh = getattr(rs, "battery_refresh", False)
    all_rows = _explore_capture_rows(rs.apex.dir)
    total_bodies = 0
    hosts_with_bodies = 0
    hosts_ran = 0
    scenarios_executed_total = 0
    bodies_skipped_non_xml = 0
    hosts_skipped = 0

    for sub in rs.apex.state.get("subdomains", []):
        host = sub["host"]
        sd = rs.apex.subdomain(host)
        existing_brief = sd.state.get("battery") or {}
        if "xxe_results" in existing_brief and not refresh:
            hosts_skipped += 1
            if rs.elog is not None:
                rs.elog.emit("battery_xxe_skipped", host=host, phase="battery_xxe",
                              detail={"reason": "already-ran"})
            continue
        records, skipped_non_xml = _explore_xxe_records(
            host, all_rows, gate=getattr(rs, "gate", None))
        bodies_skipped_non_xml += skipped_non_xml
        if not records:
            continue
        total_bodies += len(records)
        hosts_with_bodies += 1

        base_url = _host_seed_url(host)
        xxe_endpoints = [_xxe_endpoint_from_record(rec, idx)
                         for idx, rec in enumerate(records)]
        fp = sd.state.get("fingerprint", {}) or {}
        stats: dict = {}
        scenarios = assemble(host=base_url, fingerprint=fp, endpoints=xxe_endpoints,
                             suspected=[], in_scope=rs.in_scope, forge_ctx=None, stats=stats)
        # XXE-ONLY: assemble() also matches every path/no-profile template
        # (cors-reflect-origin, host-header-xfh-reflect, the info-disclosure
        # path_profile trio) unconditionally -- phase 4 already covers those;
        # this pass's own job is strictly the two XXE templates that could not
        # bind until a real XML/SOAP endpoint existed.
        scenarios = [s for s in scenarios if s.vuln_class == "xxe"]
        if not scenarios:
            continue
        results = battery_run(scenarios, send_fn=send_fn, in_scope=rs.in_scope,
                              elog=rs.elog, write_ledger=write_ledger)
        hosts_ran += 1
        scenarios_executed_total += len(results)

        xxe_brief = _battery_brief(results)
        xxe_brief["scenario_stats"] = stats
        merged = _merge_battery_brief(sd.state.get("battery"), xxe_brief,
                                      results_key="xxe")
        sd.set_battery(merged)

    bodies_without_scenarios = hosts_with_bodies - hosts_ran
    if rs.elog is not None:
        rs.elog.subsystem("battery_xxe", phase="battery_xxe",
                          battery_xxe_bodies=total_bodies,
                          hosts_with_bodies=hosts_with_bodies,
                          hosts_ran=hosts_ran,
                          scenarios_executed=scenarios_executed_total,
                          bodies_skipped_non_xml=bodies_skipped_non_xml,
                          bodies_without_scenarios=bodies_without_scenarios,
                          writes_used=write_ledger.used)
    print(f"battery_xxe: {total_bodies} XML/SOAP bod"
          f"{'y' if total_bodies == 1 else 'ies'}, ran on {hosts_ran} host(s)")


def _phase_cve_analyst(rs: RunState) -> None:
    """cve_analyst: tool-enabled confirmation of the deterministic CVE candidates +
    the tool playbook -> definitive CVEs. Counts the hosts it ran on into
    rs.cve_analyst_hosts_ran, which shrinks the hunt's senior-consult budget."""
    rs.set_phase("cve_analyst")
    for sub in rs.apex.state["subdomains"]:
        sd = rs.apex.subdomain(sub["host"])
        # Checkpoint: a host already analysed in a prior (possibly crashed)
        # run keeps its result — don't redo cve_analyst from scratch on resume.
        if "definitive_cves" in sd.state:
            continue
        fp = sd.state.get("fingerprint")
        if not fp:
            continue
        rs.elog.note_position(host=sub["host"])   # attribute cve_analyst llm_calls to this host
        candidates = sd.state.get("context_cves", [])
        fp_prods = cve_match_mod.fp_products(fp)
        if not candidates and not fp_prods:
            sd.state["definitive_cves"] = []
            sd.save()      # persist the checkpoint so resume skips this host
            continue
        rs.cve_analyst_hosts_ran += 1
        playbook = tool_playbook_mod.format_playbook(
            tool_playbook_mod.recommend_tools(fp))
        analyst_model = cve_analyst_model(has_cve_lead=bool(candidates),
                                           on_signal=CVE_PRO_ON_SIGNAL, override=rs.model)
        # Telemetry identity (additive): one agent_id per cve_analyst dispatch.
        _agent_id = _safe_agent_id(rs.elog, "cve_analyst", sub["host"])
        # confirm is not a parameter of run(); pass False (safe default: no
        # destructive/aggressive tool calls from the analyst).
        definitive = cve_analyst_mod.run_cve_analyst(
            sub["host"], candidates, playbook, in_scope=rs.in_scope,
            provider=rs.provider, model=analyst_model, confirm=False,
            fp_products=fp_prods)
        rs.elog.subsystem("cve_analyst", host=sub["host"], phase="cve_analyst",
                          agent_id=_agent_id,
                          candidates=len(candidates), fp_products=len(fp_prods),
                          definitive=len(definitive or []), model=analyst_model)
        # Carry msf_note from the annotated candidates onto the matching
        # definitive_cves entries -- definitive_cves (not context_cves) is
        # what seeds confirmed findings/the report (_confirmed_cve_seeds
        # below), so without this the msf-module evidence never reaches
        # the 7-Q gate/report despite being computed above.
        _msf_notes = {c.get("cve_id"): c.get("msf_note", "")
                      for c in candidates if c.get("cve_id")}
        for d in definitive:
            note = _msf_notes.get(d.get("cve_id"))
            if note:
                d["msf_note"] = note
        sd.state["definitive_cves"] = definitive
        sd.save()          # persist the checkpoint so resume skips this host
        print(f"cve_analyst {sub['host']}: "
              f"{[(c.get('cve_id'), c.get('verdict')) for c in definitive]}")


def _phase_triage(rs: RunState) -> None:
    """triage: deterministic signals + fast analyst agent -> suspected classes.
    Reassigns rs.policy_gate from the program ROE; re-derives rs.mock from the
    provider class (the flag the rest of the run reads)."""
    rs.set_phase("triage")
    from amaterasu.agent.provider import FakeProvider
    rs.mock = isinstance(rs.provider, FakeProvider)
    # D5 (Stage-5 correction round): a dedicated per-run Pacer for the recon-
    # strategist's content-discovery dispatch (gobuster/dirsearch) -- the
    # same offline-detection discipline `_phase_battery` already uses, so
    # --mock/tests never burn real wall-clock sleep for a stage that sends
    # no real traffic.
    from amaterasu.agent import config as config_mod
    from amaterasu.agent.pacer import Pacer
    _cd_pacer = Pacer(per_host_rps=config_mod.RATE_PER_HOST_RPS,
                       per_apex_rps=config_mod.RATE_PER_APEX_RPS,
                       sleep_fn=(lambda _s: None) if rs.mock else time.sleep)
    # Dedicated opt-in flag, off by default. memory_writer is NOT a usable
    # gate here (unlike the hunt Strategist's own isinstance(memory_writer,
    # MemoryWriter) check): run() auto-builds a real MemoryWriter via
    # build_run_memory() whenever the caller doesn't pass one (above), so
    # it is a real MemoryWriter in virtually every run/test regardless of
    # caller intent -- gating on it would activate ReconStrategist
    # everywhere, breaking every existing triage test with a tightly-sized
    # FakeProvider response queue (no slot budgeted for this extra call).
    recon_strategist = None
    if rs.recon_strategist_enabled:
        from amaterasu.agent.recon_strategist import ReconStrategist
        from amaterasu.agent.strategist import StrategistLedger
        from amaterasu.agent.config import recon_strategist_budget
        recon_strategist = ReconStrategist(
            provider=rs.provider, in_scope=rs.in_scope,
            ledger=StrategistLedger(len(rs.apex.state["subdomains"]),
                                    budget=recon_strategist_budget(len(rs.apex.state["subdomains"]))),
            elog=rs.elog)
    # Program ROE -> tool denylist, built ONCE per program (cached on the apex
    # keyed by the ROE text's hash) and consulted before every dispatch below.
    # Fail-open: no ROE text (or a failed extraction) denies nothing.
    from amaterasu.agent.policy_gate import PolicyGate
    rs.policy_gate = None
    roe_state_text = rs.apex.state.get("roe_text", "")
    if roe_state_text and not rs.mock:
        roe_hash = hashlib.sha256(roe_state_text.encode("utf-8")).hexdigest()
        cached = rs.apex.state.get("policy")
        if isinstance(cached, dict) and cached.get("roe_hash") == roe_hash:
            rs.policy_gate = PolicyGate(
                deny_tools=set(cached.get("deny_tools", [])),
                deny_categories=set(cached.get("deny_categories", [])))
        else:
            rs.policy_gate = PolicyGate.from_roe_text(
                roe_state_text, provider=rs.provider, in_scope=rs.in_scope)
            rs.apex.state["policy"] = {
                "deny_tools": sorted(rs.policy_gate.deny_tools),
                "deny_categories": sorted(rs.policy_gate.deny_categories),
                "roe_hash": roe_hash}
            rs.apex.save()
    if rs.policy_gate is None:
        rs.policy_gate = PolicyGate()   # fail-open default (no ROE text available)
    policy_denials = sorted(rs.policy_gate.deny_tools | rs.policy_gate.deny_categories)
    # policy_deny only fires when the gate BLOCKS something, so a gate that
    # silently stopped being consulted looks identical to a permissive one.
    # Record its construction so the allow-side is observable too.
    rs.elog.subsystem("policy_gate", phase="triage",
                      deny_tools=len(rs.policy_gate.deny_tools),
                      deny_categories=len(rs.policy_gate.deny_categories),
                      source="roe" if (roe_state_text and not rs.mock) else "default")
    # Google dorking is apex-level, run once per program (never per subdomain
    # — the Custom Search budget is per run, not per host). dork_ran is a
    # persisted flag so a resumed run doesn't re-spend that budget.
    if not rs.mock and not rs.apex.state.get("dork_ran"):
        if rs.policy_gate.allows_tool("google-dork", "osint"):
            from amaterasu.agent.recon_dispatch import dispatch_dork_stages
            dork_surface = dispatch_dork_stages(
                rs.apex_host, gate=rs.gate, runner_fn=rs.runner_fn)
            if dork_surface:
                rs.apex.subdomain(rs.apex_host).add_surface(dork_surface)
            rs.elog.emit("recon_dispatch", host=rs.apex_host, phase="triage",
                         detail={"dork_surface": len(dork_surface)})
        else:
            rs.elog.emit("policy_deny", host=rs.apex_host, phase="triage",
                         detail={"tool": "google-dork", "category": "osint"})
        rs.apex.state["dork_ran"] = True
        rs.apex.save()
    _feeder_cache: dict = {}
    if rs.mock:
        _rag_query_fn = None
    else:
        from amaterasu.rag.query import query as _rq
        from amaterasu.rag.embed import Embedder
        from amaterasu.rag.store import Store
        _emb, _store = Embedder(), Store()
        def _rag_query_fn(text, k=6):
            return _rq(text, k=k, embedder=_emb, store=_store)
    eligible = [sub for sub in rs.apex.state["subdomains"]
                if rs.apex.subdomain(sub["host"]).state.get("fingerprint")]

    def _triage_score(sub):
        return _host_signal_score(rs.apex.subdomain(sub["host"]).state.get("fingerprint", {}))

    ranked = sorted(eligible, key=_triage_score, reverse=True)
    pro_hosts = {s["host"] for s in ranked[:TRIAGE_PRO_HOST_CAP]}

    def _merge_screenshots(sd, screenshots) -> int:
        """Extend sd.state['screenshots'] with only the records not already
        there. Without the dedup a resumed run re-appends the same host's
        captures every time (the state list grows unbounded and the triage
        visual_signal repeats each line)."""
        if not screenshots:
            return 0
        cur = sd.state.setdefault("screenshots", [])
        have = {(r.get("host"), r.get("status_code"), r.get("screenshot_path"))
                for r in cur}
        fresh = []
        for r in screenshots:
            key = (r.get("host"), r.get("status_code"), r.get("screenshot_path"))
            if key in have:
                continue
            have.add(key)
            fresh.append(r)
        if fresh:
            cur.extend(fresh)
            sd.save()
        return len(fresh)

    for i in range(0, len(ranked), TRIAGE_BATCH_SIZE):
        chunk = ranked[i:i + TRIAGE_BATCH_SIZE]
        # Screenshots FIRST, before batch_items is built -- visual_signal is
        # read out of sd.state["screenshots"], so capturing after the triage
        # call (as the recon-theory dispatch below does) means the signal only
        # ever reaches the LLM on a LATER run. The recon Strategist is
        # post_triage by construction (it consumes `suspected`), so this pass
        # can't be theory-driven: gowitness on an already-fingerprinted host
        # is a deterministic, passive, per-host capture -- exactly the kind of
        # step this codebase prefers to run as code. Still scope-gated (inside
        # the dispatcher) and policy-gated (ROE) like every other dispatch.
        shot_hosts: set[str] = set()
        for sub in chunk:
            sd = rs.apex.subdomain(sub["host"])
            if sd.state.get("screenshots"):
                shot_hosts.add(sub["host"])
                continue        # already captured (resumed run) — don't re-shoot
            if not rs.policy_gate.allows_tool("gowitness", "recon"):
                rs.elog.emit("policy_deny", host=sub["host"], phase="triage",
                             detail={"tool": "gowitness", "category": "recon"})
                continue
            from amaterasu.agent.recon_dispatch import (
                dispatch_screenshot_stages, status_buckets)
            screenshots = dispatch_screenshot_stages(
                [{"tool": "gowitness", "host": sub["host"],
                  "reason": "pre-triage visual signal"}],
                apex_dir=rs.apex.dir, gate=rs.gate, runner_fn=rs.runner_fn)
            shot_hosts.add(sub["host"])
            if _merge_screenshots(sd, screenshots):
                rs.elog.emit("recon_dispatch", host=sub["host"], phase="triage",
                             detail={"screenshots": len(screenshots),
                                     "buckets": {k: len(v) for k, v in
                                                 status_buckets(screenshots).items()}})

        batch_items = []
        for sub in chunk:
            sd = rs.apex.subdomain(sub["host"])
            fp = sd.state.get("fingerprint", {})
            context_cves = cve_match_mod.match_cves(fp)
            rs.elog.subsystem("cve_match", host=sub["host"], phase="triage",
                              cves=len(context_cves))
            context_cves = msf_match_mod.annotate(context_cves, rs.runner_fn)
            rs.elog.subsystem("msf_match", host=sub["host"], phase="triage",
                              cves=len(context_cves),
                              annotated=sum(1 for c in context_cves
                                            if c.get("msf_note")))
            sd.state["context_cves"] = context_cves
            from amaterasu.agent.recon_dispatch import visual_signal_summary
            batch_items.append({"host": sub["host"], "fp": fp,
                                "cve_leads": _format_cve_leads(context_cves),
                                "visual_signal": visual_signal_summary(
                                    sd.state.get("screenshots", []), sub["host"])})
        batch_score = max((_triage_score(sub) for sub in chunk), default=0)
        in_top = any(item["host"] in pro_hosts for item in batch_items)
        batch_model = triage_model_for(signal_score=batch_score, in_top=in_top, override=rs.model)
        # batch_model is the per-phase POLICY pick (a DeepSeek model id, always —
        # triage_model_for/config.py has no ollama awareness). OllamaProvider
        # ignores it outright and always calls its own fixed local model; ONLY
        # under HybridProvider does it name the id actually requested (and even
        # then DeepSeek is a silent fallback on any local failure). Resolve the
        # label actual_model separately so telemetry/logs never claim a DeepSeek
        # call ran when the traffic actually went to local Ollama.
        actual_model = (rs.provider._ollama_model
                        if type(rs.provider).__name__ == "OllamaProvider"
                        else batch_model)

        rs.elog.note_position(host=None)   # cross-host batch — no single "current host"
        # Telemetry identity (additive): ONE agent_id for the whole batch call —
        # it genuinely is one dispatched triage agent covering every host below,
        # not N separate agents, so giving each host row its own id would
        # fabricate identities nothing actually ran under.
        _agent_id = _safe_agent_id(rs.elog, "triage_batch", None)
        results = triage_mod.run_triage_batch(
            batch_items, in_scope=rs.in_scope, provider=rs.provider,
            model=batch_model, context_text=rs.context_text)

        batch_hosts = [item["host"] for item in batch_items]
        llm_call_id = rs.elog.last_llm_call_id()
        for sub in chunk:
            sd = rs.apex.subdomain(sub["host"])
            suspected = results.get(sub["host"], [])
            suspected = _merge_feeder_suspected(
                suspected, host=sub["host"],
                fingerprint=sd.state.get("fingerprint") or {},
                endpoints=sd.state.get("surface", []),
                provider=(None if rs.mock else rs.provider),
                rag_query_fn=_rag_query_fn, cache=_feeder_cache)
            sd.set_suspected(suspected)
            if recon_strategist is not None:
                theory = recon_strategist.suggest(
                    sub["host"], sd.state, trigger="post_triage",
                    lead_key=f"{sub['host']}:recon",
                    policy_denials=policy_denials)
                sd.state["recon_theory_stages"] = theory.stages if theory else []
                sd.save()
                if theory and theory.stages:
                    from amaterasu.agent.recon_dispatch import dispatch_host_enum_stages
                    new_hosts = dispatch_host_enum_stages(
                        theory.stages, gate=rs.gate, runner_fn=rs.runner_fn)
                    for new_host, tier in new_hosts:
                        rs.apex.add_subdomain(new_host, live=False, tech=[], tier=tier)
                    if new_hosts:
                        rs.elog.emit("recon_dispatch", host=sub["host"], phase="triage",
                                     detail={"new_hosts": [h for h, _ in new_hosts]})
                    from amaterasu.agent.recon_dispatch import dispatch_content_discovery_stages
                    new_surface = dispatch_content_discovery_stages(
                        theory.stages, gate=rs.gate, runner_fn=rs.runner_fn,
                        content_discovery_enabled=getattr(rs, "content_discovery_enabled", False),
                        pacer=_cd_pacer)
                    if new_surface:
                        sd.add_surface(new_surface)
                        rs.elog.emit("recon_dispatch", host=sub["host"], phase="triage",
                                     detail={"new_surface_count": len(new_surface)})
                    from amaterasu.agent.recon_dispatch import dispatch_port_scan_stages
                    new_ports = dispatch_port_scan_stages(
                        theory.stages, gate=rs.gate, runner_fn=rs.runner_fn)
                    if new_ports:
                        existing_ports = {(p["host"], p["port"])
                                          for p in sd.state.get("open_ports", [])}
                        added = [p for p in new_ports
                                if (p["host"], p["port"]) not in existing_ports]
                        if added:
                            sd.state.setdefault("open_ports", []).extend(added)
                            sd.save()
                            rs.elog.emit("recon_dispatch", host=sub["host"], phase="triage",
                                         detail={"new_open_ports": len(added)})
                    # A theory stage may name a host this run has NOT already
                    # screenshotted above (e.g. a subdomain enumerated a moment
                    # ago) — dispatch those, skip the ones already captured so
                    # the pre-triage pass isn't paid for twice.
                    shot_stages = [
                        s for s in theory.stages
                        if str((s or {}).get("host", "")).strip().lower()
                        not in shot_hosts]
                    if not rs.policy_gate.allows_tool("gowitness", "recon"):
                        if shot_stages:
                            rs.elog.emit("policy_deny", host=sub["host"], phase="triage",
                                         detail={"tool": "gowitness", "category": "recon"})
                    elif shot_stages:
                        from amaterasu.agent.recon_dispatch import (
                            dispatch_screenshot_stages, status_buckets)
                        screenshots = dispatch_screenshot_stages(
                            shot_stages, apex_dir=rs.apex.dir, gate=rs.gate,
                            runner_fn=rs.runner_fn)
                        if _merge_screenshots(sd, screenshots):
                            rs.elog.emit("recon_dispatch", host=sub["host"], phase="triage",
                                         detail={"screenshots": len(screenshots),
                                                 "buckets": {k: len(v) for k, v in
                                                             status_buckets(screenshots).items()}})
                    from amaterasu.agent.recon_dispatch import dispatch_param_discovery_stages
                    new_param_surface = dispatch_param_discovery_stages(
                        theory.stages, gate=rs.gate, runner_fn=rs.runner_fn)
                    if new_param_surface:
                        sd.add_surface(new_param_surface)
                        rs.elog.emit("recon_dispatch", host=sub["host"], phase="triage",
                                     detail={"new_param_surface_count": len(new_param_surface)})
            # Service/version detail on exactly the ports naabu found (never
            # a blind sweep) -> fingerprint -> a re-run of the deterministic
            # CVE matcher, so a non-HTTP service's known CVE is found, not
            # missed. Triggered by "state holds an UN-ENRICHED port", not by
            # "this run discovered a new port": ports recorded by an earlier
            # run would otherwise sit there forever without a service. Also
            # lifted out of the Strategist block — enrichment of known ports
            # doesn't need a theory.
            if any("service" not in p
                   for p in sd.state.get("open_ports", []) or []):
                if rs.policy_gate.allows_tool("nmap", "probe"):
                    from amaterasu.agent.recon_dispatch import \
                        dispatch_service_scan_stages
                    from amaterasu.agent.fingerprint import merge_service_scan
                    service_scans = dispatch_service_scan_stages(
                        sd.state.get("open_ports", []),
                        apex_dir=rs.apex.dir, gate=rs.gate, runner_fn=rs.runner_fn)
                    if service_scans:
                        by_key = {(p["host"], p["port"]): p for p in service_scans}
                        for p in sd.state.get("open_ports", []):
                            enriched = by_key.get((p["host"], p["port"]))
                            if enriched:
                                p.update({k: v for k, v in enriched.items()
                                          if k not in ("host", "port")})
                        fp_sd = merge_service_scan(
                            sd.state.get("fingerprint", {}),
                            service_scans, sub["host"])
                        sd.state["fingerprint"] = fp_sd
                        _rescan_cves = msf_match_mod.annotate(
                            cve_match_mod.match_cves(fp_sd), rs.runner_fn)
                        sd.state["context_cves"] = _rescan_cves
                        rs.elog.subsystem(
                            "msf_match", host=sub["host"], phase="triage",
                            cves=len(_rescan_cves), source="service_scan",
                            annotated=sum(1 for c in _rescan_cves
                                          if c.get("msf_note")))
                        sd.save()
                        rs.elog.emit("recon_dispatch", host=sub["host"], phase="triage",
                                     detail={"service_scans": len(service_scans)})
                else:
                    rs.elog.emit("policy_deny", host=sub["host"], phase="triage",
                                 detail={"tool": "nmap", "category": "probe"})
            rs.elog.emit("triage_batch", host=sub["host"], phase="triage",
                         parent=llm_call_id, agent_id=_agent_id,
                         detail={"batch_hosts": batch_hosts, "model": actual_model,
                                 "requested_model": batch_model,
                                 "suspected_count": len(suspected)})
            print(f"triage {sub['host']}: model={actual_model} suspected="
                  f"{[(s['vuln_class'], s['confidence']) for s in suspected]}")


def _auth_hunt_recover(rs: RunState, ctx_names: list, transport: str, send_fn) -> list:
    """auth_hunt found zero live AuthContexts. Rather than silently reporting
    auth_untested, raise a critical human_needed (same shape session_refresh
    uses at session_start) and — unless --mock/--unattended — hold the
    pause-gate so the run visibly waits for an operator to (re)log in, giving
    live-contexts exactly one more check once they resume. --unattended (eval/
    CI, no operator to resolve the pause) still gets the human_needed event on
    record, it just never blocks."""
    if rs.mock:
        return []
    from amaterasu.agent.telemetry import human_needed_detail
    rs.elog.emit("human_needed", phase="auth_hunt",
                 detail=human_needed_detail(
                     "no_live_auth_session" if ctx_names
                     else "no_auth_session_registered",
                     registered=len(ctx_names),
                     action="run: browser.py up <apex> --login, resolve "
                            "CAPTCHA/2FA, then capture"))
    if rs.unattended:
        return []   # alert is on record; no operator to resolve it, so never block
    # Only now hold the gate -- writing the control file before this point would
    # leak into every later phase boundary's pause_wait() check (strix_exploit's
    # own gate), since nothing would ever flip it back to "agent".
    copilot_control.set_holder(rs.apex.dir, "operator")
    copilot_control.pause_wait(rs.apex.dir, sleep_fn=time.sleep,
                               emit_fn=lambda t: rs.elog.emit(t, phase="auth_hunt"))
    if not ctx_names:
        return []
    return (_auth_live_contexts(rs.apex.dir, ctx_names, send_fn=send_fn)
            if transport == "browser" else _auth_live_contexts(rs.apex.dir, ctx_names))


def _auth_hunt_deterministic_route(rs: RunState, host: str, item: dict, sd, *,
                                   identities, send_fn) -> bool:
    """FIX #1 — DETERMINISTIC-FIRST authz routing for an auth_hunt lead.

    Runs the EXISTING cross-account impact_validation replay (_route_authz_leads ->
    impact_check -> the spoof/method_version/mass_assign arms) on an authz-class
    surface item BEFORE spending an LLM auth_hunt dispatch. A strong own/cross/unauth
    verdict stages a `battery-authz`-shaped candidate that flows through the EXISTING
    7-Q gate (_validate_candidate, which still owns promote); this function returns
    True so the caller marks the item tested and SKIPS the LLM dispatch.

    Returns False when the replay did not run (no transport/identity/url, or the lead
    isn't an authz class the replay can prove) or produced no STRONG verdict — the
    caller then falls through to the stateful LLM auth_hunt (deterministic-FIRST, not
    deterministic-ONLY: the single-request replay can't express genuinely stateful
    authed flows). No new authz engine — reuses _route_authz_leads / impact_check /
    _validate_candidate verbatim.

    ROE/FP: every replay leg is read-only (confirm=False) and scope-gated per leg;
    impact_check is evidence-only, the 7-Q gate owns the final promote, so this adds
    no false positives."""
    from amaterasu.agent import impact_validation
    cand = {
        "url": item.get("url", ""),
        "vuln_class": item.get("vuln_class"),
        "param": item.get("param", ""),
        "method": item.get("method", "GET"),
    }
    # Attributable telemetry (mirror _validate_candidate's impact_validation subsystem
    # event): record that the authz replay was REACHED for this lead and whether it ran
    # vs skipped — so a future bypass is visible instead of silent, the exact failure
    # mode this module suffered before.
    _skip = impact_validation.skip_reason(cand, identities=identities, send_fn=send_fn)
    rs.elog.subsystem("impact_validation", host=host, phase="auth_hunt",
                      vuln_class=str(cand.get("vuln_class") or "")[:80],
                      ran=_skip is None, skipped=_skip or "")
    if _skip is not None:
        return False
    theory = getattr(rs.strategist, "current_theory", None) if rs.strategist else None
    try:
        staged = _route_authz_leads([cand], theory=theory, identities=identities,
                                    scope_gate=rs.gate, send_fn=send_fn)
    except Exception as exc:   # fail-open: never let the replay sink the phase
        print(f"auth_hunt {host}: deterministic authz replay failed ({exc!r}); "
              "falling through to LLM dispatch")
        return False
    if not staged:
        return False
    for _staged in staged:
        _validate_candidate(
            _staged, sub={"host": host}, parent=None, in_scope=rs.in_scope,
            gate=rs.gate,
            provider=_judgment_provider(rs.senior_provider, rs.provider),
            pick=rs.pick, think=think, elog=rs.elog, sd=sd,
            strategist=rs.strategist, identities=identities, replay_send_fn=send_fn,
            battery_evidence=_staged.get("battery_evidence"))
    return True


def _phase_auth_hunt(rs: RunState) -> None:
    """auth_hunt (SP3 §4.8): authenticated, multi-account testing over the authed
    surface. Precondition-gated (no live AuthContext -> logged no-op + auth_untested
    flag). Own budget (compute_auth_hunt_budget) isolates it from unauth churn."""
    rs.set_phase("auth_hunt")
    copilot_control.pause_wait(rs.apex.dir, sleep_fn=time.sleep,
                               emit_fn=lambda t: rs.elog.emit(t, phase="auth_hunt"))
    ctx_names = session_mod.list_sessions(rs.apex.dir)
    transport = rs.auth_transport
    capture_factory = crawl_mod.live_capture_factory(
        rs.apex_host, rs.apex.dir, rs.in_scope, rs.gate.allows)
    try:
        if transport == "browser" and ctx_names:
            send_fn = build_auth_send_fn(rs.apex.dir, ctx_names, capture_factory)
            live_ctxs = _auth_live_contexts(rs.apex.dir, ctx_names, send_fn=send_fn)
        else:
            send_fn = replay_mod.build_send_fn()
            live_ctxs = _auth_live_contexts(rs.apex.dir, ctx_names) if ctx_names else []
        if not live_ctxs:
            live_ctxs = _auth_hunt_recover(rs, ctx_names, transport, send_fn)
        if not live_ctxs:
            print("orchestrator: auth_hunt — no live AuthContext (register + assisted-"
                  "capture users via the dashboard); phase is a no-op.")
            rs.elog.emit("auth_hunt_skipped", phase="auth_hunt",
                         detail={"registered": len(ctx_names), "live": 0,
                                 "transport": transport})
            # Flag it so the END-OF-RUN summary can't read as a false "clean":
            # the entire AUTHENTICATED surface (IDOR / privesc / saved-objects /
            # authed XSS) went UNTESTED for lack of a session. Silent-skip here
            # made a hardened-target run look vuln-free when it only covered anon.
            rs.apex.state["auth_untested"] = True
            rs.apex.save()
        else:
            def _capture_fn(host, *, contexts):
                crawl_mod.capture_contexts(
                    host, apex_dir=rs.apex.dir, in_scope_fn=rs.gate.allows,
                    contexts=contexts, driver_factory=capture_factory)
                # capture_contexts persists instances; re-read endpoints per context
                # for the surface seed (offloaded, cheap).
                return {c: {"endpoints": crawl_mod.instances_to_endpoints(
                    crawl_mod.load_instances(rs.apex.dir, c))} for c in contexts}

            # confirm=True + burst_fn: the cross-account replay sweep otherwise
            # silently skips every non-idempotent (POST/PUT/DELETE/PATCH) captured
            # instance (replay()'s own destructive gate needs confirm=True) and
            # never fires a race burst (sweep() only bursts when both confirm=True
            # AND a burst_fn are given) — both were always unset here, so IDOR/BAC
            # on state-changing endpoints and race-condition detection were dead
            # capability (2026-10-18 audit). Only ever touches AuthContexts the
            # operator registered (own test accounts), never a captured victim's
            # live session, so this is self-test traffic, not third-party risk.
            def _burst_fn(inst):
                return replay_mod.burst(inst, identity=None, scope_gate=rs.gate,
                                        send_fn=send_fn, confirm=True)

            def _sweep_fn(*a, **kw):
                return replay_mod.sweep(*a, **kw, confirm=True, burst_fn=_burst_fn)

            auth_budget = compute_auth_hunt_budget(rs.max_hunts, len(live_ctxs))
            # FIX #1: DETERMINISTIC-FIRST routing. Build the identities + replay
            # send_fn the cross-account impact_validation replay consumes (same shape
            # the hunt phase uses), and cap only the RESIDUAL LLM fan-out — the
            # deterministic authz replay is unbounded-cheap and runs before any LLM
            # dispatch. The LLM cap is proportional (not a tiny constant) so stateful
            # authed leads the single-request replay can't express don't starve.
            _iv_ids, _iv_send_fn = _build_iv_identities(rs.apex.dir)
            # The deterministic replay runs FIRST and `continue`s a lead it resolves
            # strongly (saving that LLM dispatch). The residual LLM path is capped at a
            # MIDDLE value (AUTH_HUNT_LLM_CAP): the full auth_budget (~64) barely moves
            # impact over a smaller cap (variance-dominated) yet doubles cost/wall, while
            # a tiny context sub-cap (4) starves productive hunts. The cap keeps the
            # early, productive hunts and trims the expensive long tail (see config).
            _llm_cap = min(auth_budget, AUTH_HUNT_LLM_CAP)
            a_hunts = 0            # LLM auth_hunt dispatches spent (capped by _llm_cap)
            a_det = 0             # authz leads resolved deterministically (uncapped)
            for sub in rs.apex.state["subdomains"]:
                if sub.get("variant_of") or a_hunts >= _llm_cap:
                    continue
                sd = rs.apex.subdomain(sub["host"])
                rs.elog.note_position(host=sub["host"])
                auth_hunt_mod.retag_needs_session(sd)          # feedback edge
                try:
                    authed = auth_hunt_mod.build_authed_surface(
                        sub["host"], apex_dir=rs.apex.dir, scope_gate=rs.gate,
                        send_fn=send_fn, live_ctxs=live_ctxs,
                        capture_fn=_capture_fn, sweep_fn=_sweep_fn,
                        fallback_surface=auth_hunt_mod.authed_fallback_items(
                            sd.state.get("surface", []),
                            sd.state.get("probe_memory", [])),
                        elog=rs.elog)
                except Exception as exc:  # fail-open: assembly never sinks the phase
                    print(f"auth_hunt {sub['host']}: assembly failed ({exc!r}); skipped")
                    authed = []
                auth_hunt_mod.merge_authed_surface(sd, authed)
                # Broken session revocation (deterministic, pillar-2): does a
                # captured token still authenticate AFTER logout? Reuses the replay
                # harness; only ever logs out our OWN registered test sessions
                # (self-test traffic, never a victim's). Degrades to a no-op when no
                # logout endpoint is discoverable or no session is live.
                try:
                    _rev_cases = revocation_mod.run_host(
                        sub["host"], apex_dir=rs.apex.dir, scope_gate=rs.gate,
                        send_fn=send_fn, live_ctxs=live_ctxs,
                        surface=sd.state.get("surface", []))
                except Exception as _rexc:  # fail-open: never sinks the phase
                    print(f"auth_hunt {sub['host']}: revocation check "
                          f"failed ({_rexc!r}); skipped")
                    _rev_cases = []
                for _rc in _rev_cases:
                    rs.elog.emit("revocation_check", host=sub["host"],
                                 phase="auth_hunt",
                                 detail={k: _rc.get(k) for k in
                                         ("ran", "confirmed", "reason", "identity",
                                          "url", "logout_url", "pre_status",
                                          "logout_status", "post_status")})
                _rev_surface = revocation_mod.cases_to_surface(_rev_cases, sub["host"])
                if _rev_surface:
                    auth_hunt_mod.merge_authed_surface(sd, _rev_surface)
                # Session fixation (deterministic, pillar-2): is the session id NOT
                # rotated across the login boundary? Mirror of the revocation check on
                # the LOGIN side — drives our OWN test login (self-test traffic, never a
                # victim's) via the credentials.json login descriptor. Degrades to a
                # no-op when there is no driveable login flow or no live session.
                try:
                    _fx_cases = session_fixation_mod.run_host(
                        sub["host"], apex_dir=rs.apex.dir, scope_gate=rs.gate,
                        send_fn=send_fn, live_ctxs=live_ctxs,
                        surface=sd.state.get("surface", []))
                except Exception as _fxexc:  # fail-open: never sinks the phase
                    print(f"auth_hunt {sub['host']}: session-fixation check "
                          f"failed ({_fxexc!r}); skipped")
                    _fx_cases = []
                for _fc in _fx_cases:
                    rs.elog.emit("session_fixation_check", host=sub["host"],
                                 phase="auth_hunt",
                                 detail={k: _fc.get(k) for k in
                                         ("ran", "confirmed", "reason", "identity",
                                          "url", "login_url", "session_cookie",
                                          "rotated", "pre_auth_status",
                                          "login_status", "post_status")})
                _fx_surface = session_fixation_mod.cases_to_surface(_fx_cases, sub["host"])
                if _fx_surface:
                    auth_hunt_mod.merge_authed_surface(sd, _fx_surface)
                _authed_untested = [it for it in sd.state.get("surface", [])
                                    if it.get("auth_level") == "authed"
                                    and not sd.is_tested(_authed_key(it))]
                # Items 5 + 7: keep auth_hunt on object-scoped / authz surface. A
                # non-authz, non-object-scoped lead (payload fuzz) is the hunt phase's
                # job; a non-authz lead on an already-confirmed endpoint is re-work.
                # An authz-class lead on a confirmed endpoint (cross-account test) is
                # kept. Skips are emitted so the budget-save is auditable.
                worklist, _authz_skipped = auth_hunt_mod.select_authz_worklist(
                    _authed_untested, sd.state.get("confirmed", []))
                for _sk in _authz_skipped:
                    _skit = _sk["item"]
                    sd.mark_tested(_authed_key(_skit))   # resolved — don't re-weigh next run
                    rs.elog.emit("auth_hunt_lead_skipped", host=sub["host"],
                                 phase="auth_hunt",
                                 detail={"reason": _sk["reason"],
                                         "vuln_class": _skit.get("vuln_class"),
                                         "url": _skit.get("url", ""),
                                         "param": _skit.get("param", "")})
                for item in worklist:
                    # FIX #1 — DETERMINISTIC-FIRST: an authz-class lead goes to the
                    # cross-account impact_validation replay BEFORE any LLM dispatch.
                    # A strong verdict stages a candidate through the 7-Q gate (which
                    # still owns promote); the item is marked tested and we skip the
                    # (expensive) LLM auth_hunt dispatch entirely. Only a lead the
                    # deterministic replay did NOT resolve falls through below.
                    if auth_hunt_mod.is_authz_class(item) and \
                            _auth_hunt_deterministic_route(
                                rs, sub["host"], item, sd,
                                identities=_iv_ids, send_fn=_iv_send_fn):
                        sd.mark_tested(_authed_key(item))
                        a_det += 1
                        rs.mem_drain.drain()
                        continue
                    # Residual LLM fan-out — PROPORTIONALLY capped (the 23->64
                    # cost-blowup guard). The deterministic path above is uncapped.
                    if a_hunts >= _llm_cap:
                        break
                    a_hunts += 1
                    # S2 (flagged, default off): a lower per-item turn cap for
                    # non-impact-class authed items. Flag off -> no max_turns
                    # kwarg at all, byte-identical to pre-S2 behavior (run_agent
                    # defaults to its own 40-turn budget).
                    _dispatch_kw = {}
                    if rs.auth_hunt_compact:
                        _dispatch_kw["max_turns"] = auth_hunt_turns(
                            item.get("vuln_class"), compact=True)
                    # Telemetry identity (additive): one agent_id per authed dispatch,
                    # with a dispatch marker as its causal parent.
                    _agent_id = _safe_agent_id(rs.elog, "auth_hunt", sub["host"])
                    _dispatch_id = rs.elog.emit(
                        "agent_dispatch", host=sub["host"], phase="auth_hunt",
                        detail={"vuln_class": item.get("vuln_class"),
                                "agent_id": _agent_id})
                    hres = run_agent(
                        "auth_hunt",
                        _auth_hunt_body(item, live_ctxs,
                                        briefing=(rs.strategist.current_briefing()
                                                  if rs.strategist else "")),
                        rs.in_scope,
                        provider=rs.provider, model=rs.pick("hunt", case=item.get("case")),
                        vuln_class=item.get("vuln_class"), tools_on=True,
                        **_dispatch_kw)
                    sd.mark_tested(_authed_key(item))
                    _record_auth_candidates(sd, sub["host"], item, hres, rs.gate, rs.elog,
                                            agent_id=_agent_id, parent=_dispatch_id)
                    rs.mem_drain.drain()   # write-back: authed probes/candidates -> RunMemory
                sd.save()
            rs.elog.emit("auth_hunt_done", phase="auth_hunt",
                         detail={"live_contexts": live_ctxs, "hunts": a_hunts,
                                 "deterministic": a_det, "llm_cap": _llm_cap,
                                 "budget": auth_budget, "transport": transport})
    finally:
        if hasattr(capture_factory, "close_all"):
            capture_factory.close_all()


def _phase_strix_exploit(rs: RunState) -> None:
    """strix_exploit (SP-C): commands strix against the apex ONLY while an unresolved
    PIVOT_PRIORITY_CLASSES candidate/hypothesis exists. Its findings become
    hypotheses only (scope-audited, never auto-confirmed); seeded leads are
    bounded-re-hunted (G6)."""
    rs.set_phase("strix_exploit")
    copilot_control.pause_wait(rs.apex.dir, sleep_fn=time.sleep,
                               emit_fn=lambda t: rs.elog.emit(t, phase="strix_exploit"))
    # Narrowed (2026-10-21): run only while an UNRESOLVED candidate/hypothesis of a
    # PIVOT_PRIORITY_CLASSES class exists (see _strix_has_open_priority_target).
    # No separate top-level --mock skip: a FakeProvider run with no open priority
    # target already falls into "no_open_priority_target" below, and one WITH a
    # seeded target must still reach the seed-only dispatch in the else branch
    # (test_strix_promote_mock_seeds_only) — the real/mock split for the sandbox
    # tool call + re-hunt already lives deeper in that branch (_FakeProv check).
    _already_triaged = _strix_has_open_priority_target(rs.apex)
    if not _already_triaged:
        rs.elog.emit("strix_exploit_skipped", phase="strix_exploit",
                     detail={"reason": "no_open_priority_target"})
    else:
        from amaterasu.arsenal.runner import run_tool as _run_strix_tool
        from amaterasu.agent.strix_integration import ingest_strix_run
        from amaterasu.agent.targeturl import target_url
        _strix_target = target_url(rs.apex_host)
        _strix_egress = _strix_egress_or_skip(_strix_target)
        if _strix_egress is None:
            # Real target + the egress leak is not yet sealed -> never auto-run.
            rs.elog.emit("strix_exploit_skipped", phase="strix_exploit",
                         detail={"reason": "real_target_unsealed", "target": _strix_target})
        else:
            _strix_res = _run_strix_tool(
                "strix", _strix_target, confirm=True, egress=_strix_egress,
                scope_check=lambda t, sf: rs.gate.allows(t))
            rs.elog.emit("strix_exploit_done", phase="strix_exploit",
                         detail={"exit_code": _strix_res.exit_code, "ran": _strix_res.ran,
                                 "timed_out": _strix_res.timed_out,
                                 "graceful": _strix_res.graceful})
            if _strix_res.ran:
                import re as _re
                _m = _re.search(r"Output\s+(\S*strix_runs\S*)", _strix_res.stdout or "")
                if _m:
                    _sd = rs.apex.subdomain(rs.apex_host)
                    _counts = ingest_strix_run(_m.group(1), _sd, rs.gate)
                    rs.elog.emit("strix_exploit_ingested", phase="strix_exploit", detail=_counts)
                    # Promotion (2026-10-19): seed strix findings as native leads
                    # and bounded-re-hunt them, so a REAL request/response can
                    # promote a finding (evidence.gate -> candidate -> validate).
                    # The strix report itself is never a candidate — only the
                    # native hunt's evidence is. --mock/no-provider -> seed only.
                    from amaterasu.agent.strix_integration import strix_surface_leads
                    from amaterasu.agent import strix_promote as _sp
                    from amaterasu.agent.config import STRIX_REHUNT_CAP
                    from amaterasu.agent.provider import FakeProvider as _FakeProv
                    _leads = strix_surface_leads(_m.group(1), rs.gate)
                    if _leads:
                        _sd.add_surface(_leads)
                        _ssub = {"host": rs.apex_host}
                        def _strix_rehunt(_lead):
                            _item = {"url": _lead.get("url"), "param": _lead.get("param"),
                                     "vuln_class": _lead.get("vuln_class"),
                                     "case": "seed", "seed": _lead.get("seed")}
                            _laps = {"n": 0}
                            def _ol(_carry, _i, _s=_laps):
                                _s["n"] += 1
                                return _s["n"] < 3
                            _hres = _hunt_one_lead(
                                _item, on_lap=_ol, resumed=False, host_mem=[],
                                session=None, briefing="", in_scope=rs.in_scope,
                                provider=rs.provider, model=rs.pick("hunt", case="seed"),
                                max_turns=hunt_max_turns(case="seed"),
                                thinking=think("hunt", case="seed"),
                                compaction=rs.compaction, scenarios=None,
                                confirmed=list(_sd.state.get("confirmed") or []))
                            def _gate_fn(_c):
                                _pc = _proof_check if _c.get("vuln_class") in PROOF_REQUIRED else None
                                return evidence_mod.gate(_c, rs.gate.allows, proof_check=_pc)
                            def _validate_fn(_c):
                                return bool(_validate_candidate(
                                    _c, sub=_ssub, parent=None, in_scope=rs.in_scope,
                                    gate=rs.gate,
                                    provider=_judgment_provider(rs.senior_provider, rs.provider),
                                    pick=rs.pick, think=think, elog=rs.elog, sd=_sd,
                                    strategist=rs.strategist, identities=[],
                                    replay_send_fn=None,
                                    battery_evidence=_item.get("battery_evidence")))
                            return _sp.promote_hunt_result(
                                _hres, _item, sd=_sd, gate_fn=_gate_fn,
                                validate_fn=(_validate_fn if "validate" in rs.phases else None),
                                normalize_fn=normalize_vuln_class,
                                is_consult_fn=consult_mod.is_consult)
                        _rehunt = None if isinstance(rs.provider, _FakeProv) else _strix_rehunt
                        _pc = _sp.promote_strix_leads(
                            _leads, already_hunted=set(_sd.state.get("tested") or []),
                            cap=STRIX_REHUNT_CAP, rehunt_fn=_rehunt)
                        rs.elog.emit("strix_promoted", phase="strix_exploit", detail=_pc)


def _phase_validate_drain(rs: RunState) -> None:
    """validate (drain): residual per-host candidates through the SAME 7-Q gate,
    impact-ranked, deduped, hard-capped (S4 non-impact split when the flag is on).
    Distinct from the inline validate inside the hunt loop (G5)."""
    rs.set_phase("validate")
    for _sub in rs.apex.state["subdomains"]:
        if _sub.get("variant_of"):
            continue
        _sd = rs.apex.subdomain(_sub["host"])
        _residual = list(_sd.state.get("candidates", []) or [])
        if not _residual:
            continue
        _names = session_mod.list_sessions(rs.apex.dir)
        _ids = []
        for _n in _names:
            _c = session_mod.load(rs.apex.dir, _n)
            if isinstance(_c, dict):
                _c.setdefault("name", _n)
                _ids.append(_c)
        # Build transport unconditionally: the xss/race oracles work unauthenticated
        # (identity=None), so gating transport on captured sessions left them dark on
        # session-less targets. impact_validation still self-skips when _ids is empty.
        _send = replay_mod.build_send_fn()
        # S4 (flag, read at call time): split a lower cap onto non-impact
        # residuals so the drain spends fewer validator calls there; impact-class
        # residuals (the reason the drain exists) always keep the full DRAIN_CAP.
        # Flag off -> no extra kwargs, byte-identical to the pre-S4 single cap.
        _drain_extra = (
            {"nonimpact_cap": validate_drain.DRAIN_CAP_NONIMPACT,
             "is_impact_fn": lambda c: _is_impact(c.get("vuln_class"))}
            if validate_drain.DRAIN_GATE else {})
        try:
            _dres = validate_drain.drain(
                _residual, confirmed=rs.apex.state.get("confirmed", []),
                validate_fn=lambda c: bool(_validate_candidate(
                    c, sub=_sub, parent=None, in_scope=rs.in_scope, gate=rs.gate,
                    provider=_judgment_provider(rs.senior_provider, rs.provider),
                    pick=rs.pick, think=think, elog=rs.elog, sd=_sd,
                    strategist=rs.strategist, identities=_ids, replay_send_fn=_send)),
                is_dupe_fn=is_duplicate_finding, rank_fn=validate_drain.rank_candidates,
                cap=validate_drain.DRAIN_CAP, **_drain_extra)
            rs.elog.subsystem("validate_drain", host=_sub["host"], phase="validate",
                              ran=True, **_dres)
            _sd.save()
        except Exception as _exc:   # a host's drain never sinks the report phase
            print(f"validate_drain {_sub['host']}: skipped ({_exc!r})")


def _phase_report(rs: RunState) -> None:
    """report: write report.md (LLM prose, or the deterministic fallback when there
    are no confirmed findings or the LLM is unavailable), then append the
    config-gated, unconfirmed source hypotheses (G6: body first, hypotheses after)."""
    rs.set_phase("report")
    # No confirmed findings -> there is nothing for the LLM to write up. Skip the
    # dispatch entirely (it only ever produced a wasted "I see no findings"
    # notice) and emit the deterministic fallback. The LLM is spent ONLY when
    # there are real findings to turn into prose.
    if not rs.apex.state.get("confirmed"):
        (rs.apex.dir / "report.md").write_text(
            _fallback_report(rs.apex.state), encoding="utf-8")
    else:
        # Visual evidence for the hosts that actually have confirmed findings
        # — gowitness captures on disk the report can cite (never re-described
        # in prose). Empty/absent -> the prompt is byte-identical to before.
        shots: dict[str, list[dict]] = {}
        for _h in {f.get("host") for f in rs.apex.state["confirmed"] if f.get("host")}:
            _s = rs.apex.subdomain(_h).state.get("screenshots", [])
            if _s:
                shots[_h] = _s
        _shot_txt = f"\n\nScreenshots on disk (visual evidence): {shots}" if shots else ""
        # Telemetry identity (additive): one agent_id per report dispatch, with a
        # dispatch marker as its causal parent — same pattern as hunt/auth_hunt/
        # senior/explore_bot above. A report agent can stall exactly like any
        # other dispatched agent, so it needs roster coverage too.
        _agent_id = _safe_agent_id(rs.elog, "report", rs.apex_host)
        _dispatch_id = rs.elog.emit("agent_dispatch", host=rs.apex_host, phase="report",
                                    detail={"agent_id": _agent_id,
                                            "confirmed_count": len(rs.apex.state["confirmed"])})
        rres = run_agent("report",
                         f"Write a report for: {rs.apex.state['confirmed']}{_shot_txt}",
                         rs.in_scope, provider=_judgment_provider(rs.senior_provider, rs.provider),
                         model=rs.pick("report"),
                         thinking=think("report"))
        # When the LLM report is unavailable (empty / usage limit / error), fall
        # back to a deterministic report built from the confirmed findings — never
        # lose them and never write an error notice as the report body.
        (rs.apex.dir / "report.md").write_text(
            rres["raw"] or _fallback_report(rs.apex.state), encoding="utf-8")
        rs.elog.subsystem("report", host=rs.apex_host, phase="report",
                          agent_id=_agent_id, parent=_dispatch_id,
                          llm_report_used=bool(rres["raw"]))
    # Source-grounded hypotheses (config-gated, unconfirmed) are appended to
    # whichever report body was written — they must surface even when there
    # are zero confirmed findings. Persist them to each host's state too (the
    # auditable record, same as strix hypotheses).
    _hyps = _source_hypotheses(rs.apex)
    if _hyps:
        for _h in {h["host"] for h in _hyps if h.get("host")}:
            _sd = rs.apex.subdomain(_h)
            _sd.state["hypotheses"] = _merge_hypotheses(
                _sd.state.get("hypotheses", []),
                [h for h in _hyps if h.get("host") == _h])
            _sd.save()
        _rp = rs.apex.dir / "report.md"
        _prev = _rp.read_text(encoding="utf-8") if _rp.exists() else ""
        _rp.write_text(_prev + _render_hypotheses_block(_hyps), encoding="utf-8")


class _LeadProcessor:
    """Per-host handler for one hunt result. Replaces the per-host closures that
    used to live inside run()'s hunt loop (`_reflect` and `_process_hunt_result`).
    Built once per host iteration, after the host's worklist exists. The fields are
    the per-host state those closures captured; run-scoped values come from `rs`.
    `process` returns (no_progress, outcome, surface_reached)."""

    def __init__(self, rs, *, sub, sd, worklist, pending, iv_ids, iv_send_fn,
                 scanner_has_budget, scanner_reserve, ledger, iv_dom_oracle_fn=None):
        self.rs = rs
        self.sub = sub
        self.sd = sd
        self.worklist = worklist
        self.pending = pending
        self.iv_ids = iv_ids
        self.iv_send_fn = iv_send_fn
        self.iv_dom_oracle_fn = iv_dom_oracle_fn
        self.scanner_has_budget = scanner_has_budget
        self.scanner_reserve = scanner_reserve
        self.ledger = ledger

    def reflect(self, trigger, lead_key):
        from amaterasu.agent.strategist_effects import apply_theory_effects
        rs = self.rs
        if rs.strategist is None or not trigger:
            return
        theory = rs.strategist.reflect(
            self.sub["host"], self.sd.state, trigger=trigger, lead_key=lead_key,
            app_fingerprint=str((self.sd.state.get("fingerprint") or {})
                                .get("app_fingerprint", "")))
        if theory is not None:
            apply_theory_effects(theory, worklist=self.worklist, pending=self.pending,
                                 current_host=self.sub["host"])

    def _maybe_scanner_drive(self, item, lk, cands_before):
        """Deterministic XSS-confirmer (dalfox/xsstrike) drive for a reflective
        lead the hunt closed with NO candidate. Shared by BOTH the normal
        lead-close path AND the agent-killed early-return path.

        Fix B: a reflective xss lead the LLM hunter KILLS ("kill weak findings
        fast") is precisely the case scanner_drive exists to back up. Leaving the
        hook only after the killed `return` starved it of every killed lead — on
        the 2026-11-22 juice-shop xss-run the hunter killed the reflective leads,
        so scanner_drive fired 0/run and XSS scored 0/5 even though a canonical,
        param-bearing lead (`xss`+`transport`) would have passed `should_drive`.

        No-op unless scanner_drive is enabled, this lead added no candidate (G1 —
        never drive once the hunter confirmed), and `should_drive` passes (the
        class folds into a scanner-backed bucket, param precondition holds, budget
        remains). Scope-gated + lock-reserved inside `drive`; never auto-confirms —
        the 7-Q gate (`_validate_candidate`) still owns promote."""
        rs = self.rs
        sd = self.sd
        sub = self.sub
        elog = rs.elog
        phases = rs.phases
        if not rs.scanner_drive_enabled:
            return
        if len(sd.state.get("candidates", [])) != cands_before:
            return
        if not scanner_drive_mod.should_drive(
                item, {"candidates": sd.state.get("candidates", [])},
                has_budget=self.scanner_has_budget()):
            return
        _sd_rec: dict = {}
        _sd_cand = scanner_drive_mod.drive(
            item, scope_gate=rs.gate, runner_fn=rs.runner_fn,
            try_reserve=lambda: self.scanner_reserve(lk),
            tool_allowed=lambda t: rs.policy_gate.allows_tool(t, "scanner"),
            record=_sd_rec)
        # Uniform `subsystem` grammar (type=subsystem, detail.name=scanner_drive)
        # so eval/health_report.py's `_named("scanner_drive")` counter credits it —
        # a bare type="scanner_drive" event is invisible to the counter and read
        # DEAD on every eval even though the drive ran. `outcome`/`ran` carry the
        # ran-vs-broke signal (wiring doctrine) so a clean miss (scanned_clean)
        # never looks like a break (error/*_denied); `error` is set ONLY on a
        # genuine break so grade() reads ERROR, not FIRED, then.
        elog.subsystem("scanner_drive", host=sub["host"], phase="hunt",
                       fired=bool(_sd_cand),
                       got_evidence=bool(_sd_cand),
                       ran=bool(_sd_rec.get("ran")),
                       outcome=str(_sd_rec.get("outcome") or "unknown"),
                       error=_sd_rec.get("error"),
                       vuln_class=normalize_vuln_class(item.get("vuln_class") or ""),
                       param=item.get("param", ""))
        if _sd_cand and "validate" in phases:
            sd.state.setdefault("candidates", []).append(_sd_cand)
            sd.save()
            rs.set_phase("validate")
            _validate_candidate(
                _sd_cand, sub=sub, parent=None, in_scope=rs.in_scope,
                gate=rs.gate,
                provider=_judgment_provider(rs.senior_provider, rs.provider),
                pick=rs.pick, think=think, elog=elog, sd=sd,
                strategist=rs.strategist, identities=self.iv_ids,
                replay_send_fn=self.iv_send_fn,
                battery_evidence=item.get("battery_evidence"),
                dom_oracle_fn=self.iv_dom_oracle_fn)

    def process(self, hres, item, key, lk, cands_before, probes_before,
                fresh_intel, no_progress, lead, *,
                agent_id: str | None = None, dispatch_id: str | None = None):
        rs = self.rs
        apex = rs.apex
        elog = rs.elog
        gate = rs.gate
        in_scope = rs.in_scope
        provider = rs.provider
        senior_provider = rs.senior_provider
        senior_model = rs.senior_model
        heavy = rs.heavy
        session = rs.session
        strategist = rs.strategist
        mem_drain = rs.mem_drain
        phases = rs.phases
        pick = rs.pick
        runner_fn = rs.runner_fn
        verify_fn = rs.verify_fn
        sub = self.sub
        sd = self.sd
        worklist = self.worklist
        ledger = self.ledger
        _iv_ids = self.iv_ids
        _iv_send_fn = self.iv_send_fn
        _iv_dom_oracle_fn = self.iv_dom_oracle_fn
        # scanner-drive deps (enabled flag, budget reserver) now live in
        # `_maybe_scanner_drive`, which both the normal and killed paths call.
        data = hres["data"]
        if consult_mod.is_consult(data):
            # Hunter hit a key moment and asked the senior for help. The
            # Strategist owns the invocation (spec §3.6) but does not change
            # consult gating / ledger.
            _consult_call = lambda: _run_consult(
                item, data, key, apex, sub, sd, ledger, heavy, in_scope,
                provider, rs.pick, fresh_intel, rs.set_phase, elog,
                session=session,
                senior_provider=senior_provider, senior_model=senior_model)
            data = strategist.consult(_consult_call) if strategist else _consult_call()
        verdict = parse_verdict(data)
        if verdict is not None and verdict["status"] == "killed":
            sd.mark_tested(key)
            _killed_reasoning = _verdict_reasoning(verdict, hres,
                                                   why_stopped="killed_by_agent")
            elog.emit("hunt_verdict", host=sub["host"], phase="hunt",
                      agent_id=agent_id, parent=dispatch_id,
                      detail={"outcome": "killed",
                              "reason": str(verdict.get("kill_reason") or "agent_killed"),
                              "cut_reason": "killed_by_agent", "turns_used": hres.get("turns_used"),
                              "lead_key": lk,
                              "vuln_class": normalize_vuln_class(item.get("vuln_class") or ""),
                              **_killed_reasoning})
            # Fix B: the hunter KILLED this lead -- but a reflective xss lead it
            # gave up on is exactly what the deterministic XSS confirmer exists to
            # back up. Give scanner_drive its shot BEFORE the lead is abandoned (and
            # before mem_drain, so a synthesized+validated candidate is written
            # back). No-op for a non-reflective / confirmed / budget-less lead.
            self._maybe_scanner_drive(item, lk, cands_before)
            _persist_inflight(sd, lead_key=None, carry=None, lap=None)
            mem_drain.drain()   # write-back: this lead's probes/candidates/kills → RunMemory
            self.reflect("impact_killed" if _is_impact(item.get("vuln_class")) else "probe_interval", lk)
            # dead lead — explicit, no silent no_probe→found=0. "killed_by_agent"
            # mirrors the cut_reason already emitted above for this same branch.
            # An agent-killed lead is a real judgment on this surface, so it
            # carries its own surface_reached rather than a hardcoded value: a
            # kill after reaching the endpoint resets the unreachable streak,
            # a kill without ever reaching it still counts toward it.
            return (no_progress, "killed_by_agent",
                    bool(_killed_reasoning.get("surface_reached")))
        cands = data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])
        cands = [c for c in cands if not consult_mod.is_consult(c)]
        responses = []
        for cand in cands:
            if not isinstance(cand, dict):
                continue
            responses.append(str(cand.get("response", "")))
            cand["vuln_class"] = normalize_vuln_class(cand.get("vuln_class") or "")
            vc = cand["vuln_class"]
            # The hunter answering a different class than it was dispatched for
            # is the mechanism behind the duplicate confirmations — count it so
            # the confirmed-brief's effect is measurable.
            _record_off_lead(elog, host=sub["host"],
                             assigned=item.get("vuln_class") or "", returned=vc)
            pc = _proof_check if vc in PROOF_REQUIRED else None
            g = evidence_mod.gate(cand, gate.allows, proof_check=pc)
            elog.emit("evidence", host=sub["host"], phase="hunt",
                      agent_id=agent_id, parent=dispatch_id,
                      detail={"verdict": g["verdict"], "source": g["evidence_source"],
                              "reason": g["reason"], "vuln_class": cand.get("vuln_class"),
                              "lead_key": lk})
            sd.add_probe_memory({
                "url": item["url"], "param": item.get("param", ""),
                "vuln_class": cand.get("vuln_class", ""),
                "observed": (cand.get("proof_note") or str(cand.get("response", "")))[:120],
                "verdict": g["verdict"]})
            if g["verdict"] == "hypothesis":
                sd.add_hypothesis(cand, g)
                elog.emit("hypothesis", host=sub["host"], phase="hunt",
                          agent_id=agent_id, parent=dispatch_id,
                          detail={"vuln_class": cand.get("vuln_class"),
                                  "reason": g["reason"], "lead_key": lk})
                continue
            cand["evidence_source"] = g["evidence_source"]
            sd.add_candidate(cand)
            rid = elog.emit(
                "reasoning", host=sub["host"], phase="hunt",
                agent_id=agent_id, parent=dispatch_id,
                detail={
                    "summary": cand.get("rationale") or cand.get("proof_note")
                               or (hres.get("raw") or "")[:200],
                    "confidence": cand.get("confidence"),
                    "next_action": cand.get("vuln_class"),
                })
            elog.emit("finding", host=sub["host"], phase="hunt", parent=rid,
                      agent_id=agent_id,
                      detail={"vuln_class": cand.get("vuln_class"), "confirmed": False})
            if "validate" not in phases:
                continue
            # Lever 2: adversarial re-test BEFORE validate. Advises only —
            # annotates cand["verify"]; the gate below still owns promote.
            if verify_fn is not None:
                from amaterasu.agent.verify import verify_candidates
                verify_candidates([cand], verify_fn=verify_fn)
                elog.emit("verify", host=sub["host"], phase="validate",
                          agent_id=agent_id, parent=rid,
                          detail={"vuln_class": cand.get("vuln_class"),
                                  "real": (cand.get("verify") or {}).get("real")})
            rs.set_phase("validate")
            # T5: item (the orchestrator-held lead, never the LLM-authored cand)
            # carries real battery_evidence when _battery_escalation fired for
            # this lead's class -- thread it into the gate so the escalation's
            # deterministic proof actually reaches the 7-Q gate instead of
            # being told to the hunter and then dropped.
            promoted = _validate_candidate(
                cand, sub=sub, parent=rid, in_scope=in_scope, gate=gate,
                provider=_judgment_provider(senior_provider, provider), pick=pick, think=think, elog=elog, sd=sd,
                strategist=strategist, identities=_iv_ids, replay_send_fn=_iv_send_fn,
                battery_evidence=item.get("battery_evidence"),
                dom_oracle_fn=_iv_dom_oracle_fn)
            if not promoted and _is_impact(cand.get("vuln_class")):
                # Safety net: an impact-class candidate the validator rejected earns
                # one forced senior consult before we discard it.
                synth = {"reason": "strong_candidate", "host": sub["host"],
                         "vuln_class": cand.get("vuln_class"),
                         "goal": "confirm or kill this rejected impact-class candidate",
                         "tried": [str(cand.get("poc", ""))],
                         "signal": cand.get("proof_note") or "validator rejected candidate",
                         "blockers": "validator could not confirm",
                         "question": "is this real and how do I prove it?"}
                if ledger.admit(key, synth):
                    _forced_call = lambda: _run_consult(
                        item, synth, key, apex, sub, sd, ledger, heavy,
                        in_scope, provider, rs.pick, fresh_intel, rs.set_phase, elog,
                        session=session,
                        senior_provider=senior_provider, senior_model=senior_model)
                    redata = strategist.consult(_forced_call) if strategist else _forced_call()
                    for rc in (redata if isinstance(redata, list) else []):
                        if isinstance(rc, dict) and not consult_mod.is_consult(rc):
                            # Gate the re-hunt candidate exactly as the main loop
                            # does — an evidence-less rc must not bypass the gate.
                            rc["vuln_class"] = normalize_vuln_class(rc.get("vuln_class") or "")
                            vc = rc["vuln_class"]
                            pc = _proof_check if vc in PROOF_REQUIRED else None
                            g = evidence_mod.gate(rc, gate.allows, proof_check=pc)
                            sd.add_probe_memory({
                                "url": item["url"], "param": item.get("param", ""),
                                "vuln_class": rc.get("vuln_class", ""),
                                "observed": (rc.get("proof_note")
                                             or str(rc.get("response", "")))[:120],
                                "verdict": g["verdict"]})
                            elog.emit("evidence", host=sub["host"], phase="hunt",
                                      detail={"verdict": g["verdict"],
                                              "source": g["evidence_source"],
                                              "reason": g["reason"],
                                              "vuln_class": rc.get("vuln_class"),
                                              "lead_key": lk})
                            if g["verdict"] == "hypothesis":
                                sd.add_hypothesis(rc, g)
                                elog.emit("hypothesis", host=sub["host"], phase="hunt",
                                          detail={"vuln_class": rc.get("vuln_class"),
                                                  "reason": g["reason"],
                                                  "lead_key": lk})
                                continue
                            rc["evidence_source"] = g["evidence_source"]
                            sd.add_candidate(rc)
                            _validate_candidate(
                                rc, sub=sub, parent=None, in_scope=in_scope, gate=gate,
                                provider=_judgment_provider(senior_provider, provider), pick=pick, think=think, elog=elog,
                                sd=sd, strategist=strategist, identities=_iv_ids,
                                replay_send_fn=_iv_send_fn,
                                battery_evidence=item.get("battery_evidence"),
                                dom_oracle_fn=_iv_dom_oracle_fn)
        # Enqueue pivots from the hunt reply and from probe response signals.
        new_leads = pivots_mod.merge(
            pivots_mod.from_agent(data, lead),
            pivots_mod.extract_pivots(responses + [hres.get("raw", "")], lead))
        accepted = sum(worklist.push(nl) for nl in new_leads)
        elog.emit("pivot", host=sub["host"], phase="hunt",
                  detail={"found": len(new_leads), "accepted": accepted,
                          "depth": lead.depth + 1, "lead_key": lk})
        # No-progress loop guard: reset on a promoted candidate, newly discovered
        # in-scope surface (pivots), OR real coverage (a fresh endpoint probed);
        # break only when genuine spin (empty/no-op hunts) hits NO_PROGRESS_CAP.
        # Hypothesis-only turns do NOT count as progress. Probing a distinct
        # ranked endpoint IS coverage, so it must not trip the abort while a rich
        # worklist remains — the budget (not the spin-abort) bounds coverage.
        cand_gain = len(sd.state.get("candidates", [])) > cands_before
        made_progress = bool(hres.get("raw")) and (cand_gain or accepted > 0)
        probed = len(sd.state.get("probe_memory", [])) > probes_before
        no_progress = _next_no_progress(
            no_progress, raw=bool(hres.get("raw")),
            cand_gain=cand_gain, pivots=accepted, probed=probed)
        # --- one terminal verdict per closed lead (W1) ---
        # Same deterministic surface_reached signal _verdict_reasoning derives
        # below (LLM self-report OR a fresh probe OR a concrete observed
        # response) — reused here, not reinvented, to gate promotion (Task 2.1).
        _obs = [str(r)[:120] for r in responses if str(r or "").strip()]
        _real_obs = [o for o in _obs if not evidence_mod.is_waf_block_response(o)]
        _surface_reached_now = (bool((verdict or {}).get("surface_reached", False))
                                 or bool(probed) or bool(_real_obs))
        # Fix A+B: a reflective xss lead the hunter closed with no candidate ->
        # deterministically DRIVE the XSS confirmer (dalfox/xsstrike) rather than
        # relying on the prompt suggestion the LLM ignores. Evidence becomes a
        # never-auto-confirmed candidate through the SAME 7-Q gate; scope-gated +
        # lock-reserved.
        # Fix B: the drive is DECOUPLED from `_surface_reached_now` (G2). That is
        # the hunter's self-reported surface, which is False for exactly the
        # reflective leads scanner_drive exists to confirm WHEN THE HUNTER FAILED
        # to reach surface — gating on it was the 0-drive bug. Kept: G1
        # (candidates == cands_before — never drive once the hunter confirmed) and
        # G3 (should_drive), both now inside `_maybe_scanner_drive` so the SAME
        # hook also fires on the agent-killed early-return path (a killed reflective
        # lead is precisely what scanner_drive backs up). Reachability is
        # re-established by the scanner's own HTTP request; safety by the scope gate
        # fail-closed, ROE tool_allowed, the budget reserver and the param precondition.
        self._maybe_scanner_drive(item, lk, cands_before)
        outcome, cut = _lead_outcome(data, made_progress,
                                     cands_after=len(sd.state.get("candidates", [])),
                                     cands_before=cands_before,
                                     no_progress=no_progress,
                                     had_reply=bool(hres.get("raw")),
                                     surface_reached=_surface_reached_now)
        reasoning = _verdict_reasoning(verdict or {}, hres or {}, why_stopped=cut,
                                       probed=probed, responses=responses)
        elog.emit("hunt_verdict", host=sub["host"], phase="hunt",
                  detail={"outcome": outcome, "reason": cut,
                          "cut_reason": cut, "turns_used": hres.get("turns_used"),
                          "lead_key": lk, "vuln_class": normalize_vuln_class(item.get("vuln_class") or ""),
                          **reasoning})
        _persist_inflight(sd, lead_key=None, carry=None, lap=None)  # lead closed
        mem_drain.drain()   # write-back: this lead's probes/candidates/kills → RunMemory
        self.reflect("impact_promoted" if len(sd.state.get("candidates", [])) > cands_before
                     else "probe_interval", lk)
        # `cut` is the fine-grained terminal classification (_lead_outcome above) —
        # the director consumes it as free-text context, same vocabulary already
        # used in the hunt_verdict event's cut_reason field. Single source.
        return no_progress, cut, bool(reasoning.get("surface_reached"))


def _phase_hunt(rs: RunState) -> None:
    """hunt: steering drain (directives + swarm bus), budget/strategist setup, then the
    per-host loop of lead waves. Setup and loop run whether or not 'hunt' is in phases
    (as before); only the steering drain is guarded by it."""
    apex = rs.apex
    elog = rs.elog
    gate = rs.gate
    in_scope = rs.in_scope
    out_scope = rs.out_scope
    provider = rs.provider
    senior_provider = rs.senior_provider
    senior_model = rs.senior_model
    sandbox = rs.sandbox
    egress = rs.egress
    runner_fn = rs.runner_fn
    query_fn = rs.query_fn
    session = rs.session
    context_text = rs.context_text
    compaction = rs.compaction
    memory_writer = rs.memory_writer
    run_ctx = rs.run_ctx
    mem_drain = rs.mem_drain
    always_on = rs.always_on
    param_discovery_enabled = rs.param_discovery_enabled
    payload_forge = rs.payload_forge
    scanner_drive_enabled = rs.scanner_drive_enabled
    crawl_anon = rs.crawl_anon
    browser_driver = rs.browser_driver
    seed_surface = rs.seed_surface
    reachability_send_fn = rs.reachability_send_fn
    verify_fn = rs.verify_fn
    phases = rs.phases
    pick = rs.pick
    heavy = rs.heavy
    if "hunt" in phases:
        copilot_control.pause_wait(apex.dir, sleep_fn=time.sleep,
                                    emit_fn=lambda t: elog.emit(t, phase="hunt"))
        from amaterasu.agent import directives as directives_mod
        for d in directives_mod.pending(apex.dir):
            host = d.get("seed_host")
            in_scope_ok = bool(host) and gate.allows(host)
            elog.emit("directive_consumed", host=host, phase="hunt",
                      detail={"directive_id": d["id"], "seed_host": host,
                              "vuln_class": d.get("vuln_class"),
                              "rejected": not in_scope_ok})
            directives_mod.mark_consumed(apex.dir, d["id"])
            if not in_scope_ok:
                continue   # fail-closed: never dispatch an out-of-scope directive
            if not any(s["host"] == host for s in apex.state["subdomains"]):
                apex.add_subdomain(host, live=True, tech=[], tier="core")
            sd = apex.subdomain(host)
            suspected = sd.state.get("suspected", [])
            vc = d.get("vuln_class")
            if vc:
                sd.set_suspected(apply_directive_to_suspected(suspected, vc, d.get("hint")))

        # Steering via the swarm bus (multi-terminal collaboration): drain `message`
        # records the same way as directives — fail-closed by scope, each accepted
        # message bumps its in-scope host's suspected classes. Peer terminals and
        # autonomous operators steer through this one seam; `since_ts` drains once.
        from amaterasu.agent import swarm_bus as _sb
        _last = apex.state.get("last_msg_ts", 0.0)
        _accepted, _rejected = _sb.drain_messages(apex.dir, gate.allows, since_ts=_last)
        _seen = [m["ts"] for m in _accepted] + [m["ts"] for m in _rejected]
        for _m in _rejected:
            _sb.emit(apex.dir, "rejected",
                     {"ref": _m["id"], "seed_host": (_m.get("detail") or {}).get("seed_host")})
        for _m in _accepted:
            _det = _m.get("detail") or {}
            _host = _det.get("seed_host")
            elog.emit("directive_consumed", host=_host, phase="hunt",
                      detail={"bus_msg_id": _m["id"], "seed_host": _host,
                              "suspected": _det.get("suspected"), "rejected": False})
            if not any(s["host"] == _host for s in apex.state["subdomains"]):
                apex.add_subdomain(_host, live=True, tech=[], tier="core")
            _sd = apex.subdomain(_host)
            for _vc in (_det.get("suspected") or []):
                _sd.set_suspected(apply_directive_to_suspected(
                    _sd.state.get("suspected", []), _vc, _det.get("hint")))
        if _seen:
            apex.state["last_msg_ts"] = max(_seen)
            apex.save()

    # Budget scales with hosts AND with the ranked surface actually seeded (mined SPA
    # API, crawl, etc.) so a single rich host isn't starved by the 1-host floor.
    rs.max_hunts = compute_hunt_budget(rs.max_hunts, len(apex.state["subdomains"]),
                                    surface_leads=len(seed_surface or []))
    rs.hunts = 0
    rs.unhunted = 0   # ranked leads left unhunted when the global budget ran out (W4)
    from amaterasu.agent.strategist_effects import (PendingLeads,
                                                    apply_theory_effects, apply_wave_plan,
                                                    reorder_hosts)
    pending = PendingLeads()
    _seen_no_specialist: set[tuple[str, str]] = set()  # (host, class) already flagged this run
    analyst_cache: dict[tuple, list] = {}
    ledger = consult_mod.ConsultLedger(len(apex.state["subdomains"]),
                                       cache_path=apex.dir / "consult-cache.json",
                                       cve_analyst_hosts=rs.cve_analyst_hosts_ran)
    forge_ledger = (pf.ForgeLedger(len(apex.state["subdomains"]),
                                   cache_path=apex.dir / "payload-cache.json")
                    if payload_forge else None)
    if rs.strategist is None and isinstance(memory_writer, MemoryWriter):
        from amaterasu.agent.strategist import Strategist, StrategistLedger
        from amaterasu.agent.memory.live import build_recall_stores
        _rs, _ts = build_recall_stores(apex.dir, run_ctx.run_id)
        # build_recall_stores is fail-safe: it returns (None, None) on a missing
        # embedder/chroma and the hunt runs on unchanged, which is correct but
        # invisible. Recording built/count here is what separates "memory recall
        # found nothing" from "memory recall was never there".
        try:
            elog.subsystem("memory_recall", phase="hunt",
                           built=bool(_rs and _ts),
                           run_items=_rs.count() if _rs else 0,
                           target_items=_ts.count() if _ts else 0)
        except Exception as _mem_exc:
            elog.subsystem("memory_recall", phase="hunt", built=False,
                           error=repr(_mem_exc)[:200])
        rs.strategist = Strategist(
            provider=provider, in_scope=in_scope, run_store=_rs, target_store=_ts,
            memory_writer=memory_writer, model=heavy,
            ledger=StrategistLedger(len(apex.state["subdomains"])),
            elog=elog, thinking=think("consult"))
    # S0: the anonymous browser pass runs over EVERY host before scoring and
    # allocation. It used to run inside the per-host loop, so a host ordered late
    # only discovered its surface once the budget was already spent (on the
    # 2026-09-02 privy.io run four hosts were crawled 35 seconds before the phase
    # ended, and 507 harvested leads were thrown away). Fail-open per host: a
    # driver that hangs or raises on one host never sinks the pass.
    if crawl_anon:
        for _sub in apex.state["subdomains"]:
            if _sub.get("variant_of"):
                continue
            try:
                _anon_items = _anon_nav_seed(
                    _sub["host"], apex_dir=apex.dir, in_scope=in_scope,
                    out_scope=out_scope, provider=provider,
                    browser_driver=browser_driver)
            except Exception as _crawl_exc:
                elog.subsystem("crawl", host=_sub["host"], phase="hunt",
                               source="anon_nav", leads=0,
                               error=repr(_crawl_exc)[:200])
                continue
            apex.subdomain(_sub["host"]).add_surface(_anon_items)
            # A browser pass that harvests nothing is the known failure signature
            # of a hung/misconfigured driver, and it is otherwise silent.
            elog.subsystem("crawl", host=_sub["host"], phase="hunt",
                           source="anon_nav", leads=len(_anon_items or []))
    def _host_score(h):
        """One score for both ordering and quota sizing (S0). The triage signal is
        now one term of host_value, not the sole criterion — surface volume and
        sensitivity outrank a strong signal on a brochure host."""
        sd_state = apex.subdomain(h).state
        return host_budget_mod.host_value(
            sd_state,
            signal_score=_host_signal_score(sd_state.get("fingerprint") or {}))
    remaining = sorted(apex.state["subdomains"], key=lambda s: _host_score(s["host"]),
                       reverse=True)
    _alloc = host_budget_mod.allocate(
        [s["host"] for s in remaining if not s.get("variant_of")],
        rs.max_hunts, value_fn=_host_score)
    for _h, _share in _alloc.items():
        elog.emit("budget_alloc", host=_h, phase="hunt",
                  detail={"host": _h, "value": round(_host_score(_h), 3),
                          "share": _share, "reason": "proportional"})

    def _reclaim_budget(alloc, host, unused, tail):
        """Return `unused` quota from `host` to the hosts still ahead, and record it.
        One helper so all reclaim sites (host finished early, host abandoned,
        streak demotion) report identically."""
        rest = [s["host"] for s in tail if not s.get("variant_of")]
        out = host_budget_mod.reclaim(alloc, host, unused, remaining=rest,
                                      value_fn=_host_score)
        elog.emit("budget_reclaim", host=host, phase="hunt",
                  detail={"from_host": host, "amount": unused,
                          "redistributed_to": rest})
        return out
    _director_budget = director_budget(len(apex.state["subdomains"]))
    _provider_retries: dict = {}   # lead key -> already retried once (provider error)
    # depth-ab (arm B only): narrower wave width + an adaptive per-(host,class)
    # surface gate, both no-ops under arm A. The gate persists across hosts for the
    # whole run (a class dead on one host is judged per host, but the tracker is one).
    _arm_b = depth_ab_arm() == "B"
    # Mirror config.effective_wave_width() but off the module-level HUNT_WAVE_WIDTH
    # so the many tests that monkeypatch orchestrator.HUNT_WAVE_WIDTH (the width-1/2
    # anchors) still drive the width. Arm A == that constant; arm B narrows it.
    _wave_width = HUNT_WAVE_WIDTH_ARM_B if _arm_b else HUNT_WAVE_WIDTH
    from amaterasu.agent.surface_gate import SurfaceGate
    _surface_gate = SurfaceGate()
    # Fix A: run-scoped XSS-scanner-drive budget, lock-guarded (the hook fires in
    # the concurrent hunt wave). Disabled => budget 0 => reserve always refuses.
    _scanner_has_budget, _scanner_reserve = scanner_drive_mod.make_reserver(
        scanner_drive_budget(len(remaining)) if scanner_drive_enabled else 0)
    _pd_hosts_done = {"n": 0}   # run-scoped host counter for PARAM_DISCOVERY_HOST_CAP
    _strategy_calls = 0            # Phase 3: one source-grounded strategy brief per run
    # DOM-render XSS oracle transport — the LIVE confirmation path for client-side /
    # SPA XSS (dom-xss, client-side-xss) the server-body probe (xss_probe) is blind
    # to: those challenges reach `detect` and die because the body never contains the
    # marker even though the SPA renders it into the DOM. A real browser backend is
    # opened LAZILY on the first xss/dom-xss candidate that reaches validate (a run
    # with no XSS lead pays nothing), reused across all candidates, and torn down at
    # phase end. Scope is enforced per-URL inside xss_dom_check (fail-closed) BEFORE
    # this ever drives the browser. None under --mock / when no browser can be opened
    # -> the DOM path stays inert, exactly like the other injectable validate seams.
    _dom_box: dict = {}

    def _dom_oracle_fn(url, marker):
        if rs.mock or _dom_box.get("failed"):
            return None
        from amaterasu.agent import browser_backend as _bb
        be = _dom_box.get("backend")
        if be is None:
            try:
                # open_cdp_backend raises when chrome-devtools-mcp is unreachable
                # (tests / no-browser hosts) -> latch failed, stay inert. Deliberately
                # NOT get_browser_backend(): that could dial Lightpanda Cloud, a
                # network side effect we never want implicit in validate. A SHORT
                # per-call timeout (not the crawl's 180s) caps each DOM nav/evaluate so
                # a wedged chrome fails fast instead of grinding the candidate battery.
                be = _bb.open_cdp_backend(rs.apex_host, apex.dir, in_scope,
                                          call_timeout=_bb.DOM_ORACLE_CALL_TIMEOUT_S)
            except Exception as exc:  # noqa: BLE001 - degrade, but attributably
                elog.subsystem("xss_dom_backend", phase="validate",
                               status="unavailable", error=repr(exc)[:160])
                _dom_box["failed"] = True
                return None
            _dom_box["backend"] = be
            _dom_box["guard"] = _bb.DomOracleGuard()
        res = _dom_box["guard"].record(_bb.make_dom_oracle(be)(url, marker))
        # Fail-fast: a wedged/slow backend returns None per call; the guard latches
        # dead after N consecutive Nones so the oracle stops driving the remaining
        # candidates (the 2026-11-29 slow-grind). A real non-executing candidate
        # returns a dict, so this never latches on a merely clean payload.
        if _dom_box["guard"].dead and not _dom_box.get("failed"):
            _dom_box["failed"] = True
            elog.subsystem("xss_dom_backend", phase="validate", status="latched_dead",
                           error=f"{_dom_box['guard'].dead_streak} consecutive backend errors")
        return res

    _hi = 0
    while _hi < len(remaining):
        sub = remaining[_hi]
        _hi += 1
        if sub.get("variant_of"):
            continue   # language variant — the canonical app is hunted instead
        sd = apex.subdomain(sub["host"])
        _waves_this_host = 0
        elog.note_position(host=sub["host"])   # attribute hunt/analyst/consult llm_calls to this host
        # Hunt worklist precedence:
        #   1. external seed_surface (back-compat) — hunt the given URLs/params as-is
        #   2. triage-driven suspected classes (Top-N), each seeded with its signal
        #   3. a single generic root hunt (no triage signal) so the host isn't skipped
        if seed_surface:
            sd.add_surface([s for s in seed_surface
                            if (s.get("host") or _url_host(s["url"])) == sub["host"]])
        # Fix B (lead-quality): run arjun on param-LESS mined endpoints by default
        # (NOT gated behind the opt-in recon-strategist) and re-matrix each
        # discovered param into real injection leads, so the hunt is served
        # ?param= xss/sqli leads instead of a weak generic root lead. Scope-gated,
        # endpoint-bounded, once per host.
        if param_discovery_enabled and not sd.state.get("param_discovered"):
            from amaterasu.agent.recon_dispatch import (
                param_discovery_allowed, param_discovery_for_host)
            _pd_policy_ok = rs.policy_gate.allows_tool("arjun", "recon")
            if param_discovery_allowed(True, _pd_policy_ok,
                                       _pd_hosts_done["n"], PARAM_DISCOVERY_HOST_CAP):
                _pd = param_discovery_for_host(
                    sd.state.get("surface", []),
                    root_url=_host_seed_url(sub["host"]), gate=gate,
                    runner_fn=runner_fn, allowed=True,
                    endpoint_cap=PARAM_DISCOVERY_ENDPOINT_CAP)
                sd.state["param_discovered"] = True
                _pd_hosts_done["n"] += 1
                if _pd["surface"]:
                    sd.add_surface(_pd["surface"])
                elog.subsystem("param_discovery", host=sub["host"], phase="hunt",
                               endpoints_probed=_pd["endpoints_probed"],
                               params_found=_pd["params_found"],
                               new_param_surface_count=len(_pd["surface"]))
            else:
                if not _pd_policy_ok:
                    elog.emit("policy_deny", host=sub["host"], phase="hunt",
                              detail={"tool": "arjun", "category": "recon"})
                sd.state["param_discovered"] = True   # host-cap or policy -> skip, once
        # Phase 2: precise source-analog. Resolve the exact OSS the fingerprint
        # names, clone+mine it, fold its route/sink leads (urls target the REAL
        # host). Once per host; skipped under --sandbox; fail-open. Reading an
        # analog is a source read -> record source_read=True provenance.
        if (not sandbox and not rs.mock and "hunt" in (phases or [])
                and sd.state.get("fingerprint") and not sd.state.get("_analog_done")):
            try:
                from amaterasu.agent.analog_precise import analog_precise_surface
                from amaterasu.agent.targeturl import loopback_host_egress as _lb
                _abase = _host_seed_url(sub["host"])
                _aitems = analog_precise_surface(
                    sd.state["fingerprint"], sub["host"], base_url=_abase,
                    sandbox=sandbox, egress=egress, cache_dir=_analog_cache_dir(),
                    loopback_fn=lambda: _lb(_abase), elog=elog)
                if _aitems:
                    sd.add_surface(_aitems)
                    elog.subsystem("source_provenance", source_read=True)
            except Exception as _aexc:
                elog.emit("subsystem", host=sub["host"], phase="hunt",
                          detail={"name": "analog_precise_error",
                                  "error": str(_aexc)[:120]})
            sd.state["_analog_done"] = True
            sd.save()
        # Phase 3 (reduced, safe): one source-grounded strategy + business-logic
        # brief per run. Reasons over fingerprint + sector + source already in hand
        # (no GitHub search, no network). business-logic hypotheses -> report;
        # scenario classes -> suspected (dispatch -> logic_hunt persona). Skipped
        # under --sandbox; budget-bounded; fail-open.
        if (not sandbox and not rs.mock and "hunt" in (phases or []) and _strategy_calls < 1
                and not sd.state.get("_strategy_done") and sd.state.get("fingerprint")):
            try:
                from amaterasu.agent.analog_strategist import (strategy_brief,
                                                               apply_strategy_brief)
                from amaterasu.agent.sector import detect_sector
                _srcs = [it for it in sd.state.get("surface", [])
                         if it.get("source") in ("source_miner", "analog-precise")]
                def _src_line(it):
                    ev = it.get("evidence") or {}
                    loc = (f" {ev.get('file')}:{ev.get('line')}"
                           if ev.get("file") else "")
                    return f"{it.get('resource') or it.get('url')} [{it.get('vuln_class')}]{loc}"
                _sector = detect_sector(sd.state.get("fingerprint", {}), context_text)
                # A precise analog that RESOLVED (catalog hit) is authoritative even
                # if mining yielded 0 surface items — do not niche-search then
                # (builder-check #1: _srcs-empty alone would fire niche on a
                # resolved-but-empty precise analog, wasting egress + adding noise).
                from amaterasu.agent.analog_precise import _pick_product
                from amaterasu.agent.analog_catalog import resolve_repo as _rr
                _precise_resolvable = _pick_product(sd.state.get("fingerprint", {}), _rr)[1] is not None
                if _srcs:
                    # own-source / precise-analog in hand -> ground on it.
                    _summary = "; ".join(_src_line(it) for it in _srcs[:12])
                elif _precise_resolvable:
                    _summary = ""          # precise analog is the authority; no niche
                else:
                    # truly bespoke target (no precise analog): GitHub niche search —
                    # UNAUTH over egress, clones+mines same-niche OSS into a digest
                    # that grounds the brief. Summary-only (never surface leads);
                    # reading a niche analog is a source read.
                    from amaterasu.agent.analog_search import niche_source_summary
                    from amaterasu.agent.targeturl import loopback_host_egress as _nlb
                    _nbase = _host_seed_url(sub["host"])
                    _summary = niche_source_summary(
                        sd.state.get("fingerprint", {}), _sector, sub["host"],
                        cache_dir=_analog_cache_dir(), egress=egress, sandbox=sandbox,
                        loopback_fn=lambda: _nlb(_nbase), elog=elog)
                    if _summary:
                        elog.subsystem("source_provenance", source_read=True)

                def _strat_run(body, _ip=in_scope):
                    r = run_agent("analog_strategist", body, _ip,
                                  provider=_judgment_provider(senior_provider, provider),
                                  model=pick("report"), thinking=think("report"))
                    return (r or {}).get("raw", "")

                # Count the ATTEMPT, not the success: a degraded model that
                # returns prose (strategy_brief -> None) must still consume the
                # one-call-per-run budget, else the block re-fires on every host.
                _strategy_calls += 1
                _brief = strategy_brief(sd.state.get("fingerprint", {}), _sector,
                                        _summary, sub["host"], run_fn=_strat_run,
                                        sandbox=sandbox, budget_ok=True, elog=elog)
                if _brief:
                    apply_strategy_brief(_brief, sd.state, sub["host"],
                                         merge_suspected_fn=triage_mod.merge_suspected,
                                         merge_hypotheses_fn=_merge_hypotheses)
            except Exception as _sexc:
                elog.emit("subsystem", host=sub["host"], phase="hunt",
                          detail={"name": "analog_strategist_error",
                                  "error": str(_sexc)[:120]})
            sd.state["_strategy_done"] = True
            sd.save()
        seeded = [s for s in sd.state.get("surface", [])
                  if s.get("auth_level", "unauth") != "authed"]
        if not seeded and not sd.state.get("fingerprint"):
            continue   # internal-tier host deferred this run (no seed, no fingerprint -> no hunt)
        suspected = _retain_suspected(sd.state.get("suspected", []),
                                      SPECIALIZED_PER_HOST, tool_playbook_mod.playbook_classes())
        cve_seeds = _confirmed_cve_seeds(sd.state.get("definitive_cves", []), sub["host"])
        if seeded:
            seeded = rank_surface(seeded)   # always rank — budget is spent best-first
            # A source-grounded lead keeps its own surface dict as `seed` so its
            # evidence/gated_by/sub_type survive the Lead->item rebuild (see
            # _lead_to_item) and drive the exemption; others keep whatever seed they
            # already carry (e.g. a concretized-id tag, see _carry_seed).
            raw_items = cve_seeds + [
                {**s, "seed": _carry_seed(s), "case": "seed"}
                for s in seeded]
            # UNION (design §6): don't discard triage's suspected classes just because
            # the host has mined surface. Append the top suspected host-leads, deduped
            # by the Worklist key — ranking + budget decide order, not an `elif`.
            _seen = _dedup_seen(raw_items)
            for s in suspected:
                lead = {"url": _host_seed_url(sub["host"]), "host": sub["host"],
                        "param": "", "vuln_class": s["vuln_class"], "seed": s,
                        "case": "suspected"}
                k = (lead["url"], lead["param"], lead["vuln_class"])
                if k not in _seen:
                    _seen.add(k)
                    raw_items.append(lead)
            if always_on:
                raw_items = _append_always_on(
                    raw_items, _seen, host=sub["host"], seed_url=_host_seed_url(sub["host"]))
        elif suspected:
            raw_items = cve_seeds + [{"url": _host_seed_url(sub["host"]), "host": sub["host"],
                         "param": "", "vuln_class": s["vuln_class"], "seed": s,
                         "case": "suspected"}
                        for s in suspected]
            if always_on:
                _seen = _dedup_seen(raw_items)
                raw_items = _append_always_on(
                    raw_items, _seen, host=sub["host"], seed_url=_host_seed_url(sub["host"]))
        elif cve_seeds:
            raw_items = cve_seeds
            if always_on:
                _seen = _dedup_seen(raw_items)
                raw_items = _append_always_on(
                    raw_items, _seen, host=sub["host"], seed_url=_host_seed_url(sub["host"]))
        else:
            raw_items = [{"url": _host_seed_url(sub["host"]), "host": sub["host"],
                         "param": "", "vuln_class": "", "seed": None, "case": "root"}]
            if always_on:
                _seen = _dedup_seen(raw_items)
                raw_items = _append_always_on(
                    raw_items, _seen, host=sub["host"], seed_url=_host_seed_url(sub["host"]))

        # Budget already spent by higher-ranked hosts — this host's ranked leads go
        # unhunted. Record them so session_end is honest instead of a bare "done".
        if rs.hunts >= rs.max_hunts:
            rs.unhunted += sum(1 for r in raw_items if r.get("case") not in ("root", "always_on"))
            continue

        seed_leads = []
        for _it in raw_items:
            _param = _it.get("param", "")
            # CVE seeds: embed cve_id in param so the Worklist key is unique per
            # CVE (url|param|vuln_class would otherwise collide across CVEs on the
            # same host — both share url="https://host/" and vuln_class="known-cve").
            if _it.get("case") == "cve":
                _cve_id = (_it.get("seed") or {}).get("cve_id", "")
                if _cve_id:
                    _param = _cve_id
            seed_leads.append(pivots_mod.make_lead(
                url=_it.get("url", ""), host=_it.get("host", sub["host"]),
                param=_param, vuln_class=_it.get("vuln_class", ""),
                seed=_it.get("seed"), case=_it.get("case", "ranked")))
        # Vuln-class focus (generic hunt narrowing — `--classes xss,injection`):
        # keep only leads whose class family is in focus, so hunt budget is spent
        # ONLY on the chosen classes (recon/fingerprint/triage already ran). No
        # focus set -> unchanged (hunt everything). A classless broad seed is
        # dropped under any focus (the operator opted into narrowing).
        if rs.class_focus:
            _before = len(seed_leads)
            seed_leads = class_focus_mod.filter_leads(seed_leads, rs.class_focus)
            if _before and rs.elog is not None:
                try:
                    rs.elog.subsystem("class_focus", host=sub["host"],
                                      kept=len(seed_leads), dropped=_before - len(seed_leads),
                                      focus=",".join(sorted(rs.class_focus)))
                except Exception:
                    pass
        # Deterministic API-version correction (agent/api_version.py). The mined
        # catalog is the authority on which version of a route the target actually
        # serves; without this the hunter's invented `/api/front/v1/...` leads 404
        # before a single payload is sent. Empty catalog -> no-op.
        _cat_paths = api_version_mod.catalog_paths(apex.dir)
        # FIX 5 fail-safe: expand any templated `{id}` lead before it is queued. Id source
        # is the merged captured instances across every auth context (host-agnostic).
        # The kill switch off -> None -> byte-identical pre-fix Worklist.
        _concretize_fn = (
            (lambda u, _h: lead_concretize_mod.concretize(
                u, known_ids=lead_concretize_mod.known_ids_for(
                    u, crawl_mod.all_instances(apex.dir))))
            if LEAD_CONCRETIZE_ENABLED else None)
        worklist = pivots_mod.Worklist(
            seed_leads, is_tested=sd.is_tested, in_scope=gate.allows,
            canonicalize=(lambda u: api_version_mod.canonicalize_api_version(u, _cat_paths))
            if _cat_paths else None,
            concretize=_concretize_fn)

        for _pl in pending.drain(sub["host"]):
            worklist.push(_pl)   # scope-gated by push

        # Slice 4: identities + egress replay transport for deterministic impact
        # validation. Shared builder (_build_iv_identities) — same shape auth_hunt uses.
        _iv_ids, _iv_send_fn = _build_iv_identities(apex.dir)

        # Hunt-analysis bridge: the hunt reads the battery brief BEFORE it
        # dispatches. Warm signals are already on the surface (seed_leads above);
        # here strong staged candidates go to the 7-Q gate (carrying battery
        # evidence) and confirmed classes are depth-capped so the LLM budget
        # goes to unproven surface instead of re-proving what code already proved.
        _battery_capped: set = set()
        _battery_brief: dict = {}
        # T6 (I6), widened 2026-11-04: bound how many DISTINCT ENDPOINTS of a
        # battery-confirmed class may each earn an escalated hunt on this host
        # -- `{vuln_class: {endpoint_key, ...}}`, per-host (reset every loop
        # iteration over subdomains, same scope as _battery_capped).
        #
        # T6 originally capped this at exactly ONE lead per (host, class), to
        # stop a confirmed class with N always-on/strategist/KB leads from
        # spending N LLM hunts chaining the same already-proven fact. But it
        # counted the CLASS as the thing already proven, so two different routes
        # of the same class collapsed into one: the 2026-11-04 juice-shop
        # benchmark confirmed xss once, skipped every other xss lead, left 4 of
        # 5 xss challenges at `detect`, and left `scanner_drive` with no
        # eligible lead at all. Identical re-proof is already prevented by
        # `sd.is_tested(key)` (url|param|vuln_class), so what needs bounding is
        # how MANY distinct endpoints of a proven class get chased -- not
        # whether a second one may. Each still carries the escalation brief, so
        # F5's own concern (leads 2..N falling into an UNBRIEFED hunt) holds.
        _escalated_endpoints: dict[str, set[str]] = {}
        # XSS-surface lane: moved OUT of this hunt loop to the START of the
        # battery phase (`_run_xss_surface_lane`, I1 fix). It must run BEFORE
        # `_battery_endpoints` reads sd.state["surface"] so its reflected
        # `source="xss-surface"` leads are actually templated; running it here
        # (after battery assembled its endpoints) left that reflected output
        # dead in-run. Its dom-sink stash on sd.state["xss_dom_sink_candidates"]
        # is persisted in state, so `_battery_bridge` below still merges it into
        # `dom_cands` -- both consumers fed from the single battery-phase call.
        if rs.battery_enabled and sd.state.get("battery"):
            _bridge = _battery_bridge(
                sd, validate_fn=_validate_candidate, identities=_iv_ids,
                sub=sub, parent=None, in_scope=in_scope, gate=gate, provider=provider,
                pick=pick, think=think, elog=elog, strategist=rs.strategist,
                replay_send_fn=_iv_send_fn, dom_oracle_fn=_dom_oracle_fn)
            _battery_capped = set(_bridge["depth_capped_classes"])
            _battery_brief = sd.state.get("battery") or {}
            elog.subsystem("battery_bridge", host=sub["host"], phase="hunt",
                           validated=_bridge["validated"], confirmed=_bridge["confirmed"],
                           depth_capped=len(_bridge["depth_capped_classes"]),
                           signals_promoted=_bridge["signals_promoted"])

        no_progress = 0   # consecutive no-progress hunt counter (reset per host)
        unreachable = 0   # consecutive hunts whose surface was never reached (per host)
        # pentest-playbook "3-attempt rule": per-surface (host + vuln_class)
        # no-progress/no-candidate attempt count + whether lateral-discovery
        # pivots have already been spawned for that surface.
        _attempts: dict[str, int] = {}
        _lateraled: dict[str, bool] = {}
        # Per-host lead processor (see _LeadProcessor): built after the worklist exists.
        proc = _LeadProcessor(rs, sub=sub, sd=sd, worklist=worklist, pending=pending,
                              iv_ids=_iv_ids, iv_send_fn=_iv_send_fn,
                              iv_dom_oracle_fn=_dom_oracle_fn,
                              scanner_has_budget=_scanner_has_budget,
                              scanner_reserve=_scanner_reserve, ledger=ledger)

        _host_spent_start = rs.hunts
        _host_quota = _alloc.get(sub["host"], 0)
        # #1 per-lead reachability: cache one probe verdict per concrete URL so a
        # repeated lead (or the same endpoint across waves) is never re-probed.
        _lead_probe_cache: dict[str, dict] = {}
        # #2 token reuse: resolve this host's effective session from the token store.
        # A cached record fresher than HUNT_TOKEN_MAX_AGE_S wins (reused across waves,
        # hosts and resumed leads without re-authenticating); on a miss the run's static
        # session seeds the store so later leads reuse the same record. No live probe —
        # the freshness window is the staleness canary. Falls back to the static session
        # (or None) so an unauthenticated run is byte-unchanged.
        _identity = (session or {}).get("name") or "default"
        _host_session = session
        _cached_tok = session_mod.get_token(apex.dir, sub["host"], _identity,
                                             max_age_s=HUNT_TOKEN_MAX_AGE_S)
        if _cached_tok is not None:
            _host_session = _cached_tok
        elif session:
            session_mod.put_token(apex.dir, sub["host"], _identity, session)

        # A 0-quota host has nothing to protect: skip the probe entirely rather than
        # paying up to (retries+1) * REACHABILITY_PROBE_TIMEOUT seconds for nothing.
        if _host_quota > 0:
            _probe = host_budget_mod.probe_reachable(
                _host_seed_url(sub["host"]),
                send_fn=(reachability_send_fn
                         or replay_mod.build_send_fn(timeout=REACHABILITY_PROBE_TIMEOUT)))
            if not _probe["reachable"]:
                if _probe.get("refused"):
                    # An egress refusal is evidence about OUR transport, not about the
                    # host — do NOT abandon the host or reclaim its quota on it. Surface
                    # it distinctly so a broken egress mesh doesn't masquerade as a dead
                    # target across the whole run.
                    elog.emit("probe_inconclusive", host=sub["host"], phase="hunt",
                              detail={"host": sub["host"], "reason": "egress-refused",
                                      "refused": _probe["refused"]})
                else:
                    elog.emit("host_abandoned", host=sub["host"], phase="hunt",
                              detail={"host": sub["host"], "reason": "unreachable",
                                      "probe_status": _probe["status"],
                                      "unused_budget": _host_quota})
                    _alloc = _reclaim_budget(_alloc, sub["host"], _host_quota, remaining[_hi:])
                    continue

        while rs.hunts < rs.max_hunts and (rs.hunts - _host_spent_start) < _host_quota:
            wave = worklist.pop_wave(min(_wave_width, rs.max_hunts - rs.hunts,
                                         _host_quota - (rs.hunts - _host_spent_start)))
            if not wave:
                break
            # MAIN THREAD: prepare each lead (analyst intel, carry, on_lap, snapshots).
            prepared = []
            for lead in wave:
                item = _lead_to_item(
                    lead,
                    app_title=(sd.state.get("fingerprint", {}).get("server", {}) or {})
                              .get("title", ""))
                key = worklist.key(lead)
                if sd.is_tested(key) or "hunt" not in phases:
                    continue
                _esc_cls = normalize_vuln_class(lead.vuln_class or "")
                # One endpoint of a class, not the class itself: a reflected XSS
                # on `?q=` and one on `?email=` are two findings on two routes.
                _esc_ep = f"{urlparse(lead.url or '').path or '/'}|{lead.param or ''}"
                _esc_seen = _escalated_endpoints.get(_esc_cls) or set()
                if (_esc_ep in _esc_seen
                        or len(_esc_seen) >= ESCALATION_ENDPOINTS_PER_CLASS):
                    # F5 (Stage-5 correction round): the one-escalation-per-
                    # (host,class) cap (T6) bounds ESCALATIONS, not HUNTS — a
                    # second (or third, ...) lead of an already-escalated
                    # class used to fall through into a full LLM hunt with no
                    # escalation brief and no battery_evidence, where `main`
                    # skipped every lead of a battery-confirmed class
                    # (`_battery_capped_skip`) and reclaimed the budget. The
                    # first lead already converted the class to a chained
                    # candidate (strictly better than main's blanket skip);
                    # leads 2..N of the SAME class now get main's old skip
                    # back, instead of spending unbriefed hunt budget
                    # re-treading proven ground.
                    elog.emit("lead_skipped", host=sub["host"], phase="hunt",
                              detail={"lead_key": key, "reason": "battery_escalated_class",
                                      "vuln_class": _esc_cls})
                    sd.mark_tested(key)
                    continue
                _esc_evidence = _battery_escalation(lead.vuln_class, _battery_capped, _battery_brief)
                if _esc_evidence is not None:
                    _escalated_endpoints.setdefault(_esc_cls, set()).add(_esc_ep)
                    elog.emit("lead_escalated", host=sub["host"], phase="hunt",
                              detail={"lead_key": key, "reason": "battery_escalation",
                                      "vuln_class": _esc_cls})
                    item["escalate"] = True
                    item["battery_evidence"] = _esc_evidence
                    # Fall through into the hunt (NOT skipped, NOT mark_tested): the
                    # battery already confirmed this class deterministically — the
                    # LLM hunt's job now is to chain it to demonstrable impact, not
                    # re-prove it. Identical re-proof is still prevented by the
                    # sd.is_tested(key) check above.
                # depth-ab arm B surface gate: a (host, class) whose hunts kept
                # showing surface_reached=False is structurally dead on this target
                # — stop spending breadth slots on it. No-op under arm A (the gate is
                # only ever fed under arm B, so is_dead stays False). The budget slot
                # is reclaimed (mark_tested) exactly like the battery-capped skip.
                if _arm_b and _surface_gate.is_dead(sub["host"], lead.vuln_class):
                    elog.emit("lead_skipped", host=sub["host"], phase="hunt",
                              detail={"lead_key": key, "reason": "surface_dead",
                                      "vuln_class": normalize_vuln_class(lead.vuln_class or "")})
                    sd.mark_tested(key)
                    continue
                # #1 per-lead reachability gate: before spending a hunt LLM on a lead
                # with a concrete path, one GET decides whether the endpoint exists. A
                # 404/410 is an invented/dead path (the /api/front/v1/ guess behind 39%
                # surface_reached=False) -> skip the hunt and reclaim the budget for a
                # real lead. Any other status -> exists, hunt it. A transport/egress
                # failure is inconclusive -> hunt anyway (host-root reachability was
                # already proven above; we never skip a lead on OUR transport). The root
                # URL itself is not re-probed (the host probe already cleared it).
                _lurl = item.get("url") or ""
                if (HUNT_LEAD_PROBE and _lurl
                        and urlparse(_lurl).path.strip("/")):
                    _pr = _lead_probe_cache.get(_lurl)
                    if _pr is None:
                        _pr = host_budget_mod.probe_lead_reachable(
                            _lurl,
                            send_fn=(reachability_send_fn
                                     or replay_mod.build_send_fn(
                                         timeout=REACHABILITY_PROBE_TIMEOUT)))
                        _lead_probe_cache[_lurl] = _pr
                    if not _pr["worth"]:
                        elog.emit("lead_unreachable", host=sub["host"], phase="hunt",
                                  detail={"url": _lurl, "status": _pr["status"],
                                          "vuln_class": item.get("vuln_class", "")})
                        sd.mark_tested(key)
                        continue
                # analyst (deterministic RAG) is now a sub-step of hunt — it runs only
                # when we actually hunt, and with real tech from the fingerprint so the
                # query is specific instead of empty.
                tech = " ".join(sub.get("tech", []))
                ac_key = (sub["host"], item.get("vuln_class", ""))
                fresh_intel = analyst_cache.get(ac_key)
                if fresh_intel is None:
                    # analyst-intel is a per-lead SUB-STEP of hunt, not a top-level
                    # pipeline stage -- the top-level phase stays "hunt" throughout
                    # (no rs.set_phase("analyst")/"hunt" flip). That flip used to
                    # fire the phase_change/graph telemetry channel once per
                    # cache-miss lead, which is exactly what was root-causing the
                    # hunt<->analyst oscillation seen in telemetry (phase_change
                    # was ~22% of all events on a live run) and landing the
                    # non-canonical "analyst" token in apex.state["phase"] (outside
                    # config.PHASES) if a run died mid-flip. The real work (and the
                    # cache-miss-only gating) is unchanged -- only the signal moves
                    # from a top-level phase flip to this lead_analyst sub-event,
                    # emitted exactly once per distinct analyst computation (cache
                    # miss), same as before.
                    fresh_intel = analyst_mod.analyze(
                        f"{item.get('vuln_class','')} {tech}".strip(), query_fn=query_fn)
                    analyst_cache[ac_key] = fresh_intel
                    elog.emit("lead_analyst", host=sub["host"], phase="hunt",
                              detail={"vuln_class": item.get("vuln_class", ""),
                                      "tech": tech, "hits": len(fresh_intel or [])})
                    # Ingest into RunMemory exactly once per distinct analyst
                    # computation (cache miss), not once per lead sharing this
                    # (host, vuln_class) ac_key — re-embedding the same text on
                    # every lead would be redundant work.
                    if memory_writer is not None and fresh_intel:
                        from amaterasu.agent.memory.intel_ingest import intel_records
                        memory_writer.store.add(
                            intel_records(sub["host"], item.get("vuln_class", ""), fresh_intel))
                cands_before = len(sd.state.get("candidates", []))
                probes_before = len(sd.state.get("probe_memory", []))
                # Re-assert "hunt" only if something ELSE moved the phase since the
                # previous lead (the in-loop validate step sets "validate" and the
                # next lead's hunt llm_calls must not be stamped with it). The
                # analyst sub-step above no longer moves the phase, so on the
                # common path this is a no-op and emits nothing.
                if apex.state.get("phase") != "hunt":
                    rs.set_phase("hunt")
                # Crash-durable carry: if a prior run died mid-chain on this exact lead,
                # seed the first lap from the persisted carry-forward instead of scratch.
                resumed = _resume_carry(sd, key)
                host_mem = sd.state.get("probe_memory", [])
                # on_lap: sd-bound for width-1 (crash-durable, byte-identical), worker-
                # local counter for width>1 (no shared-sd read under concurrency).
                if _wave_width <= 1:
                    stalls = {"n": 0}
                    def _on_lap(carry, i, _lk=key, _cb=cands_before, _st=stalls):
                        _persist_inflight(sd, lead_key=_lk, carry=carry, lap=i)
                        if _last_lap_made_progress(sd, _cb):
                            _st["n"] = 0
                            return True
                        _st["n"] += 1
                        return _st["n"] < NO_PROGRESS_CAP
                else:
                    _st = {"n": 0}
                    def _on_lap(carry, i, _st=_st):
                        _st["n"] += 1
                        return _st["n"] < NO_PROGRESS_CAP
                # Routing enforcement (S3): a class with no specialist skill is
                # flagged VISIBLY (once per host+class) before falling to the
                # generic pentester — never a silent downgrade.
                from amaterasu.agent import routing_gate as _rg
                _route = _rg.resolve(item.get("vuln_class"))
                if not _route.specialist:
                    _nk = (sub["host"], _route.vuln_class)
                    if _nk not in _seen_no_specialist:
                        _seen_no_specialist.add(_nk)
                        elog.emit("no_specialist", host=sub["host"], phase="hunt",
                                  detail={"vuln_class": _route.vuln_class})
                        from amaterasu.agent import swarm_bus as _sb2
                        _sb2.emit(apex.dir, "no_specialist",
                                  {"host": sub["host"], "vuln_class": _route.vuln_class})
                # Telemetry identity (additive, no pipeline-logic change): one agent_id
                # per dispatched hunt lead + a dispatch marker event that parents every
                # event this lead's hunt agent emits in process() below (unless a finer
                # causal parent already exists there, e.g. finding -> reasoning).
                _agent_id = _safe_agent_id(elog, "hunt", sub["host"])
                # Computed BEFORE the agent_dispatch emit (I10) so the TUI's
                # Leads view can read the real per-lead turn budget straight
                # off the dispatch event instead of rendering "limite não
                # registrado" for a limit this process already knows.
                # depth-ab arm B: a converter class earns a per-lead turn-budget
                # floor + a deeper progress-gated lap cap; both are no-ops under
                # arm A (converter_max_turns returns base, converter_lead_lap_cap
                # returns None -> run_hunt uses HUNT_LEAD_LAP_CAP as before).
                _max_turns = converter_max_turns(item.get("vuln_class"), hunt_max_turns(
                    case=("suspected" if item.get("case") == "always_on"
                          else item.get("case")), seed=item.get("seed")))
                _dispatch_id = elog.emit("agent_dispatch", host=sub["host"], phase="hunt",
                                         detail={"vuln_class": item.get("vuln_class"),
                                                 "lead_key": key, "agent_id": _agent_id,
                                                 "max_turns": _max_turns})
                prepared.append({
                    "lead": lead, "item": item, "key": key,
                    "agent_id": _agent_id, "dispatch_id": _dispatch_id,
                    "fresh_intel": fresh_intel, "resumed": resumed, "host_mem": host_mem,
                    "on_lap": _on_lap, "cands_before": cands_before,
                    "confirmed": list(sd.state.get("confirmed") or []),
                    "probes_before": probes_before,
                    "model": pick("hunt", case=item.get("case"), seed=item.get("seed")),
                    "max_turns": _max_turns,
                    "lead_lap_cap": converter_lead_lap_cap(item.get("vuln_class")),
                    "thinking": think("hunt", case=item.get("case"), seed=item.get("seed")),
                    "scenarios": _forge_scenarios(
                        item, sd, ledger=forge_ledger, in_scope=in_scope,
                        provider=provider, model=pick("payload_smith"),
                        elog=elog, host=sub["host"])})
            if not prepared:
                continue
            _briefing = rs.strategist.current_briefing() if rs.strategist else ""
            def _run_one(p, _b=_briefing):
                # Stamp THIS lead's own agent_id before it makes any provider
                # call, so emit_llm_call_start/_emit_llm_call can attribute the
                # call to the right agent entity -- without this, no llm_call*
                # event ever carried an agent_id, so the TUI roster's thinking
                # glyph (`◉`) could never appear for an agent. Telemetry-only
                # (never read back for any hunt-logic decision).
                #
                # The identity is THREAD-ISOLATED on the EventLog
                # (telemetry._ThreadScoped), so under HUNT_WAVE_WIDTH>1 each
                # concurrent worker's set is private to that worker -- the four
                # default-width leads can no longer collapse their llm_call*
                # events onto the last writer's agent_id (unlike `_current_host`,
                # whose races are value-identical because one wave == one
                # sub["host"]). The finally-clear is just as load-bearing: this
                # identity has a one-LEAD lifetime, and leaking it would make
                # auth_hunt/validate/report (and the next host's cve_analyst)
                # emit calls stamped with this finished agent.
                elog.note_position(agent_id=p.get("agent_id"),
                                   parent=p.get("dispatch_id"))
                try:
                    return _hunt_one_lead(
                        p["item"], on_lap=p["on_lap"], resumed=p["resumed"],
                        host_mem=p["host_mem"], session=_host_session, briefing=_b,
                        in_scope=in_scope, provider=provider, model=p["model"],
                        max_turns=p["max_turns"], thinking=p["thinking"],
                        compaction=compaction, scenarios=p.get("scenarios"),
                        lead_lap_cap=p.get("lead_lap_cap"),
                        # snapshot taken on the MAIN thread at prepare time —
                        # a wave worker must never read shared state
                        confirmed=p.get("confirmed"))
                finally:
                    elog.clear_agent_identity()
            results = wave_mod.run_wave(prepared, _run_one, width=_wave_width,
                                        wall=HUNT_WAVE_WALL_S)
            # The wave is over: no agent identity may survive it on the main
            # thread. The per-lead `finally` above already clears the thread
            # that ran each lead (which IS this thread on the width<=1 inline
            # path), but a lead abandoned at HUNT_WAVE_WALL_S never reaches its
            # own finally, so clear here too — the whole point of the clear is
            # that the merge/validate/report work below is NOT attributed to a
            # hunt agent that has finished.
            elog.clear_agent_identity()
            # MAIN THREAD: merge each result in wave order.
            broke = False
            trip_consecutive = 0
            wave_outcomes = []
            for p, hres in results:
                if hres is None:
                    continue                 # worker error on this lead — skip its merge
                rs.hunts += 1
                no_progress, _outcome, _reached = proc.process(
                    hres, p["item"], p["key"], p["key"], p["cands_before"],
                    p["probes_before"], p["fresh_intel"], no_progress, p["lead"],
                    agent_id=p.get("agent_id"), dispatch_id=p.get("dispatch_id"))
                unreachable = _next_unreachable(
                    unreachable, surface_reached=_reached,
                    source_grounded=_lead_is_exempt(p.get("item") or {}))
                # pentest-playbook "3-attempt rule": counted per SURFACE (host +
                # vuln_class), not per exact lead key — Worklist's one-shot-per-key
                # dedup means a given key can only ever pass through this merge
                # loop once, so per-key counting can never reach LEAD_ATTEMPT_CAP.
                # Only count genuinely unproductive closes ("no_progress"/
                # "no_candidate"); a promoted candidate or an agent-continue is
                # progress (or already terminal), not exhaustion of the vector.
                # A lead whose hunt never got a completion (rate limit / dropped
                # connection / exhausted balance) was not hunted: put it back once
                # instead of consuming it. mark_tested moved BELOW this decision —
                # marking it first is what made the loss permanent.
                if _requeue_on_provider_error(p["key"], _provider_retries,
                                              outcome=_outcome):
                    worklist.push(p["lead"])
                else:
                    sd.mark_tested(p["key"])
                    # depth-ab arm B: feed the surface gate ONLY on a genuine hunt
                    # completion (not a provider-error requeue above). A promoted
                    # candidate or a surface-reaching probe is a hit (resets the
                    # streak); a no-progress/no-candidate that reached no surface is
                    # the miss that eventually gates the (host, class) off.
                    if _arm_b:
                        _surface_gate.record(
                            sub["host"], p["item"].get("vuln_class"),
                            surface_reached=_reached,
                            had_candidate=_outcome not in ("no_progress", "no_candidate"))
                if _outcome in ("no_progress", "no_candidate"):
                    sk = f"{sub['host']}|{normalize_vuln_class(p['item'].get('vuln_class') or '')}"
                    if _track_lateral_attempt(_attempts, _lateraled, sk, LEAD_ATTEMPT_CAP):
                        for _lat in pivots_mod.lateral_discovery(p["lead"]):
                            worklist.push(_lat)
                wave_outcomes.append({"vuln_class": p["item"].get("vuln_class", ""),
                                       "outcome": _outcome})
                if no_progress >= NO_PROGRESS_CAP and not broke:
                    trip_consecutive = no_progress
                    broke = True
            if broke:
                elog.emit("loop_detected", host=sub["host"], phase="hunt",
                          detail={"reason": "consecutive_no_progress",
                                  "consecutive": trip_consecutive,
                                  "phase": "hunt", "host": sub["host"]})
            # A long streak of hunts that reached no surface means the budget is
            # going into requests that test nothing (404 guesses, WAF-blocked
            # payloads, a dead host). This is REPORTED, not acted on: the same
            # evidence layer reads empty for a hunt that genuinely cleared an
            # endpoint without recording a probe, so aborting the host on it would
            # abandon a rich worklist mid-coverage (the failure `_next_no_progress`
            # exists to avoid). Surfacing it lets the operator and the strategist
            # see the pattern; deciding it needs a reachability probe per lead, not
            # an inference from absent telemetry.
            if unreachable and unreachable % UNREACHABLE_SURFACE_CAP == 0:
                elog.emit("subsystem", host=sub["host"], phase="hunt",
                          detail={"name": "unreachable_streak",
                                  "consecutive": unreachable, "host": sub["host"]})
                _left = max(0, _host_quota - (rs.hunts - _host_spent_start))
                _demote = _left // 2
                if _demote:
                    _host_quota -= _demote
                    _alloc = _reclaim_budget(_alloc, sub["host"], _demote, remaining[_hi:])
            _waves_this_host += 1
            if rs.strategist is not None and _waves_this_host <= HUNT_WAVE_CAP:
                _wave_outcomes = wave_outcomes   # built in the merge loop above,
                                                  # one {vuln_class, outcome} per processed result
                _plan = rs.strategist.direct_wave(
                    sub["host"], sd.state, _wave_outcomes, budget=_director_budget)
                apply_wave_plan(_plan, worklist=worklist, pending=pending,
                                current_host=sub["host"])
            if broke:
                break
        sd.save()
        _unused = max(0, _host_quota - (rs.hunts - _host_spent_start))
        if _unused:
            _alloc = _reclaim_budget(_alloc, sub["host"], _unused, remaining[_hi:])
        if rs.strategist is not None and rs.strategist.current_theory is not None:
            remaining[_hi:] = reorder_hosts(
                remaining[_hi:], rs.strategist.current_theory,
                score_fn=_host_score,
                subdomain_state_fn=lambda h: apex.subdomain(h).state)
    # Tear down the lazily-opened DOM-XSS browser backend (best-effort; never masks
    # a hunt result). Leaving it open would orphan a chrome-devtools-mcp process.
    _dom_be = _dom_box.get("backend")
    if _dom_be is not None:
        try:
            _dom_be.close()
        except Exception:
            pass


def _source_hypotheses(apex) -> list[dict]:
    """Collect config-gated (sub_type=gated_off) source leads as unconfirmed
    source-grounded hypotheses. A gated_off lead has no attacker-reachable toggle,
    so it can never yield a live PoC — by CLAUDE.md it is never a confirmed
    finding, but its `file:line` evidence is a real, reportable hypothesis
    (mirrors how strix findings land as hypotheses, never auto-confirmed). Pure +
    deterministic: read from each host's surface, never promotes anything."""
    out: list[dict] = []
    seen: set[tuple] = set()
    for s in apex.state.get("subdomains", []):
        host = s.get("host")
        try:
            sd = apex.subdomain(host)
        except Exception:
            continue
        for it in sd.state.get("surface", []):
            if not (it.get("source_grounded") and it.get("sub_type") == "gated_off"):
                continue
            ev = it.get("evidence") or {}
            key = (host, it.get("vuln_class"), ev.get("file"), ev.get("line"))
            if key in seen:
                continue
            seen.add(key)
            out.append({"vuln_class": it.get("vuln_class"), "host": host,
                        "url": it.get("url"), "gated_by": it.get("gated_by"),
                        "source": it.get("source", "source_miner"),
                        "analog_repo": it.get("analog_repo"), "confirmed": False,
                        "evidence": {"file": ev.get("file"), "line": ev.get("line"),
                                     "snippet": ev.get("snippet", "")}})
    return out


def _render_hypotheses_block(hyps: list[dict]) -> str:
    """Deterministic markdown block for source-grounded hypotheses (no LLM). Empty
    list -> empty string (nothing appended to the report)."""
    if not hyps:
        return ""
    lines = ["", "## Source-grounded hypotheses (unconfirmed)", "",
             "Found by reading the target's source. These are gated behind a "
             "server-side config/flag with no attacker-controlled toggle, so no "
             "live PoC is possible without enabling the flag — reported as "
             "hypotheses, NOT confirmed findings.", ""]
    for h in hyps:
        ev = h.get("evidence") or {}
        loc = f"{ev.get('file')}:{ev.get('line')}"
        lines.append(
            f"- **{h.get('vuln_class')}** on `{h.get('host')}` "
            f"({h.get('url')}) — gated by `{h.get('gated_by')}` — evidence "
            f"`{loc}`: `{(ev.get('snippet') or '').strip()}`")
    lines.append("")
    return "\n".join(lines)


def _fallback_report(state: dict) -> str:
    confirmed = state.get("confirmed", [])
    lines = [f"# amaterasu report — {state.get('name', '')}", ""]
    if not confirmed:
        lines.append("No confirmed findings.")
        return "\n".join(lines) + "\n"
    lines.append(f"{len(confirmed)} confirmed finding(s). "
                 "(Deterministic fallback — LLM report unavailable; review/expand before submission.)")
    for i, f in enumerate(confirmed, 1):
        vc = f.get("vuln_class")
        vc = ", ".join(vc) if isinstance(vc, list) else (vc or "unknown")
        lines += ["", f"## {i}. {vc} — severity: {f.get('severity', 'unknown')}",
                  "", "**PoC:**", "```", str(f.get("poc", "")).strip(), "```"]
        if f.get("evidence"):
            lines += ["", f"**Evidence:** {f['evidence']}"]
    return "\n".join(lines) + "\n"


def _host_signal_score(fp: dict) -> float:
    """Max deterministic-signal confidence for a fingerprint (0 if none)."""
    det = triage_mod.deterministic_signals(fp or {})
    return max((s.get("confidence", 0) for s in det), default=0)


def _make_provider(name: str, *, in_scope, mcp_config, allowed_tools):
    if name == "deepseek":
        from amaterasu.agent.deepseek.provider import DeepSeekProvider
        return DeepSeekProvider(in_scope, mcp_config=mcp_config,
                                allowed_tools=allowed_tools)
    if name == "claude-code":
        from amaterasu.agent.provider import ClaudeCodeProvider
        return ClaudeCodeProvider(mcp_config=mcp_config, allowed_tools=allowed_tools)
    if name == "hybrid":
        from amaterasu.agent.config import OLLAMA_BASE_URL, OLLAMA_MODEL
        from amaterasu.agent.deepseek.provider import DeepSeekProvider
        from amaterasu.agent.ollama_provider import HybridProvider
        ds = DeepSeekProvider(in_scope, mcp_config=mcp_config,
                              allowed_tools=allowed_tools)
        return HybridProvider(ds, base_url=OLLAMA_BASE_URL, model=OLLAMA_MODEL)
    if name == "ollama":
        from amaterasu.agent.config import OLLAMA_BASE_URL, OLLAMA_MODEL
        from amaterasu.agent.deepseek.provider import DeepSeekProvider
        from amaterasu.agent.ollama_provider import OllamaProvider
        ds = DeepSeekProvider(in_scope, mcp_config=mcp_config,
                              allowed_tools=allowed_tools)
        return OllamaProvider(ds, base_url=OLLAMA_BASE_URL, model=OLLAMA_MODEL)
    raise ValueError(f"unknown provider '{name}' (have: deepseek, claude-code, hybrid, ollama)")


def _build_senior_provider(args, *, provider, in_scope, mcp_config, allowed_tools):
    """Build the opus-primary / deepseek-fallback wrapper used for the three
    low-volume judgment phases (senior consult, report, validate). None under
    --mock or --senior-provider none (then those phases fall to `provider` + their
    per-phase model). The fallback is the main `provider`, served at MODEL_MID
    (deepseek-v4-pro) when opus returns empty."""
    if args.mock or args.senior_provider == "none":
        return None
    primary = _make_provider(args.senior_provider, in_scope=in_scope,
                             mcp_config=mcp_config, allowed_tools=allowed_tools)
    return FallbackProvider(primary, provider, primary_model=args.senior_model,
                            fallback_model=MODEL_MID)


def _judgment_provider(senior_provider, provider):
    """Provider for the low-volume judgment phases (senior consult, report,
    validate): the opus-fallback wrapper when built, else the main provider.
    A named decision so a revert that drops opus routing is visible + tested."""
    return senior_provider or provider


def _strix_has_open_priority_target(apex) -> bool:
    """True iff some UNRESOLVED candidate/hypothesis on any subdomain has a
    PIVOT_PRIORITY_CLASSES class. vuln_class is coerced first: strix-ingested
    hypotheses store raw text ("CWE-89", a title), native entries are already
    canonical; coerce_vuln_class is idempotent so both match correctly."""
    for s in apex.state.get("subdomains", []):
        sd_state = apex.subdomain(s["host"]).state
        for item in (list(sd_state.get("candidates") or [])
                     + list(sd_state.get("hypotheses") or [])):
            canon = coerce_vuln_class(item.get("vuln_class"))
            if canon in PIVOT_PRIORITY_CLASSES:
                return True
            # Fail-open: coercion left a bare CWE id it doesn't map to a class.
            # Don't guess its class, but don't silently exclude it either.
            if re.match(r"^cwe-\d+$", canon):
                return True
    return False


def _strix_egress_or_skip(target):
    """Gate the strix_exploit auto-phase until the iptables egress seal lands:
    run ONLY against a loopback/eval target (no external host to leak the real
    IP to); a real target returns None -> the phase skips it. THIS is the safety
    guarantee and it is enforced.

    NOTE: the returned "direct" is currently INERT for strix — the container-agent
    path (arsenal/egress/wrapper.py plan_egress) routes HOST_EXEC and strix's own
    sandbox egress is set unconditionally by strix_bridge (Caido -> haproxy), so
    the egress value never reaches it. So strix on a loopback target still proxies
    localhost through haproxy and will likely hang -> be killed at STRIX_RUN_TIMEOUT
    (safe, but not productive). Making strix actually RUN on the eval target needs a
    bridge de-proxy carve-out for loopback (mirror the chrome de-proxy) — deferred to
    the strix-enablement follow-up alongside the iptables seal."""
    from amaterasu.arsenal.runner import _is_loopback_target
    return "direct" if _is_loopback_target(target) else None


def _build_runner_fn(run_tool_fn, *, scope_check, exec_fn, egress: str,
                     allow_bare: bool = False, auth: dict | None = None):
    """The `(tool, target, extra_args=()) -> ToolResult` callable the
    deterministic phases (recon/fingerprint) use. Threads the operator-chosen
    egress tier into every tool call — without it run_tool defaults to
    --egress off and refuses every in-scope target (bare-IP guard), so no
    external tool ever fires. Also threads the (optional) authenticated
    session into every tool call so deterministic phases can hunt as a
    logged-in user. extra_args is optional and backward compatible — every
    existing 2-arg call site (runner_fn(tool, target)) is unaffected; new
    dispatchers (nmap service-scan, gowitness jsonl/xml output paths,
    google-dork) pass it explicitly."""
    def runner_fn(tool, target, extra_args=()):
        return run_tool_fn(
            tool, target, scope_check=scope_check, exec_fn=exec_fn,
            egress=egress, allow_bare=allow_bare, auth=auth,
            extra_args=extra_args)
    return runner_fn


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="amaterasu.agent.orchestrator",
                                description="amaterasu impact-first hunt orchestrator.")
    p.add_argument("apex")
    p.add_argument("--scope", required=True, help="program dir / file with in-scope patterns")
    p.add_argument("--max-hunts", type=int, default=None,
                   help="hunt budget for the run. Unset = scale with live-host count "
                        "(floor MAX_HUNTS, cap HUNT_BUDGET_CAP). An explicit value is "
                        "honored verbatim.")
    p.add_argument("--model", default=None,
                   help="override: force one model on every phase. Unset = per-phase policy.")
    p.add_argument("--provider", default="hybrid",
                   choices=["deepseek", "claude-code", "hybrid", "ollama"],
                   help="LLM backend. Default 'hybrid' = 3-way tiering: the CHEAP tier "
                        "runs on local ollama (mechanical steps), bulk + judgment on "
                        "DeepSeek, and the senior/report/validate phases on Opus (via "
                        "--senior-provider). An absent or unstable local model degrades "
                        "to DeepSeek automatically (HybridProvider latches local off "
                        "after repeated failures). 'deepseek' = DeepSeek-only; "
                        "'claude-code' = legacy Claude path; 'ollama' = full-local.")
    p.add_argument("--senior-provider", default="claude-code",
                   choices=["none", "claude-code"],
                   help="Route the low-volume judgment phases (senior consult, report, "
                        "validate) to a distinct backend (Opus via claude-code), with "
                        "immediate DeepSeek fallback. Default-on: opus when claude -p is "
                        "available, else falls back. 'none' = stay on the default "
                        "provider's tiers (DeepSeek-only / headless runs).")
    p.add_argument("--senior-model", default="claude-opus-5-5",
                   help="model id for --senior-provider (default Opus 5.5).")
    p.add_argument("--verify", default="off", choices=["off", "on"],
                   help="Lever 2: adversarially re-test each candidate before validate "
                        "(advises only; the gate still owns promote). Default off.")
    p.add_argument("--thin-skills", default="off", choices=["off", "on"],
                   help="S2: for a class with an agent-card, inject the tight card + a "
                        "rag_search pointer instead of the fat skill body (thin context, "
                        "depth on demand). Default off until eval-validated.")
    p.add_argument("--phases", default=None,
                    help="comma list, e.g. recon,fingerprint,triage,hunt,validate,report")
    p.add_argument("--classes", default=None,
                    help="comma list of vuln-class slugs to FOCUS the hunt on, e.g. "
                         "'xss' or 'broken-access-control,injection'. Recon/fingerprint/"
                         "triage still run; only leads whose class family is in this set "
                         "are hunted (budget saved on the rest). Matched family-folded, so "
                         "a category name covers its members (broken-access-control -> idor/"
                         "auth-bypass). Empty/absent -> hunt every class (default).")
    p.add_argument("--burp", default="auto", choices=["auto", "require", "off"])
    p.add_argument("--allow-degraded", action="store_true",
                   help="start the run even when a tool the requested phases need "
                        "failed its health probe. The dead tools are disabled for "
                        "the whole run and the surface will be thinner — the gate "
                        "prints exactly what will be missing.")
    p.add_argument("--compact-hunt", action="store_true",
                   help="spend each hunt's turn budget as a chain of short laps with a "
                        "carry-forward summary instead of one long session — bounds the "
                        "per-hunt context blow-up (docs/bounded-hunt-context.md Part B). "
                        "Default off.")
    p.add_argument("--mock", action="store_true")
    p.add_argument("--unattended", action="store_true",
                   help="no operator present (CI/eval harness): auth_hunt never "
                        "holds the pause-gate waiting on a human to (re)log in — it "
                        "still emits human_needed + sets auth_untested, but doesn't "
                        "block.")
    p.add_argument("--source-dir", default=None,
                   help="local path to the target's source tree (grey-box). Read "
                        "deterministically for gated routes / dangerous sinks / "
                        "authz-gap routes, folded into the hunt worklist with "
                        "file:line evidence. Always-on when given; an INPUT only "
                        "(never agent-reachable). Ignored under --sandbox.")
    p.add_argument("--sandbox", action="store_true",
                   help="BLIND benchmark mode: refuse to read any target source "
                        "even if --source-dir is given (and skip the analog agents). "
                        "Used to measure the tool's honest black-box impact against a "
                        "target we own the source for (e.g. Juice Shop). Records "
                        "source_read=false provenance for the eval to assert.")
    p.add_argument("--out-dir", default=None,
                   help="parent dir for engagement state (default: targets/). "
                        "Nest under a program folder, e.g. --out-dir targets/snapchat "
                        "writes targets/snapchat/<apex>/.")
    p.add_argument("--tier", default="core", choices=["core", "internal", "all"],
                   help="which scope tier the fingerprint phase processes this run "
                        "(default: core — explicit/primary-target assets). Internal "
                        "infra (other wildcard-zone hosts) is skipped by default; "
                        "re-run with --tier internal (or all) to map the rest.")
    p.add_argument("--fingerprint-workers", type=int, default=8,
                   help="max concurrent hosts during the fingerprint phase (default: 8)")
    p.add_argument("--allow-wide-first-run", action="store_true",
                   help="permit --tier internal/all on a not-yet-fingerprinted program "
                        "(default: refuse — core first, widen later, to avoid a huge "
                        "first-pass token spend).")
    p.add_argument("--egress", default="proxy", choices=["proxy", "direct", "off"],
                   help="egress tier for the deterministic recon/fingerprint tools "
                        "(default: proxy = VPNGate rotation — bring the pool up first with "
                        "arsenal/docker/egress-up.sh; fail-closed if it's down, never a "
                        "bare-IP leak). direct=ProtonVPN (needs key + brings up the scan "
                        "container). off=BARE real IP (debug only; refuses real targets — "
                        "host has no VPN). Agent-dispatched tools pick their own tier from "
                        "skill guidance.")
    p.add_argument("--target-base", default=None,
                   help="Override the target base URL (scheme+port) for a single "
                        "known host, e.g. http://localhost:3000. Replaces the default "
                        "https://<host> in recon/fingerprint/hunt. For loopback/HTTP/"
                        "nonstandard-port targets (eval harness).")
    p.add_argument("--auth-transport", default="browser", choices=["browser", "raw"],
                   help="auth_hunt transport: browser=in-page fetch (beats Cloudflare, "
                        "default); raw=httpx (cheap, non-CF targets). --mock forces raw.")
    p.add_argument("--session", default=None,
                   help="name of a saved AuthContext (targets/<apex>/sessions/<name>.json) "
                        "to hunt authenticated; unset = unauthenticated.")
    p.add_argument("--no-seed-session", dest="no_seed_session", action="store_true",
                   help="skip auto-seeding an authenticated session from credentials.json "
                        "(Tier-1 HTTP login). Seeding is on by default when the vault has "
                        ">=2 users, a login descriptor, and sessions/ is empty.")
    p.add_argument("--login-descriptor", dest="login_descriptor", default=None,
                   help="JSON file overriding the credentials.json login descriptor for "
                        "the Tier-1 session seed.")
    p.add_argument("--crawl", action="store_true",
                   help="SP2 deep-crawl: drive the browser (egress-proxied, persistent "
                        "per-apex profile) to harvest the real authenticated endpoints and "
                        "seed the hunt surface with them. Needs a warmed/logged-in profile.")
    p.add_argument("--no-js-mine", dest="js_mine", action="store_false", default=True,
                   help="skip JS-bundle API-catalog mining. By default recon mines the "
                        "site's JS bundles for the endpoint templates the SPA compiles in "
                        "(money/PII-first) and seeds them into the hunt worklist "
                        "(recon/api_catalog.json). Needs the egress proxy up.")
    p.add_argument("--no-openapi-mine", dest="openapi_mine", action="store_false", default=True,
                   help="skip OpenAPI/Swagger spec mining. By default recon probes the "
                        "well-known spec paths (/swagger.json, /openapi.json, "
                        "/v2/api-docs, /v3/api-docs, /api-docs); when an in-scope spec is "
                        "exposed it parses the paths+methods+params and seeds them into "
                        "the hunt worklist (recon/openapi_catalog.json). Same egress gate "
                        "as JS mining.")
    p.add_argument("--no-nxdomain-probe", dest="nxdomain_probe", action="store_false",
                   default=True,
                   help="skip the NXDOMAIN internal-vhost recon probe. By default recon "
                        "takes in-scope hostnames that do NOT resolve in public DNS and "
                        "sends each as a Host: header to the apex's edge IP; a materially "
                        "+ repeatably different response from the edge default is a "
                        "reachable internal vhost, seeded into the hunt surface. Needs the "
                        "egress proxy up (reaches the edge IP over it).")
    p.add_argument("--no-wellknown-probe", dest="wellknown_probe", action="store_false",
                   default=True,
                   help="skip the well-known-route / redirect-param recon seeder. By "
                        "default recon probes a GENERIC list of well-known paths "
                        "(security.txt, robots.txt, exposed VCS/config/backup files) and "
                        "conventional redirect-style endpoints (param in a generic "
                        "redirect-param allowlist); each live in-scope hit is seeded as a "
                        "surface item (exposed file -> info-disclosure, redirect endpoint "
                        "-> open-redirect) so whole vuln classes aren't 'not-seen'. "
                        "Read-only GET, bounded, scope-gated. Same egress gate as JS "
                        "mining (loopback allowed).")
    p.add_argument("--browser-driver", choices=["agent-browser", "chrome-devtools"],
                   default="agent-browser",
                   help="browser driver (default agent-browser; chrome-devtools = fallback)")
    p.add_argument("--browser-provider",
                   choices=["chrome-cdp", "kernel", "browserless", "browserbase"],
                   default="chrome-cdp",
                   help="cloud browser provider (default chrome-cdp; cloud bypasses the "
                        "egress mesh, gated)")
    p.add_argument("--recon-strategist", action=argparse.BooleanOptionalAction,
                   default=True,
                   help="recon-strategist reasoning pass during triage (ON by default; "
                        "disable with --no-recon-strategist): a bounded MODEL_HEAVY call "
                        "per host decides which recon-checklist stages (subdomain/port/"
                        "content-discovery/param enum) to actually dispatch, grounded in "
                        "the recon-playbook skill.")
    p.add_argument("--param-discovery", default="on", choices=["on", "off"],
                   help="run arjun hidden-param discovery on param-less mined "
                        "endpoints by default and re-matrix discovered params into "
                        "injection leads (ON by default; --param-discovery off to "
                        "disable). Scope-gated + endpoint-bounded.")
    p.add_argument("--scanner-drive", default="on", choices=["on", "off"],
                   help="deterministically drive dalfox/xsstrike on a reflective "
                        "lead that reached surface but produced no candidate (ON "
                        "by default; --scanner-drive off to disable). Scope-gated, "
                        "budget-bounded, evidence-only (7-Q gate still promotes).")
    p.add_argument("--payload-forge", default="on", choices=["on", "off"],
                   help="forge encoded, oracle-carrying payload scenarios for "
                        "payload-dependent classes before each hunt (default on)")
    p.add_argument("--battery", default="on", choices=["on", "off"],
                   help="deterministic seed-only exploit battery pre-hunt: sends "
                        "ready attack scenarios, confirms via code oracles, briefs "
                        "the hunt (default on)")
    p.add_argument("--battery-refresh", default="off", choices=["on", "off"],
                   help="re-run the battery on a host that already has a brief "
                        "(e.g. a resume where the host's surface grew since its "
                        "last battery pass), instead of skipping it (default off, "
                        "matching the normal zero-cost resume)")
    p.add_argument("--content-discovery", default="off", choices=["on", "off"],
                   help="opt the request-corpus harvest's ffuf pass into active "
                        "wordlist content discovery against core-tier hosts (OFF "
                        "by default -- ffuf is a high-volume active brute; this "
                        "flag is the only way it ever fires, and even then its "
                        "volume is pacer-bounded, see config.FFUF_REQUEST_BUDGET_"
                        "PER_HOST/FFUF_DEST_HOST_CAP)")
    p.add_argument("--auth-hunt-compact", default="off", choices=["on", "off"],
                   help="lower per-item turn cap (AUTH_HUNT_MAX_TURNS) for "
                        "NON-impact-class authed items in the auth_hunt dispatch; "
                        "impact-class items (IMPACT_CLASSES) always keep the full "
                        "turn budget (default off = today's behavior unchanged)")
    return p


def enable_stall_dump() -> bool:
    """Arm SIGUSR1 to dump every thread's stack, so a wedged run can be diagnosed
    live (`kill -USR1 <pid>`) instead of killed blind.

    A hunt that parks with all threads in futex_wait produces no traceback, and
    py-spy needs ptrace privileges the operator often does not have — the stall is
    then unattributable and repeats. Returns False (never raises) if the platform
    has no SIGUSR1: a debug aid may never keep a hunt from starting."""
    import faulthandler
    import signal
    try:
        faulthandler.enable()
        # chain=False is load-bearing: SIGUSR1's default disposition TERMINATES the
        # process, so chaining prints the dump and then kills the run being diagnosed.
        faulthandler.register(signal.SIGUSR1, all_threads=True, chain=False)
        return True
    except Exception:
        return False


def _select_notifier(mock: bool, target_base: str | None):
    """Pick the desktop notifier backend for a run.

    Returns a NullNotifier (no `notify-send`) for a --mock run OR for any
    loopback --target-base (e.g. the Juice Shop eval on http://127.0.0.1:3005
    or http://localhost:3000): a test-environment loopback run must not spam the
    operator's desktop with alerts. A real external target still gets the live
    LinuxNotifier. Detection is generic — the shared `_is_loopback_target`
    helper, not any target-specific string — and null-safe (`target_base` may be
    None/absent, which `_is_loopback_target` treats as not-loopback)."""
    from amaterasu.agent.notify import LinuxNotifier, NullNotifier
    from amaterasu.arsenal.runner import _is_loopback_target
    if mock or _is_loopback_target(target_base):
        return NullNotifier()
    return LinuxNotifier()


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    enable_stall_dump()
    # Load repo-root .env into os.environ up front so the preflight (Burp jar/URL)
    # and egress checks below see BURP_MCP_PROXY_JAR / BURP_MCP_URL etc. — these run
    # before any provider is built, which is where .env was previously first loaded.
    from amaterasu.agent.config import load_env
    load_env()
    # Cloud-browser gate (fail-closed): a refused cloud provider or an accepted one
    # that bypasses the egress mesh must be loud, not silent. Runs before any
    # browser/crawl work so the operator sees it up front.
    from amaterasu.agent.agent_browser import resolve_browser_provider
    # NOTE: cloud-launch is not wired yet (deferred follow-up) — even an
    # authorized cloud provider still runs through local chrome-cdp below.
    _browser_provider, _browser_banner = resolve_browser_provider(args.browser_provider, os.environ)
    if _browser_provider != "chrome-cdp":
        print(f"NOTE: cloud provider '{_browser_provider}' authorized, but cloud-launch is not "
              "yet wired — using local chrome-cdp (egress = VPNGate/Proton pool, unchanged). "
              "Cloud stealth providers are a follow-up.")
    elif _browser_banner:
        print(_browser_banner)
    os.environ["AMATERASU_EGRESS"] = args.egress   # agent-dispatched tools inherit the run's tier
    # Stage 5 D9/F15: arsenal/replay's python MCP servers now spawn with
    # cwd = the repo root (McpBridge's cwd fix for agent/mcp/launch.py),
    # not this process' own cwd (the import root, one level up) -- so a
    # RELATIVE --scope path must be resolved to absolute HERE, before
    # export, or the scope gate inside those servers looks for it relative
    # to the wrong directory and fails closed.
    os.environ["AMATERASU_SCOPE_FILE"] = os.path.abspath(args.scope)  # arsenal-mcp fail-closes without this
    if args.target_base:
        os.environ["AMATERASU_TARGET_BASE"] = args.target_base

    in_scope = _read_scope(args.scope)
    out_scope = _read_out_scope(args.scope)
    context_text = _read_context(args.scope)
    roe_text = _read_roe(args.scope)
    phases = args.phases.split(",") if args.phases else None
    out_base = Path(args.out_dir) if args.out_dir else TARGETS_DIR
    # Resolve the apex dir up front (unconditionally) — recon seed-surface (crawl +
    # js-catalog) and session load all key off it, and the js-catalog branch now runs
    # for a loopback target even without --session/--crawl.
    apex_dir_resolved = out_base / resolve_apex_dir(args.apex, out_base)

    # Load the (optional) saved AuthContext up front — resolved against the
    # same apex dir the rest of main()/run() uses — so both the deterministic
    # runner_fn and the hunt-agent context (Task 4) get the same session.
    sess = None
    if args.session:
        from amaterasu.agent import session as session_mod
        sess = session_mod.load(apex_dir_resolved, args.session)
        if sess is None:
            raise SystemExit(
                f"--session {args.session!r}: no such session file under "
                f"targets/{args.apex}/sessions/")

    # Fail-closed first-run guard: refuse an explicit --tier internal/all on a
    # program that has not fingerprinted anything yet (core first, widen later —
    # avoids a huge first-pass token spend). Runs before any provider/container
    # setup so a refused run is cheap. --tier core and resumed runs are unaffected.
    if args.tier in ("internal", "all") and not args.allow_wide_first_run:
        apex_host = resolve_apex_dir(args.apex, out_base)
        if _is_first_run(out_base / apex_host):
            print(f"orchestrator: refusing --tier {args.tier} on a first run of "
                  f"{args.apex} (nothing fingerprinted yet). Run --tier core first, "
                  f"then widen — or pass --allow-wide-first-run to override.")
            return 2

    if args.mock:
        from amaterasu.agent.provider import FakeProvider
        provider, runner_fn, query_fn = FakeProvider([]), (lambda t, x: _Empty()), (lambda t: [])
        dead_tools = set()
    else:
        from amaterasu.agent.preflight import PreflightAbort, preflight
        from amaterasu.agent.provider import DEFAULT_ALLOWED
        from amaterasu.arsenal.runner import (container_required, ensure_container,
                                              exec_with_timeout, run_tool,
                                              scope_check_from_patterns)
        from amaterasu.rag.embed import Embedder
        from amaterasu.rag.query import query as rag_query
        from amaterasu.rag.store import Store

        # Bug #2: the runner execs tools via `docker exec <arsenal>`; bring the
        # container up first so a missing container is not silently empty output.
        if container_required(args.egress, args.target_base):
            if not ensure_container(args.egress):
                print("orchestrator: arsenal container is DOWN and could not be started. "
                      "Build/run it (see amaterasu/arsenal/docker/) then retry.")
                return 3
            # The container being UP says nothing about whether its tools can
            # produce output (nuclei without templates exits 0 with zero bytes).
            # Probe capability before spending a run on a blind pipeline.
            from amaterasu.agent.arsenal_health import (disabled_tools,
                                                        preflight_arsenal)
            from amaterasu.arsenal.registry import load_registry as _load_registry
            gate = preflight_arsenal(phases or PHASES, args.egress,
                                     allow_degraded=getattr(args, "allow_degraded", False))
            for ln in gate.lines:
                print(ln)
            # Spec-mandated disclosure (§3 accepted-risk): third-party-passive
            # tools (gau, subfinder's passive sources, ...) egress on the
            # operator's REAL IP no matter what --egress tier was asked for,
            # because their providers refuse the rotating VPNGate pool. Name
            # them once, every run, so the operator can't miss it.
            bare_warning = _bare_egress_warning(_load_registry())
            if bare_warning:
                print(bare_warning)
            if not gate.ok:
                return 4
            dead_tools = disabled_tools(gate)
            # `elog` (EventLog) is not constructed until run() builds the Apex
            # dir below; this gate runs before that, so record the probe result
            # with a standalone EventLog pointed at the same apex dir — run()'s
            # own EventLog(apex.dir) picks up the existing events.jsonl and
            # continues its sequence from there (see EventLog.__init__).
            from amaterasu.agent.telemetry import EventLog
            EventLog(apex_dir_resolved).subsystem(
                "arsenal_health", phases=",".join(phases or PHASES),
                probed=len(gate.report.verdicts), degraded=len(gate.report.degraded),
                blocked=",".join(v.tool for v in gate.blocked), gate_ok=gate.ok)
        else:
            print("orchestrator: loopback target with egress off — tools run on the "
                  "HOST (HOST_EXEC); arsenal container not required.")
            dead_tools = set()

        bundle = Path(__file__).parent / "mcp" / "amaterasu-mcp.json"
        # For a loopback target with egress off (the eval), the egress proxy fronts a
        # VPN exit node that cannot see the host's localhost:PORT, so a proxied chrome
        # nav hangs. Swap in a de-proxied bundle there; real targets keep the proxy
        # (IP-leak guard). See targeturl.materialize_chrome_bundle.
        from amaterasu.agent.targeturl import materialize_chrome_bundle
        apex_dir_resolved.mkdir(parents=True, exist_ok=True)
        bundle = materialize_chrome_bundle(bundle, apex_dir_resolved)
        burp_url = os.environ.get("BURP_MCP_URL", "http://localhost:9876")
        try:
            pf = preflight(burp_mode=args.burp, burp_url=burp_url,
                           interactive=sys.stdin.isatty())
        except PreflightAbort as exc:
            print(exc)
            return 2
        allowed = [t for t in DEFAULT_ALLOWED
                   if pf["burp"] == "on" or not t.startswith("mcp__burp")]
        provider = _make_provider(args.provider, in_scope=in_scope,
                                  mcp_config=bundle, allowed_tools=allowed)
        emb, store = Embedder(), Store()
        # Bug #3: recon must be able to enumerate a wildcard zone ("*.x.net") by
        # querying its apex ("x.net"). The strict hunt gate (scope_file) denies the
        # bare apex as a target, so give the recon runner an enum-only allowlist =
        # strict scope + each wildcard-zone apex. Discovered hosts are still filtered
        # by the strict gate in recon.discover(), so a zone apex never enters surface.
        enum_allow = list(in_scope) + [p[2:] for p in in_scope if p.startswith("*.")]
        enum_check = scope_check_from_patterns(enum_allow)
        _timeout_exec = exec_with_timeout(180)
        runner_fn = _build_runner_fn(run_tool, scope_check=enum_check,
                                     exec_fn=_timeout_exec, egress=args.egress,
                                     auth=sess)
        query_fn = lambda text: rag_query(text, embedder=emb, store=store)

    # Opus tiering: the senior consult + report + validate phases run on a distinct
    # backend (Opus via claude-code) with immediate DeepSeek fallback. Built from the
    # same inputs as the main provider; stays None under --mock and --senior-provider
    # none. The guard keeps bundle/allowed (defined only in the non-mock branch) from
    # being referenced when they don't exist.
    senior_provider = None
    if not args.mock and args.senior_provider != "none":
        senior_provider = _build_senior_provider(args, provider=provider, in_scope=in_scope,
                                                  mcp_config=bundle, allowed_tools=allowed)

    # S2 thin-skills: card-replaces-fat-inject is read via env by personas.build_context
    # (avoids threading a flag through run()->run_hunt->run_agent->build_context).
    if getattr(args, "thin_skills", "off") == "on":
        os.environ["AMATERASU_THIN_SKILLS"] = "1"

    # Lever 2: build the adversarial verify fn when --verify on (non-mock). A short
    # validate-tier dispatch that tries to DISPROVE the candidate; advises only.
    verify_fn = None
    if getattr(args, "verify", "off") == "on" and not args.mock:
        def _make_verify_fn(_prov, _scope):
            from amaterasu.agent.config import MODEL_MID, VALIDATE_MAX_TURNS

            def _vf(cand):
                body = ("Adversarially re-test this candidate finding. Actively try to "
                        "DISPROVE it with one benign in-scope check. Return ONLY JSON "
                        '{"real": true|false, "why": "<one line>"}.\n'
                        + json.dumps(cand, default=str)[:1500])
                r = run_agent("verifier", body, _scope, provider=_prov, model=MODEL_MID,
                              max_turns=VALIDATE_MAX_TURNS, vuln_class=cand.get("vuln_class"))
                return r["data"] if isinstance(r.get("data"), dict) else {"real": None, "why": ""}
            return _vf
        verify_fn = _make_verify_fn(provider, in_scope)

    eff_egress = "off" if args.mock else args.egress
    crawl_seed = None
    js_libs_seed: dict[str, str] = {}
    if getattr(args, "crawl", False) and not args.mock:
        crawl_seed = _crawl_seed_surface_bounded(
            args.apex, in_scope=in_scope, out_scope=out_scope,
            apex_dir=apex_dir_resolved, provider=provider, sess=sess,
            browser_driver=args.browser_driver)
    # Tier-1 authenticated session seed (agent/login.py): valid creds + empty sessions/
    # -> log in over HTTP and write AuthContexts so auth_hunt engages. Login only; scope
    # gate fail-closed; a failure is a loud session_seed_failed event, never an abort.
    if (not args.mock and not getattr(args, "no_seed_session", False)
            and _seed_egress_allowed(eff_egress)):
        from amaterasu.agent.telemetry import EventLog as _SeedEventLog
        _seed_elog = _SeedEventLog(apex_dir_resolved)
        _seeded = _maybe_seed_session(args, apex_dir_resolved, in_scope, out_scope,
                                      elog=_seed_elog)
        if _seeded:
            print(f"session seed: logged in {len(_seeded)} user(s) from credentials.json "
                  f"-> {', '.join(_seeded)}")
            _hdr_only = _header_only_sessions(apex_dir_resolved, _seeded)
            if _hdr_only:
                _transport = _resolve_auth_transport(args)
                _route = ("raw transport fallback for these identities (the browser "
                          "transport cannot route a cookieless session)"
                          if _transport == "browser"
                          else "raw transport (already selected)")
                print(f"session seed: header-only session(s) {', '.join(_hdr_only)} "
                      f"(no cookies; bearer/header auth) -> {_route}")
                _seed_elog.emit("session_header_only",
                                detail={"names": _hdr_only, "count": len(_hdr_only),
                                        "transport": _transport,
                                        "raw_fallback": True})
        elif _seeded == []:
            print("session seed: no session written (see session_seed_failed in events.jsonl); "
                  "auth_hunt will be skipped")
    # JS-bundle API-catalog mining (default-on): fetch the site's bundles, mine the
    # endpoint templates, seed them money/PII-first. Off with --no-js-mine or under
    # --mock. Skipped when egress is off (no bare-IP fetch) EXCEPT for a loopback
    # target-base (localhost:PORT) — that traffic never leaves the host, so it is
    # mined directly (the eval + any local target now get their full REST surface).
    from amaterasu.agent.targeturl import loopback_host_egress as _loopback
    if getattr(args, "js_mine", True) and not args.mock and (eff_egress != "off" or _loopback()):
        js_seed, js_libs_seed = _js_catalog_seed_surface(args.apex, apex_dir=apex_dir_resolved)
        if js_seed:
            crawl_seed = (crawl_seed or []) + js_seed
    # OpenAPI/Swagger spec mining (default-on, same egress gate as js-mine): when an
    # in-scope spec is exposed, parse it and seed its endpoints into the worklist.
    # Off with --no-openapi-mine or under --mock. Scope-gated + read-only.
    if getattr(args, "openapi_mine", True) and not args.mock and (eff_egress != "off" or _loopback()):
        oa_seed = _openapi_seed_surface(args.apex, apex_dir=apex_dir_resolved,
                                        in_scope=in_scope, out_scope=out_scope)
        if oa_seed:
            crawl_seed = (crawl_seed or []) + oa_seed
    # NXDOMAIN internal-vhost recon probe (default-on; the "Dennys" tip). Needs the
    # egress proxy (reaches the edge IP over it), so gated to egress on and skipped
    # under --mock. Off with --no-nxdomain-probe. Scope-gated + read-only.
    if getattr(args, "nxdomain_probe", True) and not args.mock and eff_egress != "off":
        nx_seed = _nxdomain_seed_surface(args.apex, apex_dir=apex_dir_resolved,
                                         in_scope=in_scope, out_scope=out_scope)
        if nx_seed:
            crawl_seed = (crawl_seed or []) + nx_seed
    # Well-known-route / redirect-param recon seeder (default-on, same egress gate
    # as js/openapi mining -- loopback allowed, since a local eval target also
    # serves /ftp, /.well-known, etc.). Off with --no-wellknown-probe or under
    # --mock. Scope-gated + read-only GET + bounded.
    if getattr(args, "wellknown_probe", True) and not args.mock and (eff_egress != "off" or _loopback()):
        wk_seed = _wellknown_seed_surface(args.apex, apex_dir=apex_dir_resolved,
                                          in_scope=in_scope, out_scope=out_scope)
        if wk_seed:
            crawl_seed = (crawl_seed or []) + wk_seed
    # Grey-box Capability A (always-on when --source-dir given; skipped by --sandbox).
    # Emits the source_read provenance event for the eval invariant either way.
    from amaterasu.agent.telemetry import EventLog as _EventLog
    _src_elog = _EventLog(apex_dir_resolved)
    source_seed = _source_seed_surface(
        getattr(args, "source_dir", None), args.apex,
        base_url=getattr(args, "target_base", None),
        sandbox=bool(getattr(args, "sandbox", False)), elog=_src_elog)
    if source_seed:
        crawl_seed = (crawl_seed or []) + source_seed
    try:
        # Loopback target == test environment (e.g. the eval on 127.0.0.1:PORT):
        # suppress desktop notifications so a local run doesn't spam the operator;
        # real external-target hunts still get the live notifier. See _select_notifier.
        notifier = _select_notifier(args.mock, getattr(args, "target_base", None))
        apex = run(args.apex, in_scope=in_scope, out_scope=out_scope, base=out_base, provider=provider,
                   notifier=notifier,
                   # --mock stays offline: no live probe / headless refresh of the session.
                   session_refresh_probe_fn=(lambda ctx: True) if args.mock else None,
                   runner_fn=runner_fn, query_fn=query_fn, max_hunts=args.max_hunts,
                   model=args.model, phases=phases, tier=args.tier,
                   class_focus=class_focus_mod.parse_focus(getattr(args, "classes", None)),
                   fingerprint_workers=args.fingerprint_workers,
                   egress=eff_egress, auth_transport=_resolve_auth_transport(args),
                   context_text=context_text, roe_text=roe_text,
                   compaction=args.compact_hunt or HUNT_COMPACTION,
                   seed_surface=crawl_seed, session=sess,
                   crawl_anon=bool(getattr(args, "crawl", False)) and not args.mock,
                   browser_driver=args.browser_driver,
                   memory_writer=NullMemoryWriter() if args.mock else None,
                   recon_strategist_enabled=bool(getattr(args, "recon_strategist", False)),
                   param_discovery_enabled=(getattr(args, "param_discovery", "on") == "on"),
                   scanner_drive_enabled=(getattr(args, "scanner_drive", "on") == "on"),
                   wellknown_probe=bool(getattr(args, "wellknown_probe", True)),
                   payload_forge=(args.payload_forge == "on"),
                   battery=(getattr(args, "battery", "on") == "on"),
                   battery_refresh=(getattr(args, "battery_refresh", "off") == "on"),
                   content_discovery=(getattr(args, "content_discovery", "off") == "on"),
                   auth_hunt_compact=(getattr(args, "auth_hunt_compact", "off") == "on"),
                   sandbox=bool(getattr(args, "sandbox", False)),
                   mock=bool(getattr(args, "mock", False)),
                   unattended=bool(getattr(args, "unattended", False)),
                   dead_tools=dead_tools,
                   senior_provider=senior_provider, senior_model=args.senior_model,
                   verify_fn=verify_fn)
        if js_libs_seed:
            sd = apex.subdomain(args.apex)
            fp = sd.state.get("fingerprint") or {}
            _merge_js_libs(fp, js_libs_seed)
            sd.set_fingerprint(fp)
        if apex.state.get("auth_untested"):
            print("⚠ auth_hunt SKIPPED (no live session): the AUTHENTICATED surface "
                  "(IDOR / privesc / saved-objects / authed XSS) was NOT tested — a "
                  "0-finding / 'clean' result here covers ONLY the anonymous surface. "
                  "Seed a session (--session / CDP capture of a logged-in user) and "
                  "re-run so auth_hunt engages.")
        print(f"phase={apex.state['phase']} confirmed={len(apex.state['confirmed'])} "
              f"-> {apex.dir}")
        notice = _pending_internal_notice(apex)
        if notice:
            print(notice)
        print(f"STATUS: {json.dumps(compute_status(apex))}")
        return 0
    finally:
        _close = getattr(provider, "close", None)
        if callable(_close):
            _close()


class _Empty:
    stdout = ""


def _pending_internal_notice(apex: Apex) -> str:
    """Return a notice string if internal-tier hosts remain unfingerprinted, else ''."""
    pending = sum(1 for s in apex.state["subdomains"]
                  if s.get("tier") == "internal"
                  and not apex.subdomain(s["host"]).state.get("fingerprint"))
    if not pending:
        return ""
    plural = "s" if pending != 1 else ""
    return (f"{pending} internal-tier host{plural} not yet mapped. "
            f"Re-run with --tier internal (or --tier all) to finish the sweep.")


def compute_status(apex: Apex) -> dict:
    """Structured end-of-run snapshot for the interactive flow to act on.

    Reports facts only — no decision. core_done + cap_gaps + internal_pending
    are the three signals the interactive consumer uses to ask the user
    "triage the rest, or dig deeper into core hosts?"."""
    subs = apex.state["subdomains"]
    # Language variants are grouped under a canonical and never independently
    # fingerprinted/hunted, so they don't count as core work (else core_done
    # could never close and core_hosts would report the app N times over).
    core_hosts = {s["host"] for s in subs
                  if s.get("tier", "core") == "core" and not s.get("variant_of")}
    fingerprinted_core = [h for h in core_hosts
                           if apex.subdomain(h).state.get("fingerprint")]
    core_done = bool(core_hosts) and len(fingerprinted_core) == len(core_hosts)

    cap_gaps = []
    for h in fingerprinted_core:
        sd = apex.subdomain(h).state
        susp = sorted(sd.get("suspected", []),
                       key=lambda s: s.get("confidence", 0), reverse=True)
        tested = sd.get("tested", [])
        missed = [s for s in susp[SPECIALIZED_PER_HOST:]
                  if not any(s["vuln_class"] in t for t in tested)]
        if missed:
            cap_gaps.append({"host": h, "missed": missed})

    internal_pending = sum(
        1 for s in subs if s.get("tier") == "internal"
        and not apex.subdomain(s["host"]).state.get("fingerprint"))

    # Count only candidates the validate gate has NOT yet run on. A candidate is
    # tagged `_validated` by _validate_candidate (inline hunt-loop OR the validate
    # drain), whether it promoted or not — so a fully-drained host reaches 0 and a
    # promoted candidate (also _validated) is not double-counted against confirmed.
    unvalidated = sum(
        1 for h in core_hosts
        for c in apex.subdomain(h).state.get("candidates", [])
        if not (isinstance(c, dict) and c.get("_validated")))

    return {
        "core_done": core_done,
        "core_hosts": len(core_hosts),
        "cap_gaps": cap_gaps,
        "internal_pending": internal_pending,
        "unvalidated_candidates": max(unvalidated, 0),
        # True when auth_hunt ran but found no live session: a 0-finding result
        # covers ONLY the anonymous surface — the authenticated surface is UNTESTED.
        "auth_untested": bool(apex.state.get("auth_untested")),
    }


def find_last_active_apex(base: Path = TARGETS_DIR) -> str | None:
    """Most recently touched apex dir under `base` that still has pending
    work per compute_status. None if every apex is done (or none exist) —
    the interactive caller should then ask which apex to start/resume.

    Apex/program granularity only — picking which host within an apex to
    resume is already handled inside a single run() by tested[]/suspected
    ordering, so no separate host-level cursor is needed here."""
    candidates = []
    for state_file in base.glob("*/state.json"):
        apex = Apex(state_file.parent)
        status = compute_status(apex)
        is_done = (status["core_done"] and not status["cap_gaps"]
                   and status["internal_pending"] == 0
                   and status["unvalidated_candidates"] == 0)
        if not is_done:
            candidates.append((state_file.stat().st_mtime, state_file.parent.name))
    if not candidates:
        return None
    candidates.sort(reverse=True)
    return candidates[0][1]


_HOST_PATTERN_RE = re.compile(r"^\*?\.?([A-Za-z0-9-]+\.)+[A-Za-z0-9-]+$")


def _is_scope_pattern(line: str) -> bool:
    """True iff `line` looks like a host/wildcard scope pattern (optional leading
    '!' deny + optional '*.' wildcard, dotted labels, no whitespace) OR a loopback
    literal (`localhost` / `*.localhost`), so a single local target (e.g. the eval
    harness) can be scoped. Rejects policy prose so a raw program.txt of H1 policy
    text can't seed junk hosts (which previously crashed recon with 'File name too
    long')."""
    core = (line[1:] if line.startswith("!") else line).strip().lower()
    if core == "localhost" or core.endswith(".localhost"):
        return True
    return bool(_HOST_PATTERN_RE.match(core))


def _scope_lines(scope) -> list[str]:
    p = Path(scope)
    if p.is_dir():
        p = p / "program.txt"
    if not p.exists():
        return []
    return [ln.strip() for ln in p.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.startswith("#") and _is_scope_pattern(ln.strip())]


def apply_directive_to_suspected(suspected, vuln_class, hint):
    """Return a new suspected list with `vuln_class` promoted to the front at
    confidence 1.0. If the class is already present (e.g. a cap_gap class past the
    per-host slice) it is MOVED to the front rather than duplicated; if new it is
    inserted. This is what lets a directive pull a capped class into the top-N
    hunt slice."""
    rest = [s for s in (suspected or []) if s.get("vuln_class") != vuln_class]
    return [{"vuln_class": vuln_class, "confidence": 1.0,
             "source": "directive", "hint": hint}] + rest


def _egress_probe_runner(send_fn):
    """A session-probe runner routed through the leak-guarded egress send_fn (NOT the
    bare host network — the host has no VPN). If egress leaks, build_send_fn's send_fn
    refuses -> status 0 -> the context reads as not-live (fail-closed)."""
    def run(url, header_args):
        headers = {}
        for h in header_args or []:
            k, _, v = h.partition(": ")
            if k:
                headers[k] = v
        resp = send_fn("GET", url, headers, None) or {}
        return resp.get("status", 0) or 0, str(resp.get("body", "") or "")
    return run


def _header_only_sessions(apex_dir, ctx_names) -> list[str]:
    """Names of saved AuthContexts that carry auth HEADERS but no cookies (bearer-token
    logins). The browser transport cannot route these by cookie; they need the raw
    transport (per-identity fallback in build_auth_send_fn)."""
    out = []
    for name in ctx_names or []:
        try:
            ctx = session_mod.load(apex_dir, name) or {}
        except Exception:
            continue
        if not any((ctx.get("cookies") or {}).values()) and any(
                (ctx.get("headers") or {}).values()):
            out.append(name)
    return out


def build_auth_send_fn(apex_dir, ctx_names, factory, *, warm=True,
                       navigate_fn=None, eval_fn=None, raw_send_fn=None):
    """Inject each identity's AuthContext cookies into its per-context Chrome jar (via
    CDP Storage.setCookies), then return a cookie-routed send_fn that drives raw CDP
    (Page.navigate + Runtime.evaluate the in-page fetch) against that context's debug
    PORT. Cookie injection is what makes the probe/sweep read authenticated: the
    per-context Chrome profile starts anonymous, so without it the probe hits the authed
    endpoint logged-out (403) and the identity reads not-live. The send_fn navigates the
    request origin itself (lazily, on first fetch), so no warm navigation is needed here.
    Fail-open per context. navigate_fn/eval_fn are forwarded to make_browser_send_fn as
    injectable seams for tests."""
    ports_by_cookie = {}
    colliding_keys = set()
    header_identities: list[dict] = []
    for name in ctx_names or []:
        try:
            ctx = session_mod.load(apex_dir, name)
            if not ctx:
                continue
            key = browser_transport_mod.identity_cookie_value(ctx)
            if not key:
                # Header-only identity: no cookie to route by, so it needs no browser
                # context. Fall back to the raw transport for its requests (matched by
                # header below), never drop it.
                if ctx.get("headers"):
                    header_identities.append(dict(ctx.get("headers") or {}))
                continue
            be = factory.backend(name)
            if warm:
                apex = (ctx.get("origin_apex") or "").strip().lower()
                if apex:
                    be.set_cookies(ctx.get("cookies") or {}, "." + apex)
            if key in ports_by_cookie or key in colliding_keys:
                # Two identities routing on the same key is ambiguous: sending a
                # request as either would silently execute as the WRONG identity.
                # Refuse both rather than let the later one win.
                colliding_keys.add(key)
                ports_by_cookie.pop(key, None)
                print(f"build_auth_send_fn: routing-key collision on {key!r} "
                      f"({name!r} and a prior context both key to it); both refused")
                continue
            ports_by_cookie[key] = be.port
        except Exception as exc:
            print(f"build_auth_send_fn: context {name!r} failed ({exc!r}); skipped")
    browser_send = browser_transport_mod.make_browser_send_fn(
        ports_by_cookie, navigate_fn=navigate_fn, eval_fn=eval_fn)
    if not header_identities:
        return browser_send
    if raw_send_fn is None:
        raw_send_fn = replay_mod.build_send_fn()
    return browser_transport_mod.make_routed_send_fn(
        browser_send, raw_send_fn, header_identities)


def _auth_live_contexts(apex_dir, ctx_names, *, send_fn=None):  # pragma: no cover - thin live wrapper
    """Live AuthContext names via SP1 session doctor over the egress-proxied
    transport (the host has no VPN; egress is the only IP cover)."""
    runner = _egress_probe_runner(send_fn or replay_mod.build_send_fn())
    return auth_hunt_mod.live_auth_contexts(
        apex_dir, ctx_names, probe_fn=lambda ctx: session_mod.session_probe(ctx, runner))


def _auth_hunt_body(item, live_ctxs, *, briefing: str = "") -> str:
    """The authed hunt prompt: the object-scoped lead + the identities available,
    plus the retrieval-first pull directive (parity with _hunt_body) and the
    Strategist briefing when one exists."""
    pull_line = (
        "# PULL before you craft a payload — ASK memory + knowledge base first.\n"
        "- mcp__memory__recall(\"<param/host/class + identity you're testing>\") — "
        "already probed this object cross-account? what died here?\n"
        "- mcp__rag__rag_search(\"<tech + idor/bac + context>\") — which patterns "
        "apply? build the check FROM the hit.\n")
    return (
        (briefing + "\n" if briefing else "") +
        f"AUTHENTICATED lead on {item.get('host','')}: {item.get('vuln_class','')} "
        f"at {item.get('url','')} (param {item.get('param','')!r}, "
        f"case {item.get('case','')}). Logged-in identities: {live_ctxs}. Use the "
        f"replay / replay_race MCP tools (and chrome-devtools navigation) to test "
        f"cross-account access and, where state-changing, a race. "
        + pull_line +
        f"Report what you OBSERVED as JSON candidates; a single replay is a lead, "
        f"not a confirmation.")


def _authed_key(item) -> str:
    return "|".join([item.get("url", ""), item.get("param", ""),
                     item.get("vuln_class", ""), "authed"])


def _record_auth_candidates(sd, host, item, hres, gate, elog, *,
                            agent_id: str | None = None, parent: str | None = None):
    """Gate the authed agent's JSON candidates through the evidence gate and persist
    survivors — same discipline as the unauth hunt loop (evidence.gate -> add_candidate)."""
    data = hres.get("data")
    cands = data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])
    for cand in cands:
        if not isinstance(cand, dict):
            continue
        cand["vuln_class"] = normalize_vuln_class(cand.get("vuln_class") or "")
        vc = cand["vuln_class"]
        pc = _proof_check if vc in PROOF_REQUIRED else None
        g = evidence_mod.gate(cand, gate.allows, proof_check=pc)
        elog.emit("evidence", host=host, phase="auth_hunt", agent_id=agent_id, parent=parent,
                  detail={"verdict": g["verdict"], "source": g["evidence_source"],
                          "reason": g["reason"], "vuln_class": cand.get("vuln_class"),
                          "auth_level": "authed"})
        if g["verdict"] == "hypothesis":
            sd.add_hypothesis(cand, g)
            continue
        cand["evidence_source"] = g["evidence_source"]
        sd.add_candidate(cand)


def _fingerprint_endpoint_surface(fp: dict, host: str) -> list[dict]:
    """Turn a host's fingerprint.js.endpoints (katana/ffuf/gau in-scope URLs) into
    ranked, class-tagged hunt surface through the shared matrix — the third surface
    source. Deduped against crawl/js-catalog by the Worklist key at add_surface."""
    out: list[dict] = []
    host_tech = fp.get("server")
    for u in (fp.get("js", {}) or {}).get("endpoints", []) or []:
        try:
            ep = url_to_endpoint(u)
            for cls, param, tier, rank in endpoint_vuln_classes(ep, host_tech=host_tech):
                out.append({"url": u, "host": host, "param": param,
                            "vuln_class": cls, "impact_tier": tier, "rank_boost": rank,
                            "method": "GET", "resource": ep.get("path", ""),
                            "case": "recon-endpoint", "source": "fingerprint"})
        except Exception:
            continue   # fail-open per endpoint
    return out


_CRED_ENDPOINT_HINT = ("api", "endpoint", "base", "url", "uri", "host", "graphql")


def _credential_surface(secrets: list, host: str) -> list[dict]:
    """A secret that is itself an endpoint URL (an internal API base) seeds ONE
    generic surface lead so the hunter probes it. Accepts the fingerprint
    producer's rendered `str` lines (see agent/fingerprint.py::_leaklens_secrets)
    and the crawl producer's `{rule,url,...}` dicts. Emits only when the value
    has an http(s) URL AND the rule name hints an endpoint (so it never sprays a
    lead per secret)."""
    import re as _re
    out: list[dict] = []
    for s in secrets or []:
        if isinstance(s, str):
            blob = s
            rule = s.split(":", 1)[0].lower()
        elif isinstance(s, dict):
            rule = str(s.get("rule", "")).lower()
            blob = str(s.get("value", "") or s.get("match", "") or s.get("url", ""))
        else:
            continue
        m = _re.search(r"https?://[^\s\"']+", blob)
        if m and any(h in rule for h in _CRED_ENDPOINT_HINT):
            out.append({"url": m.group(0), "host": host, "param": "",
                        "vuln_class": "generic", "impact_tier": 2, "rank_boost": 1,
                        "method": "GET", "resource": "", "case": "recon-endpoint",
                        "source": "fingerprint-secret"})
    return out


def _merge_js_libs(fp: dict, js_libs: dict) -> None:
    """Merge bundle-SCA library/version matches (`js_api_miner.mine_library_versions`,
    aggregated via `mine_bundles`) into `fp["server"]["versions"]["js_libs"]` in
    place. Additive only — never touches an existing `versions` entry from
    nmap/wappalyzer, and never overwrites a library already recorded there."""
    if not js_libs:
        return
    versions = fp.setdefault("server", {}).setdefault("versions", {})
    existing = versions.setdefault("js_libs", {})
    for name, version in js_libs.items():
        existing.setdefault(name, version)


def _sourcemap_surface(maps, host, *, base_url, fetch_fn) -> tuple[list[dict], dict[str, str]]:
    """Mine in-scope `.map` bodies with the js miner (a source map inlines the
    un-minified source, whose call-sites `mine_endpoints` parses) -> ranked surface
    via the matrix, plus any bundle-SCA library/version matches in the same bodies
    (`mine_library_versions`, via `mine_bundles`'s `js_libs`). Fail-open per map.
    Surface is deduped against the bundle catalog downstream."""
    from amaterasu.agent import js_api_miner as jm
    out: list[dict] = []
    libs: dict[str, str] = {}
    for mp in maps or []:
        try:
            res = jm.mine_bundles([mp], body_fn=fetch_fn)
            for it in jm.catalog_to_surface(res.get("catalog", []), host, base_url=base_url):
                it["case"] = "recon-endpoint"
                it["source"] = "sourcemap"
                out.append(it)
            for name, version in (res.get("js_libs") or {}).items():
                libs.setdefault(name, version)
        except Exception:
            continue
    return out, libs


def _crawl_seed_surface(apex: str, *, in_scope: list[str], out_scope: list[str] | None,
                        apex_dir: Path, provider, sess,
                        browser_driver: str = "agent-browser") -> list[dict] | None:
    """SP2 --crawl: drive the browser to harvest the authenticated endpoints and
    convert them into ranked hunt surface items (seed_surface). Fail-open — any
    browser/crawl error returns None so the hunt still runs on the fingerprint
    surface. The flow-walk (LLM click) is enabled only when authenticated."""
    import json as _json
    from amaterasu.agent import crawl as crawl_mod
    from amaterasu.agent.scope_gate import ScopeGate
    gate = ScopeGate(in_scope, out_scope or [])
    try:
        result = crawl_mod.crawl_live(
            apex, apex=apex, apex_dir=apex_dir, in_patterns=in_scope,
            in_scope_fn=gate.allows, session=sess, provider=provider, flow=bool(sess),
            sweep_secrets=True, driver=browser_driver)
    except Exception as exc:
        print(f"--crawl: browser crawl failed ({exc!r}); hunting the fingerprint surface only")
        return None
    seed = crawl_mod.endpoints_to_surface(result.get("endpoints", []), apex)
    secrets = result.get("secrets") or []
    # Persist the live-crawl's own harvested route list (crawl_mod.crawl_live
    # returns {host, endpoints, routes, bundles, secrets}) so the xss_surface
    # lane's DOM-route enumerator has a real, non-empty route source instead
    # of relying solely on bundle-text-derived routes (see
    # `_run_xss_surface_lane`, which reads this file back per-host).
    try:
        routes = result.get("routes") or []
        if routes:
            (Path(apex_dir) / "crawl-routes.json").write_text(
                _json.dumps(routes, indent=2), encoding="utf-8")
    except Exception:
        pass
    if secrets:
        # The 403-bundle -> leaklens sweep: browser-captured JS on a bot-blocked
        # host, swept for secrets. Persist for the report (gitignored under targets/).
        try:
            (Path(apex_dir) / "crawl-secrets.json").write_text(
                _json.dumps(secrets, indent=2), encoding="utf-8")
        except Exception:
            pass
    print(f"--crawl: harvested {len(result.get('endpoints', []))} endpoints, "
          f"{len(seed)} surface items, {len(secrets)} bundle secrets from {apex}")
    return seed or None


def _crawl_seed_surface_bounded(apex: str, *, in_scope: list[str], out_scope: list[str] | None,
                                apex_dir: Path, provider, sess,
                                browser_driver: str = "agent-browser",
                                timeout: float | None = None,
                                fn=None) -> list[dict] | None:
    """Hard outer wall-clock bound around _crawl_seed_surface (2026-10-18 audit):
    its own try/except only catches a RAISED error, but a hung browser launch/CDP
    attach (observed: a futex wait at 0% CPU, no exception) blocks BEFORE any
    phase/watchdog exists to catch it — a confirmed full-run hang, not a
    hypothetical one, since this runs in main() ahead of the phase machine.
    Same fail-open contract on timeout as the except branch inside
    _crawl_seed_surface: returns None so the hunt proceeds on the fingerprint
    surface only. The worker thread is abandoned on timeout (no wait on
    shutdown) rather than joined, so a genuinely stuck call can still delay
    process exit (a ThreadPoolExecutor worker is not killable from outside in
    Python) — the same accepted limitation replay.py's burst() executor already
    lives with — but it no longer blocks the ORCHESTRATOR'S OWN progress."""
    from amaterasu.agent.config import CRAWL_TIMEOUT_S
    fn = fn or _crawl_seed_surface
    budget = timeout if timeout is not None else CRAWL_TIMEOUT_S * 2
    ex = ThreadPoolExecutor(max_workers=1)
    try:
        fut = ex.submit(fn, apex, in_scope=in_scope, out_scope=out_scope,
                        apex_dir=apex_dir, provider=provider, sess=sess,
                        browser_driver=browser_driver)
        try:
            return fut.result(timeout=budget)
        except FuturesTimeoutError:
            print(f"--crawl: browser crawl exceeded {budget}s wall-clock "
                  "(hung launch/attach); hunting the fingerprint surface only")
            return None
    finally:
        ex.shutdown(wait=False, cancel_futures=True)


def _js_catalog_seed_surface(apex_host, *, apex_dir, fetch_fn=None,
                             base_url=None) -> tuple[list[dict] | None, dict[str, str]]:
    """Recon surface-expansion: mine the API catalog straight from the site's JS
    bundles — the endpoint templates the SPA compiles in but may never call while
    we watch — and seed them into the hunt worklist, ranked money/PII-first. Also
    returns any bundle-SCA library/version matches found in the same bundles
    (`js_api_miner.mine_library_versions`, aggregated via `mine_bundles`'s
    `js_libs`) for the caller to merge into the host's fingerprint. Fetches the
    page + bundles over the egress proxy (host has NO VPN). Writes
    recon/api_catalog.json for the report + later runs. Fail-open: any fetch/parse
    error returns (None, {}) so the hunt still runs on the fingerprint surface."""
    import json as _json
    from amaterasu.agent import js_api_miner as jm
    from amaterasu.agent.targeturl import loopback_host_egress, target_url
    # Honor --target-base (AMATERASU_TARGET_BASE): mine the REAL base URL, so an
    # HTTP / loopback / nonstandard-port target (e.g. the eval's localhost:3000) is
    # mined instead of a hardwired https://<host>. A loopback target is fetched
    # DIRECTLY (the egress proxy/container can't see the host's localhost:PORT).
    base = (base_url or target_url(apex_host)).rstrip("/")
    if fetch_fn is not None:
        fetch = fetch_fn
    else:
        fetch = jm._direct_get if loopback_host_egress(base) else jm._proxy_get
    try:
        html = fetch(base + "/")
        res = jm.mine_site(html, base, body_fn=fetch)
    except Exception as exc:
        print(f"js-catalog: mining {apex_host} failed ({exc!r}); fingerprint surface only")
        return None, {}
    try:
        recon_dir = Path(apex_dir) / "recon"
        recon_dir.mkdir(parents=True, exist_ok=True)
        (recon_dir / "api_catalog.json").write_text(_json.dumps(res, indent=1), encoding="utf-8")
    except Exception:
        pass
    surface = jm.catalog_to_surface(res.get("catalog", []), apex_host, base_url=base)
    print(f"js-catalog: mined {res.get('scanned', 0)} bundles -> "
          f"{len(res.get('catalog', []))} endpoints, {len(surface)} surface items, "
          f"api hosts: {', '.join(res.get('hosts', [])) or '(none)'}")
    return surface or None, (res.get("js_libs") or {})


def _openapi_seed_surface(apex_host, *, apex_dir, in_scope, out_scope=None,
                          fetch_fn=None, base_url=None) -> list[dict] | None:
    """Recon surface-expansion: when an in-scope Swagger/OpenAPI spec is exposed
    (`/swagger.json`, `/openapi.json`, `/v2/api-docs`, `/v3/api-docs`,
    `/api-docs`), PARSE it and seed its endpoints (paths + methods + params)
    into the hunt worklist — ranked money/PII-first, the same way JS-bundle
    mining does. The battery's `api-docs.yaml` only DETECTS the spec; this
    consumes it.

    Scope-gated + read-only: every candidate spec URL is checked against the
    fail-closed `ScopeGate` before a single GET; a loopback target is fetched
    directly (the egress proxy can't see localhost:PORT), everything else over
    the egress proxy (host has NO VPN). Writes recon/openapi_catalog.json for
    the report + later runs. Fail-open: any fetch/parse error returns None so
    the hunt still runs on the fingerprint surface."""
    import json as _json
    from amaterasu.agent import openapi_miner as om
    from amaterasu.agent.scope_gate import ScopeGate
    from amaterasu.agent.targeturl import loopback_host_egress, target_url
    base = (base_url or target_url(apex_host)).rstrip("/")
    if fetch_fn is not None:
        fetch = fetch_fn
    else:
        fetch = om._direct_get if loopback_host_egress(base) else om._proxy_get
    gate = ScopeGate(in_scope, out_scope or [])
    try:
        res = om.mine_host(base, body_fn=fetch, allow_fn=gate.allows)
    except Exception as exc:
        print(f"openapi-spec: mining {apex_host} failed ({exc!r}); fingerprint surface only")
        return None
    catalog = res.get("catalog") or []
    if not catalog:
        return None
    try:
        recon_dir = Path(apex_dir) / "recon"
        recon_dir.mkdir(parents=True, exist_ok=True)
        (recon_dir / "openapi_catalog.json").write_text(
            _json.dumps(res, indent=1), encoding="utf-8")
    except Exception:
        pass
    surface = om.catalog_to_surface(catalog, apex_host, base_url=base)
    print(f"openapi-spec: parsed {res.get('spec_url')} -> "
          f"{len(catalog)} endpoints, {len(surface)} surface items")
    return surface or None


def _edge_ip(apex_host: str) -> str | None:  # pragma: no cover - network seam
    """First A record of the apex — the edge IP the NXDOMAIN vhost probe sends its
    Host: headers to. None when the apex itself does not resolve."""
    import socket
    try:
        infos = socket.getaddrinfo(apex_host, None)
    except Exception:
        return None
    for fam, *_rest, sockaddr in infos:
        ip = sockaddr[0]
        if ip:
            return ip
    return None


def _nxdomain_seed_surface(apex_host, *, apex_dir, in_scope, out_scope=None,
                           edge_ip_fn=None, http_fn=None, resolver_fn=None,
                           edge_ip=None) -> list[dict] | None:
    """Recon surface-expansion (the "Dennys" tip): in-scope hostnames that do NOT
    resolve in public DNS can still be live INTERNAL vhosts served behind the
    apex's edge IP. Resolve the apex's edge IP, then probe each in-scope NXDOMAIN
    hostname as a `Host:` header against it; a materially + repeatably different
    response from the edge default is a reachable internal vhost, seeded into the
    hunt worklist (same shape the js/openapi miners emit, tagged
    `source=nxdomain-probe`). Scope-gated + fail-closed end to end (no `allow_fn`
    -> nothing probed). Read-only. Fail-open: no edge IP / no candidate / any
    error -> None so the hunt still runs on the fingerprint surface."""
    from amaterasu.agent import nxdomain_probe as nx
    from amaterasu.agent.scope_gate import ScopeGate
    eip = edge_ip or (edge_ip_fn or _edge_ip)(apex_host)
    if not eip:
        return None
    gate = ScopeGate(in_scope, out_scope or [])
    try:
        surface = nx.seed_surface(
            in_scope, eip,
            http_fn=http_fn or nx.edge_get,
            allow_fn=gate.allows,
            resolver_fn=resolver_fn or nx.default_resolves,
            apex=apex_host)
    except Exception as exc:
        print(f"nxdomain-probe: probing {apex_host} failed ({exc!r}); fingerprint surface only")
        return None
    if surface:
        try:
            recon_dir = Path(apex_dir) / "recon"
            recon_dir.mkdir(parents=True, exist_ok=True)
            import json as _json
            (recon_dir / "nxdomain_vhosts.json").write_text(
                _json.dumps({"edge_ip": eip, "surface": surface}, indent=1),
                encoding="utf-8")
        except Exception:
            pass
    print(f"nxdomain-probe: edge {eip} -> {len(surface or [])} internal-vhost surface item(s)")
    return surface or None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect handler that NEVER follows a 3xx. Returning None from
    `redirect_request` makes urllib return the 3xx response as its own status
    instead of chasing the `Location`. That is a hard ROE guard for the
    well-known seeder: the `Location` of a redirect is never fetched (so it can
    never scope-escape to an out-of-scope host, since the seeder only scope-gates
    the URLs it constructs itself, never a server-chosen Location), and a
    `/.env` that 302s to `/login` reads as a 3xx (not an exposed file), never a
    bogus 'live' 200."""

    def redirect_request(self, *args, **kwargs):  # noqa: D401 - urllib contract
        return None


def _wellknown_opener(url: str):
    """Build the urllib opener the well-known GET uses: a NO-FOLLOW redirect
    handler (scope-escape + false-liveness guard, fix #1) plus a ProxyHandler.
    Loopback goes direct (the egress proxy can't see localhost:PORT); everything
    else over the egress proxy (host has NO VPN)."""
    from amaterasu.agent.js_api_miner import _PROXY
    from amaterasu.agent.targeturl import loopback_host_egress
    proxies = {} if loopback_host_egress(url) else {"http": _PROXY, "https": _PROXY}
    return urllib.request.build_opener(
        _NoRedirect(), urllib.request.ProxyHandler(proxies))


def _wellknown_http_get(url: str, timeout: int = 20):  # pragma: no cover - network seam
    """Read-only GET for the well-known seeder -> {"status","body","content_type"}.
    The opener NEVER follows a redirect (see `_wellknown_opener`/`_NoRedirect`),
    so a 3xx comes back as its own status and its Location is never fetched.
    Never raises a non-HTTP status: a 4xx/5xx comes back as its status so the
    seeder can judge liveness + content-sanity."""
    import urllib.error
    from amaterasu.agent.js_api_miner import _UA
    opener = _wellknown_opener(url)
    req = urllib.request.Request(url, headers=_UA, method="GET")
    try:
        resp = opener.open(req, timeout=timeout)
        body = resp.read(65536).decode("utf-8", "replace")
        ctype = resp.headers.get("Content-Type", "") if resp.headers else ""
        return {"status": resp.status, "body": body, "content_type": ctype}
    except urllib.error.HTTPError as exc:
        ctype = exc.headers.get("Content-Type", "") if getattr(exc, "headers", None) else ""
        # A 3xx comes back here as a non-raising response via _NoRedirect; an
        # HTTPError covers 4xx/5xx (and a 3xx only if the handler chain ever
        # changed). Preserve its status + content-type for liveness judging.
        body = ""
        try:
            body = (exc.read(65536) or b"").decode("utf-8", "replace")
        except Exception:
            pass
        return {"status": exc.code, "body": body, "content_type": ctype}


def _wellknown_seed_surface(apex_host, *, apex_dir, in_scope, out_scope=None,
                            http_fn=None, base_url=None) -> list[dict] | None:
    """Recon surface-expansion: probe a GENERIC list of well-known paths
    (security.txt, robots.txt, exposed VCS/config/backup files) + conventional
    redirect-style endpoints (param in a generic redirect-param allowlist) and
    seed a normally-shaped `surface` item for every live in-scope hit -- an
    exposed file -> info-disclosure, a redirect endpoint -> open-redirect (so
    the battery's open-redirect template binds to it). Deterministic + read-only
    GET, bounded, scope-gated fail-closed. Fail-open: no hit / any error ->
    None, so the hunt still runs on the fingerprint surface."""
    import json as _json

    from amaterasu.agent import wellknown_seed as ws
    from amaterasu.agent.scope_gate import ScopeGate
    from amaterasu.agent.targeturl import target_url
    from amaterasu.agent.telemetry import EventLog
    base = (base_url or target_url(apex_host)).rstrip("/")
    gate = ScopeGate(in_scope, out_scope or [])
    elog = EventLog(apex_dir)
    try:
        surface = ws.probe_and_seed(
            base, apex_host, allow_fn=gate.allows,
            http_fn=http_fn or _wellknown_http_get, elog=elog)
    except Exception as exc:
        print(f"wellknown-probe: probing {apex_host} failed ({exc!r}); fingerprint surface only")
        return None
    if surface:
        try:
            recon_dir = Path(apex_dir) / "recon"
            recon_dir.mkdir(parents=True, exist_ok=True)
            (recon_dir / "wellknown_surface.json").write_text(
                _json.dumps({"base": base, "surface": surface}, indent=1),
                encoding="utf-8")
        except Exception:
            pass
    print(f"wellknown-probe: {apex_host} -> {len(surface or [])} well-known/redirect surface item(s)")
    return surface or None


def _analog_cache_dir() -> Path:
    """Non-agent-visible cache for cloned analog repos (outside targets/ and any
    scope dir). Honors AMATERASU_ANALOG_CACHE; default ~/.amaterasu/analog-cache."""
    p = Path(os.environ.get("AMATERASU_ANALOG_CACHE",
                            Path.home() / ".amaterasu" / "analog-cache"))
    try:
        p.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    return p


def _source_seed_surface(source_dir, host, *, base_url=None, sandbox=False,
                         mine_fn=None, convert_fn=None, elog=None):
    """Grey-box Capability A seam: read a local source tree and return ranked hunt
    surface items (gated routes, source-proven sinks, authz-gap routes) carrying
    `file:line` evidence. Folds into the same `seed_surface` worklist as the crawl
    and JS seeds.

    `--sandbox` (BLIND benchmark) and a falsy `source_dir` both skip resolution —
    no source byte is read — and the run's `source_read` provenance is False. Any
    reading at all sets it True. Records one `source_provenance` event when `elog`
    is given, so the eval can assert the black-box/grey-box invariant from the run
    (not a filesystem-containment check). Fail-open: any miner error -> None."""
    read = bool(source_dir) and not sandbox
    if elog is not None:
        try:
            elog.subsystem("source_provenance", source_read=read)
        except Exception:
            pass
    if not read:
        return None
    mine = mine_fn or (lambda d, **k: __import__(
        "amaterasu.agent.source_miner", fromlist=["mine_source"]).mine_source(d))
    convert = convert_fn or (lambda c, h, **k: __import__(
        "amaterasu.agent.source_miner",
        fromlist=["source_catalog_to_surface"]).source_catalog_to_surface(
            c, h, base_url=k.get("base_url")))
    try:
        catalog = mine(source_dir)
        surface, _class_only = convert(catalog, host, base_url=base_url)
    except Exception as exc:
        print(f"source-miner: reading {source_dir!r} failed ({exc!r}); "
              "fingerprint surface only")
        return None
    print(f"source-miner: {source_dir} -> {len(surface)} source leads")
    return surface or None


def _anon_nav_seed(host, *, apex_dir, in_scope, out_scope, provider,
                   browser_driver: str = "agent-browser") -> list[dict]:
    """SP3 §4.9 anonymous nav pass: a light, bounded, no-login crawl of one host so
    the standard hunt phase captures public endpoints + JS-rendered forms the
    deterministic recon misses. Tagged unauth/source:crawl — NO identity tests
    (those are auth_hunt). Fail-open: any browser/egress error returns []."""
    from amaterasu.agent.scope_gate import ScopeGate
    gate = ScopeGate(in_scope, out_scope or [])
    try:
        result = crawl_mod.crawl_live(
            host, apex=host, apex_dir=apex_dir, in_patterns=in_scope,
            in_scope_fn=gate.allows, session=None, provider=provider,
            flow=False, max_depth=CRAWL_UNAUTH_MAX_PAGES, sweep_secrets=True,
            driver=browser_driver)
    except Exception as exc:
        print(f"hunt: anon nav pass on {host} failed ({exc!r}); fingerprint surface only")
        return []
    items = crawl_mod.endpoints_to_surface(result.get("endpoints", []), host)
    for it in items:
        it["auth_level"] = "unauth"
        it["source"] = "crawl"
    return items


def _read_scope(scope) -> list[str]:
    """In-scope patterns. A leading '!' marks an exclusion (see _read_out_scope),
    so those lines are dropped here — never treated as allow patterns."""
    return [ln for ln in _scope_lines(scope) if not ln.startswith("!")]


def _read_out_scope(scope) -> list[str]:
    """Out-of-scope (deny) patterns: lines prefixed with '!'. Fed to the scope
    gate as exclusions so a broad in-scope wildcard (e.g. '*.tiktok.com') can
    still fail-closed on carved-out hosts (e.g. '!usds.tiktok.com')."""
    return [ln[1:].strip() for ln in _scope_lines(scope)
            if ln.startswith("!") and ln[1:].strip()]


def _confirmed_cve_seeds(definitive: list[dict], host: str) -> list[dict]:
    """Worklist seeds for verdict=='confirmed' definitive CVEs (high precedence)."""
    seeds = []
    for c in definitive or []:
        if c.get("verdict") != "confirmed":
            continue
        seeds.append({"url": _host_seed_url(host), "host": host, "param": "",
                      "vuln_class": "known-cve", "seed": c, "case": "cve"})
    return seeds


def _format_cve_leads(cves: list[dict], cap: int = 8) -> str:
    """One compact line per CVE candidate (highest cvss first, capped). Empty -> ''."""
    lines = []
    for c in cves[:cap]:
        poc = (c.get("exploit_links") or [""])[0]
        ver = f"@{c['fp_version']}" if c.get("fp_version") else ""
        note = c.get("msf_note") or ""
        note_sfx = f" | {note}" if note else ""
        lines.append(f"[{c['tier']}] {c['cve_id']} | {str(c['product']).lower()}{ver} | "
                     f"{c['severity']} {c['cvss']} | {c['impact_vector']} | PoC: {poc}"
                     f"{note_sfx}")
    return "\n".join(lines)


def _read_context(scope) -> str:
    """Concatenate program-context text from a scope DIR for sector detection.

    Reads whichever of CONTEXT.md / 00-scope.md / program.txt exist (each capped),
    for keyword-based sector hints. A non-dir scope (bare patterns file) yields "".
    """
    p = Path(scope)
    if not p.is_dir():
        return ""
    parts: list[str] = []
    for name in ("CONTEXT.md", "00-scope.md", "program.txt"):
        f = p / name
        if f.exists():
            parts.append(f.read_text(encoding="utf-8", errors="ignore")[:4096])
    return "\n".join(parts)


# Headings a program's 00-scope.md uses for its Rules of Engagement section
# (the scaffolder writes Portuguese; hand-written scope files often English).
_ROE_HEADINGS = ("regras de engajamento", "rules of engagement", "roe")


def _extract_roe_section(scope_md_text: str) -> str:
    """Return the raw text of the Rules-of-Engagement section of a 00-scope.md
    (everything from its heading up to the next same-or-higher-level heading),
    or "" when the file has no such section. Deliberately dumb string work —
    the LLM-side extraction (policy_gate.PolicyGate.from_roe_text) is what
    turns this prose into a denylist."""
    lines = (scope_md_text or "").splitlines()
    start = None
    start_level = 0
    for i, line in enumerate(lines):
        if not line.startswith("#"):
            continue
        level = len(line) - len(line.lstrip("#"))
        title = line.lstrip("#").strip().lower().rstrip(":")
        if any(title.startswith(h) for h in _ROE_HEADINGS):
            start, start_level = i, level
            break
    if start is None:
        return ""
    out = [lines[start]]
    for line in lines[start + 1:]:
        if line.startswith("#"):
            level = len(line) - len(line.lstrip("#"))
            if level <= start_level:
                break
        out.append(line)
    return "\n".join(out).strip()


def _read_roe(scope) -> str:
    """Rules-of-Engagement prose from a scope DIR's 00-scope.md ("" when the
    scope is a bare patterns file or has no ROE section). Read in full (not
    capped like _read_context) — the ROE section is often near the end of the
    file, past that cap."""
    p = Path(scope)
    if not p.is_dir():
        return ""
    f = p / "00-scope.md"
    if not f.exists():
        return ""
    return _extract_roe_section(f.read_text(encoding="utf-8", errors="ignore"))


if __name__ == "__main__":
    import sys
    sys.exit(main())
