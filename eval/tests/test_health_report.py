"""The health report is the regression net for subsystems merged since the last
eval: it must distinguish a subsystem that RAN from one that was silently dead."""
from amaterasu.eval.health_report import grade, render_health_md


def _sub(name, host="h", **detail):
    return {"type": "subsystem", "host": host, "phase": "fingerprint",
            "detail": {"name": name, **detail}}


def test_fired_when_subsystem_emitted():
    g = grade([_sub("fingerprint", products=3)])
    assert g["fingerprint"]["status"] == "FIRED"
    assert g["fingerprint"]["count"] == 1


def test_dead_when_upstream_fired_but_subsystem_silent():
    # fingerprint produced products -> msf_match/cve_match had input and MUST
    # have emitted. Silence here is the exact "silently broken" case.
    g = grade([_sub("fingerprint", products=3)])
    assert g["msf_match"]["status"] == "DEAD"


def test_skipped_when_upstream_never_fired():
    # No fingerprint at all -> downstream had no input; that is not a defect.
    g = grade([])
    assert g["msf_match"]["status"] == "SKIPPED"
    assert g["fingerprint"]["status"] == "DEAD"


def test_error_detail_beats_fired():
    g = grade([_sub("fingerprint", products=1), _sub("msf_match", error="boom")])
    assert g["msf_match"]["status"] == "ERROR"
    assert "boom" in g["msf_match"]["note"]


def test_legacy_event_types_count_as_evidence():
    # payload_forge / recon_dispatch predate the `subsystem` grammar and emit
    # their own types; the report must read those too, not demand a rewrite.
    evs = [_sub("fingerprint", products=1),
           {"type": "payload_forge", "detail": {"cache_hit": False}},
           {"type": "recon_dispatch", "detail": {"screenshots": 2}}]
    g = grade(evs)
    assert g["payload_forge"]["status"] == "FIRED"
    assert g["recon_dispatch"]["status"] == "FIRED"


def test_reached_but_silent_subsystem_is_dead():
    # The hunt phase started, so the forge was reached; silence is a real defect.
    evs = [{"type": "session_start", "detail": {"phases": ["hunt"], "payload_forge": True}},
           {"type": "phase_change", "detail": {"new": "hunt"}}]
    assert grade(evs)["payload_forge"]["status"] == "DEAD"


def test_wellknown_seed_spec_is_known_to_grade():
    """Fix #4: the seeder emits a `wellknown_seed` subsystem event, so grade()
    must carry a Spec for it -- an emit-without-Spec is a silent half-wire that
    grade() would otherwise ignore entirely."""
    g = grade([_sub("wellknown_seed", probed=10, seeded=2)])
    assert "wellknown_seed" in g, "grade() must know the wellknown_seed subsystem"
    assert g["wellknown_seed"]["status"] == "FIRED"
    assert g["wellknown_seed"]["count"] == 1


def test_wellknown_seed_skipped_when_mock_or_no_egress():
    # a --mock run (or egress off) never runs the seeder, so its silence is
    # SKIPPED (expected), not a false DEAD alarm.
    mock_run = [{"type": "session_start",
                 "detail": {"wellknown_probe": True, "mock": True, "egress": "proxy"}}]
    assert grade(mock_run)["wellknown_seed"]["status"] == "SKIPPED"
    no_egress = [{"type": "session_start",
                  "detail": {"wellknown_probe": True, "mock": False, "egress": "off"}}]
    assert grade(no_egress)["wellknown_seed"]["status"] == "SKIPPED"


def test_wellknown_seed_error_detail_beats_fired():
    g = grade([_sub("wellknown_seed", probed=10, seeded=0, error="network down")])
    assert g["wellknown_seed"]["status"] == "ERROR"
    assert "network down" in g["wellknown_seed"]["note"]


def test_corpus_fired_with_ranked_shows_counts_in_note():
    """Fix-round findings 3/9: Spec("corpus") carried no `summarize=`, unlike
    its siblings (`provider_hybrid`), so a FIRED corpus event's note never
    told the operator whether it actually produced anything."""
    evs = [{"type": "phase_change", "detail": {"new": "battery"}},
           _sub("corpus", harvested=50, deduped=40, probed=38, live=12, ranked=12)]
    g = grade(evs)
    assert g["corpus"]["status"] == "FIRED"
    assert "ranked=12" in g["corpus"]["note"]


def test_corpus_zero_ranked_with_dispatch_failed_reads_as_error_not_healthy():
    """Fix-round findings 3/9: before the fix, an event whose harvest tools
    all failed (dispatch_failed>0, harvested=0, ranked=0) graded FIRED --
    indistinguishable from a corpus that shipped 1200 ranked items, because
    `grade()` only escalates to ERROR when `detail.error` is set and the
    predecessor emitted no `error` on this exit path. The orchestrator now
    stamps `error` whenever hosts existed but nothing got ranked (see
    `agent/tests/test_corpus_telemetry.py::
    test_no_records_with_dispatch_failed_stamps_an_error_for_health_report`);
    this test pins the grader's side of that contract."""
    evs = [{"type": "phase_change", "detail": {"new": "battery"}},
           _sub("corpus", harvested=0, dispatch_failed=3, reason="no_records",
                ranked=0, error="corpus produced zero ranked items (reason=no_records)")]
    g = grade(evs)
    assert g["corpus"]["status"] == "ERROR"
    assert "ranked=0" in g["corpus"]["note"]


def test_corpus_note_surfaces_gate_denied_and_rank_failed_hosts():
    """Task 9 fix-round-2 finding 4 (controller-ruling fix round 2): before
    this fix, `_corpus_summary` rendered only harvested/ranked/live/reason,
    so even once the orchestrator started counting `gate_denied` and
    `rank_failed_hosts` into the event detail, the health table itself
    still showed none of it -- an operator reading the table alone (not
    `detail.error`'s free text) could not tell a gate-denied or
    partial-rank-failure run apart from a clean one. Would fail against
    the pre-fix `_corpus_summary` body, which has no branch for either key."""
    evs = [{"type": "phase_change", "detail": {"new": "battery"}},
           _sub("corpus", harvested=0, ranked=0, gate_denied=7, reason="no_records",
                error="corpus produced zero ranked items (scope gate denied 7 url(s))")]
    g = grade(evs)
    assert "gate_denied=7" in g["corpus"]["note"]

    evs2 = [{"type": "phase_change", "detail": {"new": "battery"}},
            _sub("corpus", harvested=10, ranked=4, rank_failed_hosts=1,
                 degraded="1 host(s) failed to rank")]
    g2 = grade(evs2)
    assert "rank_failed_hosts=1" in g2["corpus"]["note"]
    assert "degraded=1 host(s) failed to rank" in g2["corpus"]["note"]


def test_corpus_summary_aggregates_across_two_events_and_renders_absent_as_question_mark():
    """Task 10 folded minor: `_corpus_summary` read only `own[-1]` -- the
    LAST corpus event -- and rendered an absent counter as a measured `0`.
    Those are the exact two defects `cost_report.analyze_run` was just fixed
    for (Rulings 7/8); `_corpus_summary` is the OTHER reader of the same
    event stream (the one `grade()`/`run_eval.py` print from), so without
    this fix one corpus reader is honest and the other still lies, and an
    operator reading the health table sees the lying one. A second battery
    pass (harvested 500 then 2) must sum to 502, not report only the second
    pass's 2; a counter NO event in the run carries must render as `?`, not
    the measured-looking `0` the old `d.get(key, 0)` default produced."""
    evs = [{"type": "phase_change", "detail": {"new": "battery"}},
           _sub("corpus", harvested=500, ranked=40, live=30),
           _sub("corpus", harvested=2, ranked=2, live=2)]
    g = grade(evs)
    note = g["corpus"]["note"]
    assert "harvested=502" in note
    assert "ranked=42" in note
    assert "live=32" in note

    # Sparse/malformed telemetry: this event never carries "live" at all --
    # must render "live=?", never the old "live=0" (indistinguishable from a
    # corpus that genuinely probed zero live endpoints).
    evs2 = [{"type": "phase_change", "detail": {"new": "battery"}},
            _sub("corpus", harvested=10, ranked=4)]
    g2 = grade(evs2)
    assert "live=?" in g2["corpus"]["note"]


def test_corpus_no_hosts_without_error_still_reads_fired():
    """No subdomains enumerated yet is not corpus's own defect (upstream
    fingerprint/recon specs already alarm on the missing input), so this
    must not read as ERROR even though ranked==0."""
    evs = [{"type": "phase_change", "detail": {"new": "battery"}},
           _sub("corpus", harvested=0, reason="no_hosts", ranked=0)]
    g = grade(evs)
    assert g["corpus"]["status"] == "FIRED"
    assert "reason=no_hosts" in g["corpus"]["note"]


def test_never_reached_subsystem_is_not_an_alarm():
    # Same config, but the run died before hunt ever started. Alarming here would
    # fire on every aborted run and train the operator to ignore the report.
    evs = [{"type": "session_start", "detail": {"phases": ["hunt"], "payload_forge": True}}]
    assert grade(evs)["payload_forge"]["status"] == "SKIPPED"


def test_finding_gate_needs_a_candidate_at_the_gate():
    cfg = {"type": "session_start", "detail": {"phases": ["validate"]}}
    assert grade([cfg])["finding_gate"]["status"] == "SKIPPED"
    reached = [cfg, {"type": "decision", "detail": {"action": "validate"}}]
    assert grade(reached)["finding_gate"]["status"] == "DEAD"


def test_cve_analyst_skipped_when_no_cve_candidates():
    # cve_match fires on every run and emits cves=0 when the fingerprint matched
    # no known-CVE tech. cve_analyst then correctly has nothing to confirm, so
    # its silence is expected, not a defect. (Regression: it read DEAD on every
    # zero-CVE target, e.g. juice-shop localhost.)
    evs = [_sub("fingerprint", products=3), _sub("cve_match", cves=0)]
    assert grade(evs)["cve_analyst"]["status"] == "SKIPPED"


def test_cve_analyst_dead_when_candidates_but_silent():
    # cve_match produced real candidates -> cve_analyst MUST confirm/triage them.
    # Silence here is the genuine "silently broken" case the alarm exists for.
    evs = [_sub("fingerprint", products=3), _sub("cve_match", cves=2)]
    assert grade(evs)["cve_analyst"]["status"] == "DEAD"


def test_cve_analyst_fired_when_emitted():
    evs = [_sub("fingerprint", products=3), _sub("cve_match", cves=2),
           _sub("cve_analyst", confirmed=1)]
    assert grade(evs)["cve_analyst"]["status"] == "FIRED"


def test_capabilities_is_not_wired_by_design():
    # capabilities_mcp_server is deliberately absent from provider.DEFAULT_ALLOWED.
    # Grading it DEAD would cry wolf on every single run.
    g = grade([])
    assert g["capabilities"]["status"] == "NOT_WIRED"


def test_render_lists_alarms_first():
    md = render_health_md(grade([_sub("fingerprint", products=3)]))
    assert "msf_match" in md
    assert "DEAD" in md
    # The alarm summary must name the failing subsystems before the full table.
    assert md.index("ALARM") < md.index("| subsystem |")


def test_render_clean_run_says_so():
    evs = [_sub(n) for n in ("fingerprint", "msf_match", "cve_analyst",
                             "policy_gate", "cve_match", "wellknown_seed")]
    evs += [{"type": "payload_forge", "detail": {}},
            {"type": "recon_dispatch", "detail": {}},
            {"type": "recon_theory", "detail": {}},
            {"type": "finding", "detail": {}},
            {"type": "triage_batch", "detail": {}}]
    md = render_health_md(grade(evs))
    assert "ALARM" not in md
    assert "no dead subsystems" in md


# --- subsystems added for the ablation runs -------------------------------
# Each of these landed since the last measured eval and emitted nothing, which
# is exactly the blind spot the report exists to close.

def _start(**cfg):
    base = {"phases": ["fingerprint", "triage", "hunt", "auth_hunt", "validate"]}
    base.update(cfg)
    return {"type": "session_start", "detail": base}


def _phase_change(new):
    return {"type": "phase_change", "detail": {"new": new}}


def test_js_miner_dead_only_when_sourcemaps_existed():
    fired = grade([_start(), _sub("fingerprint", products=1, sourcemaps=2)])
    assert fired["js_api_miner"]["status"] == "DEAD"
    starved = grade([_start(), _sub("fingerprint", products=1, sourcemaps=0)])
    assert starved["js_api_miner"]["status"] == "SKIPPED"


def test_endpoint_matrix_dead_when_endpoints_existed():
    g = grade([_start(), _sub("fingerprint", products=1, endpoints=40)])
    assert g["endpoint_matrix"]["status"] == "DEAD"
    g2 = grade([_start(), _sub("fingerprint", products=1, endpoints=40),
                _sub("endpoint_matrix", endpoints=40, leads=12)])
    assert g2["endpoint_matrix"]["status"] == "FIRED"


def test_crawl_graded_only_when_the_run_enabled_it():
    off = grade([_start(crawl=False), _phase_change("hunt")])
    assert off["crawl"]["status"] == "SKIPPED"
    on = grade([_start(crawl=True), _phase_change("hunt")])
    assert on["crawl"]["status"] == "DEAD"


def test_memory_and_strategist_dead_when_hunt_ran_silently():
    g = grade([_start(), _phase_change("hunt")])
    assert g["memory_recall"]["status"] == "DEAD"
    assert g["strategist"]["status"] == "DEAD"
    assert g["hunt"]["status"] == "DEAD"


def test_strategist_fires_on_its_own_legacy_event_types():
    g = grade([_start(), _phase_change("hunt"), {"type": "pivot", "detail": {}}])
    assert g["strategist"]["status"] == "FIRED"


def test_auth_hunt_skipped_event_still_counts_as_ran():
    g = grade([_start(), _phase_change("auth_hunt"),
               {"type": "auth_hunt_skipped", "detail": {"why": "no identities"}}])
    assert g["auth_hunt"]["status"] == "FIRED"


def test_impact_validation_only_graded_once_a_candidate_reached_validate():
    quiet = grade([_start(), _phase_change("hunt")])
    assert quiet["impact_validation"]["status"] == "SKIPPED"
    reached = grade([_start(), {"type": "decision", "detail": {"action": "validate"}}])
    assert reached["impact_validation"]["status"] == "DEAD"


def test_provider_hybrid_only_graded_on_a_hybrid_run():
    ds = grade([_start(provider="DeepSeekProvider"), _phase_change("hunt")])
    assert ds["provider_hybrid"]["status"] == "SKIPPED"
    hy = grade([_start(provider="HybridProvider"), _phase_change("hunt")])
    assert hy["provider_hybrid"]["status"] == "DEAD"


def test_provider_hybrid_note_exposes_a_total_local_outage():
    evs = [_start(provider="HybridProvider")]
    evs += [_sub("provider_hybrid", served="deepseek", reason="exception")] * 3
    g = grade(evs)
    assert g["provider_hybrid"]["status"] == "FIRED"       # it ran...
    assert "local-served 0/3 (0%)" in g["provider_hybrid"]["note"]   # ...but locally, never
    assert "exception" in g["provider_hybrid"]["note"]


def test_off_lead_silence_is_never_an_alarm():
    """off_lead counts a defect, so zero events is the good outcome — grading it
    DEAD would make a clean run look broken and train the operator to ignore the
    report."""
    g = grade([_start(), _phase_change("hunt")])
    assert g["off_lead"]["status"] == "SKIPPED"


def test_off_lead_still_shows_up_when_it_fires():
    g = grade([_start(), _phase_change("hunt"),
               _sub("off_lead", assigned="rce", returned="sqli")])
    assert g["off_lead"]["status"] == "FIRED"
    assert g["off_lead"]["count"] == 1


def test_seed_surface_marks_producers_reached():
    # SPA run: static fingerprint endpoints/sourcemaps are 0; the surface was
    # mined by the catalog seed and logged as crawl/source=seed_surface. The
    # producers ran, just under the crawl name — they must read FIRED, not the
    # misleading SKIPPED "never reached".
    events = [_start(),
              _sub("fingerprint", products=1, endpoints=0, sourcemaps=0),
              _sub("crawl", source="seed_surface", leads=120)]
    g = grade(events)
    assert g["js_api_miner"]["status"] == "FIRED"
    assert g["endpoint_matrix"]["status"] == "FIRED"


def test_no_surface_still_skipped():
    # No seed_surface, no static endpoints/sourcemaps -> genuinely not reached.
    g = grade([_start(), _sub("fingerprint", products=1, endpoints=0, sourcemaps=0)])
    assert g["js_api_miner"]["status"] == "SKIPPED"
    assert g["endpoint_matrix"]["status"] == "SKIPPED"


def test_param_discovery_fired_when_emitted():
    evs = [_start(param_discovery=True), _phase_change("hunt"),
           _sub("param_discovery", endpoints_probed=3, params_found=2,
                new_param_surface_count=4)]
    assert grade(evs)["param_discovery"]["status"] == "FIRED"


def test_param_discovery_skipped_when_disabled():
    evs = [_start(param_discovery=False), _phase_change("hunt")]
    assert grade(evs)["param_discovery"]["status"] == "SKIPPED"


def test_param_discovery_not_an_alarm_before_hunt():
    # enabled but the run never reached hunt -> SKIPPED, not DEAD
    evs = [_start(param_discovery=True)]
    assert grade(evs)["param_discovery"]["status"] == "SKIPPED"


def _verdict(cls, reached=True):
    return {"type": "hunt_verdict",
            "detail": {"vuln_class": cls, "surface_reached": reached}}


def test_scanner_drive_fired_when_emitted():
    evs = [_start(scanner_drive=True), _phase_change("hunt"),
           _verdict("xss"), _sub("scanner_drive", fired=True, got_evidence=True)]
    assert grade(evs)["scanner_drive"]["status"] == "FIRED"


def test_scanner_drive_dead_when_eligible_verdict_but_silent():
    evs = [_start(scanner_drive=True), _phase_change("hunt"), _verdict("xss")]
    assert grade(evs)["scanner_drive"]["status"] == "DEAD"


def test_scanner_drive_skipped_when_no_eligible_verdict():
    evs = [_start(scanner_drive=True), _phase_change("hunt"),
           _verdict("idor")]
    assert grade(evs)["scanner_drive"]["status"] == "SKIPPED"


def test_scanner_drive_skipped_when_disabled():
    evs = [_start(scanner_drive=False), _phase_change("hunt"), _verdict("xss")]
    assert grade(evs)["scanner_drive"]["status"] == "SKIPPED"


def test_scanner_drive_not_dead_when_hunter_self_confirmed_xss():
    # hunter found the XSS itself (outcome=confirmed) -> scanner_drive correctly
    # never fires; that is NOT a dead subsystem (no cry-wolf, cf cve_analyst)
    v = {"type": "hunt_verdict",
         "detail": {"vuln_class": "xss", "surface_reached": True,
                    "outcome": "confirmed"}}
    evs = [_start(scanner_drive=True), _phase_change("hunt"), v]
    assert grade(evs)["scanner_drive"]["status"] != "DEAD"


# ── hunt-outcome rollup (2026-11-04) ─────────────────────────────────────────

def _hv(outcome, cut_reason, vuln_class="xss"):
    return {"type": "hunt_verdict",
            "detail": {"outcome": outcome, "cut_reason": cut_reason,
                       "vuln_class": vuln_class, "lead_key": f"http://h/|p|{vuln_class}"}}


def test_hunt_outcomes_rolls_up_outcome_and_cut_reason():
    """The 2026-11-04 scorecard said 27 of 64 hunts ended `capped` and nothing
    more. `capped` covers four very different things -- `no_candidate` (hunted,
    found nothing: an honest miss the code explicitly calls "NOT a budget
    event"), `no_progress` (stalled), `surface_unreached_early_cut` (the
    deterministic first-checkpoint cut), and `provider_error` (NO LLM COMPLETION
    AT ALL). Collapsing them into one word made the run's biggest non-confirmed
    bucket unattributable, and the raw events are deleted by the next run's
    `_reset_agent_workdir`."""
    from amaterasu.eval.health_report import hunt_outcomes

    roll = hunt_outcomes([_hv("confirmed", "candidate_promoted"),
                          _hv("capped", "no_candidate"),
                          _hv("capped", "no_candidate"),
                          _hv("capped", "provider_error"),
                          _hv("killed", "agent_killed")])
    assert roll["total"] == 5
    assert roll["by_outcome"]["capped"] == 3
    assert roll["by_cut_reason"]["no_candidate"] == 2
    assert roll["provider_errors"] == 1


def test_provider_error_hunts_are_an_alarm_not_a_footnote():
    """A hunt with no completion at all was never hunted -- scoring it as a
    result is what made the 2026-10-19 juice-shop run report 6% while every one
    of its 23 LLM calls had failed on a 402. Any provider_error hunt makes the
    run partially invalid, so it belongs with the alarms at the top."""
    from amaterasu.eval.health_report import render_health_md

    md = render_health_md({}, events=[_hv("capped", "provider_error"),
                                      _hv("confirmed", "candidate_promoted")])
    head = md.split("| subsystem |")[0]
    assert "provider_error" in head
    assert "ALARM" in head


def test_clean_run_outcome_table_is_rendered_without_an_alarm():
    from amaterasu.eval.health_report import render_health_md

    md = render_health_md({}, events=[_hv("confirmed", "candidate_promoted"),
                                      _hv("capped", "no_candidate")])
    assert "no_candidate" in md
    head = md.split("| subsystem |")[0]
    assert "provider_error" not in head


def test_render_health_md_without_events_is_unchanged():
    from amaterasu.eval.health_report import render_health_md

    assert render_health_md({}) == render_health_md({}, events=None)


def test_xss_surface_fired_when_emitted():
    g = grade([_sub("xss_surface", ran=True, fired=True, endpoints_added=3,
                    bundles_fetched=1, dom_candidates_added=1, outcome="ok")])
    assert g["xss_surface"]["status"] == "FIRED"
    assert g["xss_surface"]["count"] == 1
    md = render_health_md(g)
    assert any(ln.startswith("| xss_surface | FIRED") for ln in md.splitlines())


def test_xss_surface_not_run_event_is_still_evidence_not_dead():
    # ran=False/fired=False (no input) is an emitted event: the lane was reached.
    g = grade([_sub("xss_surface", ran=False, fired=False, outcome="no_input")])
    assert g["xss_surface"]["status"] == "FIRED"


def test_xss_surface_error_beats_fired():
    g = grade([_sub("xss_surface", ran=False, fired=False, error="boom")])
    assert g["xss_surface"]["status"] == "ERROR"


def test_xss_surface_dead_when_hunt_reached_but_silent():
    evs = [{"type": "phase_change", "detail": {"new": "hunt"}}]
    assert grade(evs)["xss_surface"]["status"] == "DEAD"


def test_xss_surface_skipped_when_run_never_reached_hunt():
    assert grade([])["xss_surface"]["status"] == "SKIPPED"
