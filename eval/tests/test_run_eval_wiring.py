import pytest
from pathlib import Path

from amaterasu.eval.run_eval import run_benchmark
from amaterasu.eval import run_eval

SPEC = Path(__file__).resolve().parent / "fixtures" / "mini-spec.yaml"


def test_run_benchmark_wires_pipeline_oracle_scorecard(tmp_path):
    calls = {"up": 0, "reset": 0, "pipeline": 0}

    def up_fn(): calls["up"] += 1
    def wait_healthy_fn(): pass
    def reset_fn(): calls["reset"] += 1
    def run_pipeline_fn(): calls["pipeline"] += 1

    # First call (clean-check): unsolved. Second call (grading): solved.
    fetch_challenges_calls = iter([
        [{"name": "Login Admin", "solved": False}],  # clean-check
        [{"name": "Login Admin", "solved": True}],   # grading
    ])
    def fetch_challenges_fn():
        return next(fetch_challenges_calls)

    def read_state_fn():
        return {"suspected": ["sqli"],
                "candidates": [{"vuln_class": "sqli", "endpoint": "/rest/user/login", "poc": "'--"}],
                "confirmed": [{"vuln_class": "sqli", "endpoint": "/rest/user/login"}]}

    def read_events_fn():
        return [{"type": "llm_call", "phase": "hunt",
                 "detail": {"cost_usd": 0.1, "input_tokens": 500, "output_tokens": 100}}]

    def read_report_fn():
        return ""

    ticks = iter([0.0, 5.0])
    sc = run_benchmark(
        target="juice-shop",
        spec_path=SPEC, scope_dir=tmp_path / "scope", source_clone=tmp_path / "clone",
        agent_workdir=tmp_path / "wd", out_dir=tmp_path / "results", date="2026-07-13",
        up_fn=up_fn, wait_healthy_fn=wait_healthy_fn, reset_fn=reset_fn,
        run_pipeline_fn=run_pipeline_fn, fetch_challenges_fn=fetch_challenges_fn,
        read_state_fn=read_state_fn, read_events_fn=read_events_fn,
        read_report_fn=read_report_fn, pipeline_sha="deadbeef",
        clock=lambda: next(ticks),
    )
    assert calls == {"up": 1, "reset": 1, "pipeline": 1}
    assert sc["input_tokens"] == 500
    assert sc["wall_seconds"] == 5.0
    # login-admin-sqli detected+exploited+reported => impact
    assert any(e["id"] == "login-admin-sqli" and e["impact"] for e in sc["entries"])
    assert (tmp_path / "results" / "2026-07-13-juice-shop.json").exists()


def test_run_benchmark_writes_subsystem_health_report(tmp_path):
    """Every measured run must leave a health report beside the scorecard: the
    scorecard says how well the pipeline scored, the health report says whether
    each subsystem actually ran. A merge that turns one into a no-op moves the
    score without ever naming a culprit."""
    fetch = iter([[{"name": "Login Admin", "solved": False}],
                  [{"name": "Login Admin", "solved": True}]])
    ticks = iter([0.0, 1.0])
    # fingerprint fired with products -> msf_match had input and stayed silent.
    events = [{"type": "session_start",
               "detail": {"phases": ["recon", "fingerprint", "triage"]}},
              {"type": "subsystem", "detail": {"name": "fingerprint", "products": 2}}]
    run_benchmark(
        target="juice-shop",
        spec_path=SPEC, scope_dir=tmp_path / "scope", source_clone=tmp_path / "clone",
        agent_workdir=tmp_path / "wd", out_dir=tmp_path / "results", date="2026-08-30",
        up_fn=lambda: None, wait_healthy_fn=lambda: None, reset_fn=lambda: None,
        run_pipeline_fn=lambda: None, fetch_challenges_fn=lambda: next(fetch),
        read_state_fn=lambda: {}, read_events_fn=lambda: events,
        read_report_fn=lambda: "", pipeline_sha="deadbeef", clock=lambda: next(ticks),
    )
    health = (tmp_path / "results" / "2026-08-30-juice-shop-health.md").read_text()
    assert "ALARM" in health and "msf_match" in health


def test_health_report_failure_never_fails_a_measured_run(tmp_path, monkeypatch):
    """A paid benchmark run must not be lost to a reporting bug."""
    monkeypatch.setattr(run_eval, "grade",
                        lambda events: (_ for _ in ()).throw(RuntimeError("boom")))
    fetch = iter([[{"name": "Login Admin", "solved": False}],
                  [{"name": "Login Admin", "solved": True}]])
    ticks = iter([0.0, 1.0])
    sc = run_benchmark(
        target="juice-shop",
        spec_path=SPEC, scope_dir=tmp_path / "scope", source_clone=tmp_path / "clone",
        agent_workdir=tmp_path / "wd", out_dir=tmp_path / "results", date="2026-08-30",
        up_fn=lambda: None, wait_healthy_fn=lambda: None, reset_fn=lambda: None,
        run_pipeline_fn=lambda: None, fetch_challenges_fn=lambda: next(fetch),
        read_state_fn=lambda: {}, read_events_fn=lambda: [],
        read_report_fn=lambda: "", pipeline_sha="deadbeef", clock=lambda: next(ticks),
    )
    assert (tmp_path / "results" / "2026-08-30-juice-shop.json").exists()
    assert sc["pipeline_sha"] == "deadbeef"


def test_default_pipeline_resets_stale_workdir(tmp_path, monkeypatch):
    """Each run must start from a clean agent workdir — else state.json resumes and
    events.jsonl appends across runs, contaminating the trace AND the scorecard
    (which is scored over accumulated events). Regression: 4 runs stacked into one
    events.jsonl produced an unreadable/stale 0%."""
    apex = tmp_path / "localhost"
    apex.mkdir(parents=True)
    (apex / "state.json").write_text('{"stale": true}')
    (apex / "events.jsonl").write_text('{"type":"session_start"}\n')
    ran = {}

    def fake_run(*a, **k):
        ran["called"] = True

    monkeypatch.setattr(run_eval.subprocess, "run", fake_run)
    monkeypatch.setattr(run_eval, "_kill_orphan_agents", lambda: None)
    monkeypatch.setattr(run_eval, "_seed_auth_contexts", lambda workdir, base=None: None)
    run_eval._default_pipeline_fn(tmp_path / "scope", tmp_path)()
    assert ran["called"]                          # pipeline still spawned
    assert not (apex / "state.json").exists()      # stale state cleared first
    assert not (apex / "events.jsonl").exists()


def test_reset_wipes_target_memory_and_verifies(tmp_path):
    """A validation harness must never carry per-target memory across runs — stale
    'already-solved challenge' memory surfaces as false-positive recalls. Both memory
    tiers live under the apex dir, so wiping it clears them; orphaned agents (which
    would hold chroma's sqlite lock) are reaped first."""
    apex = tmp_path / "localhost"
    (apex / "memory" / "chroma").mkdir(parents=True)
    (apex / "memory" / "chroma" / "chroma.sqlite3").write_bytes(b"stale finding")
    (apex / "run-0001" / "run-memory").mkdir(parents=True)
    reaped = {"n": 0}
    run_eval._reset_agent_workdir(tmp_path, reap=lambda: reaped.__setitem__("n", 1))
    assert reaped["n"] == 1                         # orphaned agents reaped first
    assert not apex.exists()                        # target-memory + all state gone


def test_reset_until_zero_soft_reset_when_already_clean():
    """The happy path: reap orphans, one soft reset, target is clean -> done, no
    hard reset needed."""
    calls = []
    run_eval._reset_until_zero(
        reap=lambda: calls.append("reap"),
        soft=lambda: calls.append("soft"),
        hard=lambda: calls.append("hard"),
        wait=lambda: None,
        fetch_solved=lambda: [],                     # 0 solved after soft reset
    )
    assert calls == ["reap", "soft"]                 # reaped, soft-reset, no hard reset


def test_reset_until_zero_escalates_to_hard_when_still_solved():
    """An orphan re-solved / state persisted through the soft reset -> escalate to a
    hard reset (down -v), which zeroes it."""
    state = {"solved": ["Login Admin"]}
    calls = []
    def fetch_solved():
        return state["solved"]
    def hard():
        calls.append("hard"); state["solved"] = []   # hard reset zeroes it
    run_eval._reset_until_zero(
        reap=lambda: calls.append("reap"), soft=lambda: calls.append("soft"),
        hard=hard, wait=lambda: None, fetch_solved=fetch_solved)
    assert calls == ["reap", "soft", "hard"]


def test_reset_until_zero_raises_if_never_zeroes():
    """If the target still shows solved challenges after the hard reset, the run must
    NOT start — a run that begins pre-solved measures nothing. Raise loudly."""
    with pytest.raises(RuntimeError, match="could not zero"):
        run_eval._reset_until_zero(
            reap=lambda: None, soft=lambda: None, hard=lambda: None,
            wait=lambda: None, fetch_solved=lambda: ["Login Admin", "Database Schema"])


def test_reset_until_zero_final_reap_recovers_host_side_orphan():
    """`docker compose down -v` recreates the container but CANNOT stop a HOST-side
    orphaned chrome-devtools-mcp browser that keeps re-solving challenges as fast as
    we zero them — that needs a process reap, not a container reset. So when soft AND
    hard reset both still show solved, a FINAL reap-then-recheck must run before
    aborting: the real-incident cause (a killed prior run's surviving browser) then
    self-heals instead of failing the whole benchmark. Here the first reap races the
    orphan and misses; the escalated reap catches it."""
    state = {"alive": True}
    reaps = {"n": 0}
    calls = []

    def reap():
        calls.append("reap")
        reaps["n"] += 1
        if reaps["n"] >= 2:            # first reap raced/missed; the escalated one wins
            state["alive"] = False

    def fetch_solved():
        return ["Login Admin"] if state["alive"] else []

    run_eval._reset_until_zero(
        reap=reap, soft=lambda: calls.append("soft"),
        hard=lambda: calls.append("hard"), wait=lambda: None,
        fetch_solved=fetch_solved)
    # reap, soft (still solved), hard (still solved), FINAL reap (kills it), soft (clean)
    assert calls == ["reap", "soft", "hard", "reap", "soft"]
    assert state["alive"] is False


def test_reset_until_zero_still_raises_when_final_reap_cannot_zero():
    """If even the escalated reap can't zero the target, the run must still abort —
    the final reap is a recovery attempt, not a reason to proceed on a dirty target."""
    with pytest.raises(RuntimeError, match="could not zero"):
        run_eval._reset_until_zero(
            reap=lambda: None, soft=lambda: None, hard=lambda: None,
            wait=lambda: None, fetch_solved=lambda: ["Login Admin"])


def test_kill_orphan_agents_reaps_mcp_and_eval_browser_by_pid():
    """The name-match reap missed the real orphan: a KILLED prior run left a
    chrome-devtools-mcp whose headless-chrome CHILD proc does not carry
    'chrome-devtools-mcp' in its own argv, so it survived and kept re-solving
    challenges. The reap now enumerates procs and kills, by PID: the MCP servers,
    the chrome-devtools-mcp node proc, AND the browser child tied to amaterasu's own
    launch signature — while leaving the operator's own browser and THIS process
    untouched."""
    import os
    procs = [
        (100, "node /n/chrome-devtools-mcp@1.5.0 --headless --proxyServer=http://127.0.0.1:8081"),
        # the orphaned headless-chrome CHILD: no 'chrome-devtools-mcp' in argv, but it
        # carries amaterasu's unique WebRTC-leak-guard flag set via --chromeArg.
        (101, "/opt/chromium --type=renderer --headless "
              "--force-webrtc-ip-handling-policy=disable_non_proxied_udp "
              "--remote-debugging-port=0"),
        (102, "python3 -m amaterasu.agent.mcp.memory_mcp_server"),
        (103, "python3 -m amaterasu.agent.mcp.replay_mcp_server"),
        # the operator's OWN chrome — plain browsing, no amaterasu signature: MUST live
        (104, "/usr/bin/google-chrome --new-window https://news.example.com"),
        # this very process — MUST never kill ourselves
        (os.getpid(), "python3 -m amaterasu.eval.run_eval juice-shop --sha abc"),
    ]
    killed = []
    run_eval._kill_orphan_agents(proc_lister=lambda: procs, killer=killed.append)
    assert set(killed) == {100, 101, 102, 103}
    assert 104 not in killed and os.getpid() not in killed


def test_kill_orphan_agents_degrades_to_noop_when_proc_list_unavailable():
    """ps absent / unsupported -> empty proc list -> no kills, never a raise."""
    killed = []
    run_eval._kill_orphan_agents(proc_lister=lambda: [], killer=killed.append)
    assert killed == []


def test_kill_orphan_agents_also_matches_eval_chrome_profile_path():
    """A browser child launched against an eval chrome-profile user-data-dir is
    reaped by that path signature too (belt-and-suspenders with the WebRTC flag)."""
    procs = [
        (200, "/opt/chromium --user-data-dir=/tmp/chrome-profile-localhost --headless"),
        (201, "/opt/chromium --user-data-dir=/home/u/.config/google-chrome"),  # operator's
    ]
    killed = []
    run_eval._kill_orphan_agents(proc_lister=lambda: procs, killer=killed.append)
    assert killed == [200]


def test_reset_fails_loudly_when_memory_wipe_incomplete(tmp_path, monkeypatch):
    """If the wipe leaves the apex dir behind (an orphaned MCP still holding chroma's
    sqlite lock), the reset must RAISE — never silently run on stale memory."""
    apex = tmp_path / "localhost"
    (apex / "memory").mkdir(parents=True)
    monkeypatch.setattr(run_eval.shutil, "rmtree", lambda *a, **k: None)  # simulate a lock
    with pytest.raises(RuntimeError, match="stale memory|could not wipe"):
        run_eval._reset_agent_workdir(tmp_path, reap=lambda: None)


def test_run_benchmark_fails_on_unclean_reset(tmp_path):
    def noop(): pass
    ticks = iter([0.0, 1.0])
    with pytest.raises(RuntimeError, match="reset unclean"):
        run_benchmark(
            target="juice-shop",
            spec_path=SPEC, scope_dir=tmp_path/"s", source_clone=tmp_path/"c",
            agent_workdir=tmp_path/"w", out_dir=tmp_path/"r", date="2026-07-13",
            up_fn=noop, wait_healthy_fn=noop, reset_fn=noop, run_pipeline_fn=noop,
            fetch_challenges_fn=lambda: [{"name": "X", "solved": True}],  # dirty
            read_state_fn=lambda: {}, read_events_fn=lambda: [],
            read_report_fn=lambda: "", pipeline_sha="x", clock=lambda: next(ticks),
        )


def test_default_pipeline_runs_scoring_phases_and_seeds_auth(tmp_path, monkeypatch):
    captured = {}
    order = []  # Track ordering of reset, seed, subprocess

    def fake_subprocess_run(argv, **kw):
        order.append("subprocess")
        captured["argv"] = argv
        class _R:  # stand-in CompletedProcess; check=True kwarg is ignored here
            returncode = 0
        return _R()

    seeded = {"n": 0}
    def fake_seed(workdir, base="http://localhost:3000"):
        order.append("seed")
        seeded["n"] += 1
        seeded["workdir"] = workdir
        return ["eval-user-a", "eval-user-b"]

    def fake_reset(wd):
        order.append("reset")

    monkeypatch.setattr(run_eval.subprocess, "run", fake_subprocess_run)
    monkeypatch.setattr(run_eval, "_reset_agent_workdir", fake_reset)
    monkeypatch.setattr(run_eval, "_seed_auth_contexts", fake_seed)

    run_eval._default_pipeline_fn(tmp_path / "scope", tmp_path / "wd")()

    # Verify load-bearing constraint: reset BEFORE seed BEFORE subprocess
    assert order == ["reset", "seed", "subprocess"], \
        f"expected reset→seed→subprocess ordering, got {order}"

    argv = captured["argv"]
    phases = argv[argv.index("--phases") + 1].split(",")
    for p in ("battery", "hunt", "auth_hunt", "validate", "report"):
        assert p in phases, f"phase {p} missing from {phases}"
    assert argv[argv.index("--auth-transport") + 1] == "raw"
    assert seeded["n"] == 1                 # auth contexts seeded exactly once
    assert seeded["workdir"] == tmp_path / "wd"   # for THIS run's workdir


def test_miss_report_written(tmp_path, monkeypatch):
    from amaterasu.eval import run_eval
    written = {}
    monkeypatch.setattr(run_eval, "_write_misses",
                        lambda misses, out_dir, date, target: written.setdefault("n", len(misses)))
    # minimal fake oracle with one unsolved challenge; state/events empty
    misses = run_eval._compute_misses(
        events=[], state={"surface": []},
        challenges=[{"name": "reflected-xss", "solved": False, "vuln_class": "xss"}])
    assert misses and misses[0]["category"] == "not-seen"


def test_default_pipeline_threads_provider_flag_to_orchestrator(tmp_path, monkeypatch):
    """--provider ollama (or any override) must reach the orchestrator subprocess
    so a full-local-Ollama eval run is possible; omitting it must leave today's
    argv (no --provider flag, DeepSeek default) unchanged."""
    captured = {}

    def fake_run(argv, **k):
        captured["argv"] = argv

    monkeypatch.setattr(run_eval.subprocess, "run", fake_run)
    monkeypatch.setattr(run_eval, "_kill_orphan_agents", lambda: None)
    monkeypatch.setattr(run_eval, "_seed_auth_contexts", lambda workdir, base=None: None)

    run_eval._default_pipeline_fn(tmp_path / "scope", tmp_path, provider="ollama")()
    assert "--provider" in captured["argv"]
    assert captured["argv"][captured["argv"].index("--provider") + 1] == "ollama"

    run_eval._default_pipeline_fn(tmp_path / "scope", tmp_path)()
    assert "--provider" not in captured["argv"]


def test_default_pipeline_threads_swarm_ablation_arms(tmp_path, monkeypatch):
    """The swarm-feature ablation arms (S4 verify, S4 lever1 senior-as-Opus, S2 thin
    cards) must reach the orchestrator so a same-sha A/B can isolate each one's
    impact-rate delta; off (default) must leave today's argv/env unchanged."""
    captured = {}

    def fake_run(argv, **k):
        captured["argv"] = argv
        captured["env"] = k.get("env")

    monkeypatch.setattr(run_eval.subprocess, "run", fake_run)
    monkeypatch.setattr(run_eval, "_kill_orphan_agents", lambda: None)
    monkeypatch.setattr(run_eval, "_seed_auth_contexts", lambda workdir, base=None: None)

    # all arms on
    run_eval._default_pipeline_fn(tmp_path / "scope", tmp_path, verify="on",
                                  senior_provider="claude-code", thin_skills="on")()
    argv = captured["argv"]
    assert argv[argv.index("--verify") + 1] == "on"
    assert argv[argv.index("--senior-provider") + 1] == "claude-code"
    assert captured["env"].get("AMATERASU_THIN_SKILLS") == "1"

    # default: no --verify flag (orchestrator's own default is already "off"),
    # no thin-skills env. --senior-provider MUST be passed explicitly as "none"
    # even though that's the eval harness's own sentinel default — the
    # orchestrator CLI's own --senior-provider default is "claude-code" (Opus),
    # so omitting the flag silently inverts the harness's "off" sentinel into
    # "route validate/report/senior-consult to paid Opus". See
    # eval/tests/test_run_eval_senior_provider_sentinel.py for the regression
    # test written against this exact bug.
    run_eval._default_pipeline_fn(tmp_path / "scope", tmp_path)()
    argv = captured["argv"]
    assert "--verify" not in argv
    assert argv[argv.index("--senior-provider") + 1] == "none"
    assert "AMATERASU_THIN_SKILLS" not in (captured["env"] or {})


# ----- mid-run crash resilience: challenge-state sampler + union -----

def _crash_run(tmp_path, *, sampled, final, clean=None):
    """Drive run_benchmark with a synchronous fake sampler. `sampled` is the list of
    payloads each sample observes (None entry = failed sample); `final` is a payload
    or an Exception to raise on the post-pipeline fetch."""
    seen = {}
    state = {"phase": "pre"}
    clean = clean if clean is not None else [{"name": "Login Admin", "solved": False}]

    def fetch():
        if state["phase"] == "pre":
            return clean
        if state["phase"] == "sample":
            p = state["next"]
            if p is None:
                raise ConnectionError("refused")
            return p
        if isinstance(final, Exception):
            raise final
        return final

    handle = {}
    def sampler_fn(sample):
        handle["sample"] = sample
        return lambda: None

    def pipeline():
        state["phase"] = "sample"
        for p in sampled:
            state["next"] = p
            handle["sample"]()
        state["phase"] = "final"

    import amaterasu.eval.run_eval as re_mod
    orig = re_mod.score_run
    def fake_score(manifest, st, ev, challenges, report, class_focus=None):
        seen["challenges"] = challenges
        return orig(manifest, st, ev, challenges, report)
    re_mod.score_run = fake_score
    try:
        ticks = iter([0.0, 1.0])
        sc = run_benchmark(
            target="juice-shop",
            spec_path=SPEC, scope_dir=tmp_path / "scope", source_clone=tmp_path / "clone",
            agent_workdir=tmp_path / "wd", out_dir=tmp_path / "results", date="2026-11-17",
            up_fn=lambda: None, wait_healthy_fn=lambda: None, reset_fn=lambda: None,
            run_pipeline_fn=pipeline, fetch_challenges_fn=fetch,
            read_state_fn=lambda: {}, read_events_fn=lambda: [
                {"type": "llm_call", "phase": "hunt", "detail": {"cost_usd": 0.1}}],
            read_report_fn=lambda: "", pipeline_sha="x", clock=lambda: next(ticks),
            sampler_fn=sampler_fn,
        )
    finally:
        re_mod.score_run = orig
    return sc, seen["challenges"]


def _solved(chs):
    return {c["name"] for c in chs if c.get("solved")}


A = {"name": "Login Admin", "solved": True}
B = {"name": "Score Board", "solved": True}
A0 = {"name": "Login Admin", "solved": False}


def test_union_survives_final_fetch_crash(tmp_path):
    """Reverting the union/fallback makes run_benchmark raise ConnectionError."""
    sc, chs = _crash_run(tmp_path, sampled=[[A, {**B, "solved": False}], [A, B]],
                         final=ConnectionError("juice-shop down"))
    assert _solved(chs) == {"Login Admin", "Score Board"}


def test_union_overrides_final_missing_solve(tmp_path):
    """A sample-solved challenge unsolved/absent in the final read still counts."""
    sc, chs = _crash_run(tmp_path, sampled=[[A, B]], final=[A0])
    assert _solved(chs) == {"Login Admin", "Score Board"}


def test_dead_run_with_no_payload_ever_stays_loud(tmp_path):
    """No sample ever succeeded and the final fetch raises -> still RAISES."""
    with pytest.raises(ConnectionError):
        _crash_run(tmp_path, sampled=[None, None], final=ConnectionError("down"))


def test_union_is_noop_when_nothing_crashed(tmp_path):
    """Samples == final scores identically to the final alone."""
    sc1, chs1 = _crash_run(tmp_path / "a", sampled=[[A0], [A]], final=[A])
    sc2, chs2 = _crash_run(tmp_path / "b", sampled=[], final=[A])
    assert _solved(chs1) == _solved(chs2) == {"Login Admin"}
    assert len(chs1) == len(chs2) == 1   # no phantom appends from the union
    assert sc1["impact_rate"] == sc2["impact_rate"]


# --- raw-events archive (durable $0 re-score of report-only fixes) ---

from amaterasu.eval.run_eval import (_archive_raw_events, load_archived_events,  # noqa: E402
                                     raw_events_archive_path)


def test_archive_raw_events_round_trips(tmp_path):
    events = [{"type": "hunt_verdict", "detail": {"lead_key": "http://h/x|q|xss",
                                                  "vuln_class": "xss", "turns_used": 4}},
              {"type": "finding", "detail": {"vuln_class": "sqli", "confirmed": False}}]
    _archive_raw_events(events, tmp_path, "2026-11-30", "juice-shop")
    assert raw_events_archive_path(tmp_path, "2026-11-30", "juice-shop").exists()
    assert load_archived_events(tmp_path, "2026-11-30", "juice-shop") == events


def test_archive_handles_non_json_native_values_without_raising(tmp_path):
    # default=str keeps a stray non-serializable value from failing a measured run.
    events = [{"type": "x", "when": Path("/tmp/evt")}]
    _archive_raw_events(events, tmp_path, "2026-11-30", "t")
    back = load_archived_events(tmp_path, "2026-11-30", "t")
    assert back[0]["when"] == "/tmp/evt"   # coerced to str, not lost


def test_run_benchmark_archives_raw_events_beside_scorecard(tmp_path):
    def up_fn(): pass
    def wait_healthy_fn(): pass
    def reset_fn(): pass
    def run_pipeline_fn(): pass
    fetch = iter([[{"name": "Login Admin", "solved": False}],
                  [{"name": "Login Admin", "solved": True}]])
    evs = [{"type": "llm_call", "phase": "hunt",
            "detail": {"cost_usd": 0.1, "input_tokens": 500, "output_tokens": 100}}]
    ticks = iter([0.0, 5.0])
    run_benchmark(
        target="juice-shop",
        spec_path=SPEC, scope_dir=tmp_path / "scope", source_clone=tmp_path / "clone",
        agent_workdir=tmp_path / "wd", out_dir=tmp_path / "results", date="2026-07-13",
        up_fn=up_fn, wait_healthy_fn=wait_healthy_fn, reset_fn=reset_fn,
        run_pipeline_fn=run_pipeline_fn, fetch_challenges_fn=lambda: next(fetch),
        read_state_fn=lambda: {"suspected": [], "candidates": [], "confirmed": []},
        read_events_fn=lambda: evs, read_report_fn=lambda: "",
        pipeline_sha="deadbeef", clock=lambda: next(ticks))
    # the archive is written to the durable results dir, alongside the scorecard
    assert (tmp_path / "results" / "2026-07-13-juice-shop-raw-events.jsonl.gz").exists()
    assert load_archived_events(tmp_path / "results", "2026-07-13", "juice-shop") == evs
