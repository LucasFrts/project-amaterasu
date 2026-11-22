"""Fix A wiring regression: a reflective reached-surface XSS lead that the hunter
closes with no candidate must DRIVE dalfox/xsstrike AND record itself on the
timeline under the uniform `subsystem` grammar that eval/health_report.py grades.

The dead path this reproduces: the orchestrator emitted a bare
`type="scanner_drive"` event, but the health counter (`_named("scanner_drive")`)
only credits `type="subsystem", detail.name="scanner_drive"`. The subsystem ran
yet read DEAD on every eval -- "INPUT EXISTED, NO OUTPUT" -- so XSS scored 0/5.
"""
import json


def _run(tmp_path, *, dalfox_poc, reply=None, seed_cls="xss"):
    from amaterasu.agent import orchestrator as O
    from amaterasu.agent.blackboard import Apex
    from amaterasu.agent.provider import FakeProvider

    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("a.t.com", live=True, tech=[])
    sd = apex.subdomain("a.t.com")
    # empty battery brief: nothing is pre-confirmed, so the hunter closes the
    # lead with NO candidate -> scanner_drive's precondition.
    sd.state["battery"] = {"staged_candidates": [], "signals": [],
                           "authz_candidates": [], "confirmed_classes": [],
                           "cleared_classes": [], "results": []}
    sd.save()

    class _R:
        def __init__(self, stdout="", ran=True):
            self.stdout = stdout
            self.ran = ran
            self.returncode = 0

    def runner_fn(tool, target, extra_args=()):
        if tool == "subfinder":
            return _R(stdout="a.t.com\n")
        if tool in ("dalfox", "xsstrike"):
            return _R(stdout=dalfox_poc)
        return _R(stdout="")

    def send(method, url, headers, body):
        return {"status": 200, "headers": {}, "body": "reflected"}

    # one reflective, reached-surface XSS lead with a concrete param
    seed = [{"url": "https://a.t.com/search", "host": "a.t.com", "param": "q",
             "vuln_class": seed_cls, "impact_tier": 1}]
    # the hunter reaches surface but closes the lead with NO candidate
    # (status=continue, no candidate list) -- exactly scanner_drive's precondition.
    if reply is None:
        reply = ('```json\n{"status": "continue", "surface_reached": true, '
                 '"note": "reached the endpoint, no payload confirmed"}\n```')
    provider = FakeProvider([reply] * 20)

    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
          seed_surface=seed, phases=["recon", "hunt"], max_hunts=10,
          always_on=False, payload_forge=False, reachability_send_fn=send)

    lines = (tmp_path / "t.com" / "events.jsonl").read_text().splitlines()
    return [json.loads(l) for l in lines if l.strip()]


def _subsystem_events(events, name):
    return [e for e in events
            if e.get("type") == "subsystem"
            and (e.get("detail") or {}).get("name") == name]


def test_scanner_drive_emits_subsystem_grammar_that_health_grades(tmp_path):
    poc = "[V] [GET] https://a.t.com/search?q=<svg onload=alert(1)> param=q"
    events = _run(tmp_path, dalfox_poc=poc)

    # It must emit under the subsystem grammar the health counter reads, NOT a
    # bare type="scanner_drive" event (the dead-path shape).
    subs = _subsystem_events(events, "scanner_drive")
    assert subs, "scanner_drive emitted no `subsystem` event -> health reads DEAD"
    d = subs[0]["detail"]
    assert d.get("fired") is True and d.get("got_evidence") is True
    assert d.get("ran") is True
    assert d.get("outcome") == "found"

    # and the eval health rollup must grade it FIRED (not DEAD) from these events.
    from amaterasu.eval.health_report import grade
    assert grade(events)["scanner_drive"]["status"] == "FIRED"


def test_scanner_drive_subsystem_distinguishes_ran_from_broke(tmp_path):
    # scanner ran but found nothing -> still a `subsystem` event, graded FIRED,
    # with ran=True so an operator can tell it worked (vs a silent break).
    events = _run(tmp_path, dalfox_poc="no xss found\n")
    subs = _subsystem_events(events, "scanner_drive")
    assert subs, "a clean scanner run must still emit the subsystem event"
    d = subs[0]["detail"]
    assert d.get("ran") is True and d.get("got_evidence") is False
    assert d.get("outcome") == "scanned_clean"
    from amaterasu.eval.health_report import grade
    assert grade(events)["scanner_drive"]["status"] == "FIRED"


def test_scanner_drive_fires_for_verbose_dom_xss_class(tmp_path):
    # Fix A wiring: the hunter emits a VERBOSE free-text vuln_class
    # ("DOM XSS (client-side sink ...)"), not a canonical token. _xss_family must
    # keyword-fold it so should_drive routes the lead to a drive. Before the fold
    # the verbose string was not in SCANNER_CONFIRM_CLASSES -> should_drive False
    # -> 0 drives on exactly the good DOM-XSS search sink.
    poc = "[V] [GET] https://a.t.com/search?q=<svg onload=alert(1)> param=q"
    events = _run(
        tmp_path, dalfox_poc=poc,
        seed_cls="DOM XSS (client-side sink into jQuery html / product description rendering)")
    subs = _subsystem_events(events, "scanner_drive")
    assert subs, "a verbose DOM-XSS lead must still fold+fire scanner_drive"
    d = subs[0]["detail"]
    assert d.get("ran") is True and d.get("outcome") == "found"
    from amaterasu.eval.health_report import grade
    assert grade(events)["scanner_drive"]["status"] == "FIRED"


def test_scanner_drive_fires_when_agent_killed_the_lead(tmp_path):
    # Fix B regression guard (the REAL juice-shop 0-drive bug): the LLM hunter
    # KILLS a reflective xss lead (status=killed -- "kill weak findings fast").
    # The scanner_drive hook used to sit AFTER the killed early-return, so the
    # exact leads scanner_drive exists to back up (the ones the hunter gives up on)
    # never reached the drive -> scanner_drive fired 0 across the whole xss-run.
    # It must now run on the killed path too, before the lead is abandoned.
    killed_reply = ('```json\n{"status": "killed", '
                    '"kill_reason": "could not confirm reflection", '
                    '"surface_reached": true}\n```')
    poc = "[V] [GET] https://a.t.com/search?q=<svg onload=alert(1)> param=q"
    events = _run(tmp_path, dalfox_poc=poc, reply=killed_reply,
                  seed_cls="reflected-xss")
    subs = _subsystem_events(events, "scanner_drive")
    assert subs, "scanner_drive must fire even when the hunter KILLED the lead"
    d = subs[0]["detail"]
    assert d.get("ran") is True and d.get("outcome") == "found"
    from amaterasu.eval.health_report import grade
    assert grade(events)["scanner_drive"]["status"] == "FIRED"


def test_scanner_drive_fires_for_killed_verbose_dom_xss(tmp_path):
    # Fix A + Fix B together: a VERBOSE DOM-XSS lead that the hunter KILLS -- the
    # precise shape of the real run's lead 1. Fails on old code for BOTH reasons
    # (verbose class not folded AND killed path bypasses the hook) -> the true
    # end-to-end regression guard for this change.
    killed_reply = ('```json\n{"status": "killed", '
                    '"kill_reason": "no payload confirmed", '
                    '"surface_reached": false}\n```')
    poc = "[V] [GET] https://a.t.com/search?q=<svg onload=alert(1)> param=q"
    events = _run(
        tmp_path, dalfox_poc=poc, reply=killed_reply,
        seed_cls="DOM XSS (client-side sink into jQuery html / product description rendering)")
    subs = _subsystem_events(events, "scanner_drive")
    assert subs, "a killed verbose DOM-XSS lead must fold+fire scanner_drive"
    assert subs[0]["detail"].get("outcome") == "found"


def test_scanner_drive_fires_when_hunter_never_reached_surface(tmp_path):
    # Fix B regression guard (the 0-input bug): the hunter CLOSES the lead WITHOUT
    # claiming surface (no surface_reached key), yet scanner_drive must still fire
    # -- the drive is now decoupled from the hunter's self-reported surface and
    # re-establishes reachability via the scanner's own request. Before the fix
    # the orchestrator's G2 (_surface_reached_now) gate meant 0 drives on exactly
    # these leads, so the subsystem read DEAD on every eval.
    no_surface_reply = ('```json\n{"status": "continue", '
                        '"note": "could not reach the payload sink"}\n```')
    poc = "[V] [GET] https://a.t.com/search?q=<svg onload=alert(1)> param=q"
    # a hyphenated reflective subclass (Fix A) that never claims surface (Fix B):
    # fails on old code for BOTH reasons -> true 0-input regression guard.
    events = _run(tmp_path, dalfox_poc=poc, reply=no_surface_reply,
                  seed_cls="reflected-xss")
    subs = _subsystem_events(events, "scanner_drive")
    assert subs, "scanner_drive must fire even when the hunter never reached surface"
    d = subs[0]["detail"]
    assert d.get("ran") is True and d.get("outcome") == "found"
    from amaterasu.eval.health_report import grade
    assert grade(events)["scanner_drive"]["status"] == "FIRED"
