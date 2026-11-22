"""Fix A — deterministic scanner drive. For a reflective lead that reached
surface but produced no candidate, run dalfox/xsstrike via the scope-gated
runner and synthesize a never-auto-confirmed candidate. Pure, injectable deps.
"""
import pytest

from amaterasu.agent.scanner_drive import (
    should_drive,
    parse_scanner_output,
    drive,
    make_reserver,
    _xss_family,
    SCANNER_CONFIRM_CLASSES,
)


class _Res:
    def __init__(self, stdout="", returncode=0):
        self.stdout = stdout
        self.returncode = returncode
        self.ok = returncode == 0


class _Gate:
    def __init__(self, allow=True):
        self._allow = allow

    def allows(self, url):
        return self._allow


# ---- should_drive truth table ------------------------------------------------

def _lead(cls="xss", param="q", url="http://h/s?q=FUZZ"):
    return {"vuln_class": cls, "param": param, "url": url}


def _verdict(reached=True, confirmed=False):
    v = {"surface_reached": reached}
    if confirmed:
        v["candidates"] = [{"confirmed": True}]
    return v


def test_should_drive_true_for_reflective_xss_reached_no_candidate():
    assert should_drive(_lead(), _verdict(), has_budget=True) is True


def test_should_drive_false_when_class_not_scanner_backed():
    assert should_drive(_lead(cls="idor"), _verdict(), has_budget=True) is False


# Fix B — surface decoupling. REPLACES the former
# test_should_drive_false_when_surface_not_reached: gating on the hunter's
# self-reported surface_reached meant 0 drives on exactly the reflective leads
# the scanner exists to confirm (the hunter FAILED to reach surface). The drive
# must now fire regardless of surface_reached; reachability is re-established by
# the scanner's own HTTP request.
@pytest.mark.parametrize("verdict", [
    {"surface_reached": False},   # hunter reports it never reached surface
    {},                           # hunter omitted the signal entirely
])
def test_should_drive_true_despite_surface_not_reached(verdict):
    assert should_drive(_lead(), verdict, has_budget=True) is True


# Fix A — reflective xss FAMILY folding. Hyphenated reflective subclasses the
# triage/hunter emit must fold onto the param-required "xss" bucket and qualify;
# dom-xss qualifies without a param; stored-xss stays excluded.
@pytest.mark.parametrize("cls", [
    "reflected-xss", "client-side-xss", "api-xss", "api-only-xss", "xss",
])
def test_should_drive_true_for_reflective_family_with_param(cls):
    assert should_drive(_lead(cls=cls, param="q"), _verdict(), has_budget=True) is True


@pytest.mark.parametrize("cls", [
    "reflected-xss", "client-side-xss", "api-xss", "api-only-xss", "xss",
])
def test_should_drive_false_for_reflective_family_without_param(cls):
    assert should_drive(_lead(cls=cls, param=""), _verdict(), has_budget=True) is False


def test_should_drive_false_for_stored_xss():
    # a reflective scanner can't confirm a stored roundtrip -> not folded, excluded
    assert should_drive(_lead(cls="stored-xss"), _verdict(), has_budget=True) is False


# ---- Fix A: VERBOSE / free-text xss class folding (the real juice-shop leads) --
# The hunter writes editorialized vuln_class strings, not canonical tokens.
# normalize_vuln_class passes unknown tokens through verbatim (its deliberate
# no-silent-merge dedup contract), so _xss_family must keyword-fold the xss family
# itself for scanner ROUTING. These five strings are the exact vuln_class values
# from the 2026-11-22 juice-shop xss-run (scanner_drive fired 0/run).
_REAL_RUN_XSS_CLASSES = [
    # (verbose class, expected scanner bucket)
    ("DOM XSS (client-side sink into jQuery html / product description rendering)",
     "dom-xss"),
    ("stored-xss", "stored-xss"),
    ("stored XSS (product description rendered as raw HTML)", "stored-xss"),
    ("xss", "xss"),
]


@pytest.mark.parametrize("cls,expected", _REAL_RUN_XSS_CLASSES)
def test_xss_family_folds_real_run_verbose_classes(cls, expected):
    assert _xss_family(cls) == expected


@pytest.mark.parametrize("cls", [
    "DOM-based XSS", "DOM XSS via location.hash", "client side DOM xss sink",
])
def test_xss_family_dom_phrasings_fold_to_dom_xss(cls):
    assert _xss_family(cls) == "dom-xss"


@pytest.mark.parametrize("cls", [
    "reflected XSS in q param", "Cross-Site Scripting (reflected)", "XSS",
])
def test_xss_family_reflective_phrasings_fold_to_xss(cls):
    assert _xss_family(cls) == "xss"


def test_xss_family_non_xss_passes_through():
    # a non-xss verbose class is never dragged into the xss family
    assert _xss_family("idor on /api/users/{id}") == "idor on /api/users/{id}"


def test_should_drive_true_for_verbose_dom_xss_with_param():
    # lead 1 of the real run: the GOOD DOM-XSS search sink, has param `q`.
    lead = _lead(
        cls="DOM XSS (client-side sink into jQuery html / product description rendering)",
        param="q", url="http://h/#/search?q=FUZZ")
    assert should_drive(lead, _verdict(), has_budget=True) is True


def test_should_drive_false_for_verbose_stored_xss():
    # lead 3: a stored-xss phrasing must fold to stored-xss and stay EXCLUDED from
    # reflective scanner confirm (a reflective scanner can't prove a stored roundtrip).
    lead = _lead(cls="stored XSS (product description rendered as raw HTML)",
                 param="description", url="http://h/api/Products")
    assert should_drive(lead, _verdict(), has_budget=True) is False


def test_should_drive_false_for_empty_param_plain_xss():
    # lead 5: apex /||xss with an EMPTY param -> param precondition fails.
    assert should_drive(_lead(cls="xss", param=""), _verdict(), has_budget=True) is False


def test_verbose_stored_xss_never_enters_scanner_confirm_classes():
    # the folded bucket for a stored phrasing is not a scanner-confirm key
    assert _xss_family("stored XSS (raw HTML)") not in SCANNER_CONFIRM_CLASSES


def test_should_drive_true_for_dom_xss_without_param():
    # dom-xss is route-only -> exempt from the param precondition
    assert should_drive(_lead(cls="dom-xss", param=""), _verdict(), has_budget=True) is True


def test_should_drive_false_when_candidate_already_confirmed():
    assert should_drive(_lead(), _verdict(confirmed=True), has_budget=True) is False


def test_should_drive_false_without_param_for_reflected_class():
    assert should_drive(_lead(param=""), _verdict(), has_budget=True) is False


def test_should_drive_false_when_budget_exhausted():
    assert should_drive(_lead(), _verdict(), has_budget=False) is False


# ---- parse_scanner_output ----------------------------------------------------

def test_parse_verified_poc_line():
    out = "[V] [GET] http://h/s?q=<svg onload=alert(1)> param=q"
    ev = parse_scanner_output("dalfox", out)
    assert ev is not None and ev["verified"] is True and ev["tool"] == "dalfox"


def test_parse_unverified_poc_line():
    ev = parse_scanner_output("dalfox", "[POC][G][GET] http://h/s?q=payload")
    assert ev is not None and ev["verified"] is False


def test_parse_encoded_reflection_is_not_evidence():
    # correct output-encoding, not XSS -> no evidence
    ev = parse_scanner_output("dalfox", "reflected: &lt;script&gt; (encoded)")
    assert ev is None


def test_parse_clean_output_is_none():
    assert parse_scanner_output("dalfox", "no xss found\n") is None


# ---- drive -------------------------------------------------------------------

def test_drive_happy_path_returns_unconfirmed_candidate():
    reserved = {"n": 0}

    def try_reserve():
        reserved["n"] += 1
        return True

    def runner(tool, target, extra_args=()):
        return _Res(stdout="[V] [GET] http://h/s?q=<svg onload=alert(1)> param=q")

    cand = drive(_lead(), scope_gate=_Gate(True), runner_fn=runner,
                 try_reserve=try_reserve)
    assert cand is not None
    assert cand["confirmed"] is False
    assert cand["source"] == "scanner_drive"
    assert cand["vuln_class"] == "xss"
    assert reserved["n"] == 1


def test_drive_out_of_scope_blocks_before_reserve_and_run():
    calls = {"reserve": 0, "run": 0}

    def try_reserve():
        calls["reserve"] += 1
        return True

    def runner(tool, target, extra_args=()):
        calls["run"] += 1
        return _Res(stdout="[V] x")

    cand = drive(_lead(url="http://evil/s?q=FUZZ"), scope_gate=_Gate(False),
                 runner_fn=runner, try_reserve=try_reserve)
    assert cand is None
    assert calls == {"reserve": 0, "run": 0}   # fail-closed before anything


def test_drive_budget_denied_runs_nothing():
    calls = {"run": 0}

    def runner(tool, target, extra_args=()):
        calls["run"] += 1
        return _Res(stdout="[V] x")

    cand = drive(_lead(), scope_gate=_Gate(True), runner_fn=runner,
                 try_reserve=lambda: False)
    assert cand is None
    assert calls["run"] == 0


def test_xss_class_maps_to_dalfox_first():
    assert SCANNER_CONFIRM_CLASSES["xss"][0] == "dalfox"


# ---- drive outcome record (ran-vs-broke telemetry, wiring doctrine) ----------

def test_drive_records_found_outcome():
    rec: dict = {}
    def runner(tool, target, extra=()):
        return _Res(stdout="[V] [GET] http://h/s?q=<svg onload=alert(1)> param=q")
    cand = drive(_lead(), scope_gate=_Gate(True), runner_fn=runner,
                 try_reserve=lambda: True, record=rec)
    assert cand is not None
    assert rec["outcome"] == "found"
    assert rec["ran"] is True and rec["got_evidence"] is True


def test_drive_records_scanned_clean_when_scanner_ran_but_no_hit():
    rec: dict = {}
    def runner(tool, target, extra=()):
        return _Res(stdout="no xss found\n")
    cand = drive(_lead(), scope_gate=_Gate(True), runner_fn=runner,
                 try_reserve=lambda: True, record=rec)
    assert cand is None
    assert rec["outcome"] == "scanned_clean"      # distinct from a gate refusal
    assert rec["ran"] is True and rec["got_evidence"] is False


def test_drive_records_scope_denied_without_running():
    rec: dict = {}
    cand = drive(_lead(url="http://evil/s?q=1"), scope_gate=_Gate(False),
                 runner_fn=lambda *a, **k: _Res("[V] x"),
                 try_reserve=lambda: True, record=rec)
    assert cand is None
    assert rec["outcome"] == "scope_denied" and rec["ran"] is False


def test_drive_records_budget_denied():
    rec: dict = {}
    cand = drive(_lead(), scope_gate=_Gate(True),
                 runner_fn=lambda *a, **k: _Res("[V] x"),
                 try_reserve=lambda: False, record=rec)
    assert cand is None
    assert rec["outcome"] == "budget_denied" and rec["ran"] is False


def test_drive_records_broke_when_runner_refused_the_run():
    # a ToolResult whose own scope/confirm gate refused (ran=False) is NOT a clean
    # scan -- it must surface as broke so a runner-side refusal can't masquerade as
    # "scanned, found nothing". This is the exact juice-shop dead path (the runner
    # rejected the loopback-IP URL -> ran=False -> zero stdout).
    rec: dict = {}
    class _Refused:
        stdout = ""
        ran = False
    cand = drive(_lead(), scope_gate=_Gate(True),
                 runner_fn=lambda t, u, e=(): _Refused(),
                 try_reserve=lambda: True, record=rec)
    assert cand is None
    assert rec["outcome"] == "error" and rec["ran"] is False
    assert rec.get("error")


def test_drive_records_error_when_runner_raises():
    # a tool that raises is a BREAK, not a clean scan -> outcome "error", no cand
    rec: dict = {}

    def runner(tool, target, extra=()):
        raise RuntimeError("tool crashed")

    cand = drive(_lead(), scope_gate=_Gate(True), runner_fn=runner,
                 try_reserve=lambda: True, record=rec)
    assert cand is None
    assert rec["outcome"] == "error" and rec["ran"] is False
    assert rec.get("error")


def test_drive_exercises_real_loopback_scope_fix():
    # Pins 03d7c6d end-to-end: a runner_fn built from the REAL
    # scope_check_from_patterns(["localhost"]) must NOT refuse a loopback-IP URL
    # (127.0.0.1 <-> localhost equivalence). Before the fix the runner returned
    # ran=False on this exact URL, so scanner_drive read it as a break and never
    # confirmed. Now the scan RANs (res.ran=True) and evidence flows.
    from amaterasu.arsenal.runner import scope_check_from_patterns
    check = scope_check_from_patterns(["localhost"])   # real shipped code path

    class _RunRes:
        def __init__(self, ran, stdout=""):
            self.ran = ran
            self.stdout = stdout
            self.stderr = "" if ran else "OUT-OF-SCOPE"

    def runner(tool, target, extra=()):
        if not check(target):                 # mirror the runner's own scope gate
            return _RunRes(False)
        return _RunRes(True, stdout="[V] [GET] %s param=x" % target)

    lead = {"vuln_class": "reflected-xss", "param": "x",
            "url": "http://127.0.0.1:3005/x?x=FUZZ"}
    rec: dict = {}
    cand = drive(lead, scope_gate=_Gate(True), runner_fn=runner,
                 try_reserve=lambda: True, record=rec)
    assert rec["ran"] is True                  # NOT an OUT-OF-SCOPE refusal
    assert cand is not None and cand["source"] == "scanner_drive"


# ---- make_reserver (concurrency / budget) ------------------------------------

def test_make_reserver_budget_cap_under_threads():
    import threading
    from amaterasu.agent.scanner_drive import make_reserver
    _, reserve = make_reserver(2)
    results = []
    lock = threading.Lock()

    def worker(i):
        r = reserve(f"lead-{i}")
        with lock:
            results.append(r)

    ts = [threading.Thread(target=worker, args=(i,)) for i in range(10)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert sum(results) == 2        # exactly the budget granted, no double-spend


def test_make_reserver_one_drive_per_lead():
    has_budget, reserve = make_reserver(5)
    assert reserve("lead-x") is True
    assert reserve("lead-x") is False      # same lead never drives twice
    assert has_budget() is True


def test_make_reserver_zero_budget_refuses():
    has_budget, reserve = make_reserver(0)
    assert has_budget() is False
    assert reserve("lead-x") is False


# ---- I1: ROE policy gate (tool_allowed) --------------------------------------

def test_drive_skips_policy_denied_tool():
    ran = []

    def runner(tool, target, extra_args=()):
        ran.append(tool)
        return _Res(stdout="[V] [GET] http://h/s?q=<svg onload=alert(1)> param=q")

    # dalfox denied by ROE -> falls through to xsstrike (allowed)
    cand = drive(_lead(), scope_gate=_Gate(True), runner_fn=runner,
                 try_reserve=lambda: True,
                 tool_allowed=lambda t: t != "dalfox")
    assert ran == ["xsstrike"]
    assert cand is not None


def test_drive_all_tools_denied_runs_nothing_no_reserve():
    calls = {"run": 0, "reserve": 0}

    def runner(tool, target, extra_args=()):
        calls["run"] += 1
        return _Res(stdout="[V] x")

    def reserve():
        calls["reserve"] += 1
        return True

    cand = drive(_lead(), scope_gate=_Gate(True), runner_fn=runner,
                 try_reserve=reserve, tool_allowed=lambda t: False)
    assert cand is None
    assert calls == {"run": 0, "reserve": 0}
