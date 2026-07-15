from amaterasu.eval.miss_report import categorize_misses, render_miss_md


def _events(*evs):
    return list(evs)


def test_not_seen_when_no_lead_covers_it():
    ch = [{"name": "reflected-xss", "solved": False, "vuln_class": "xss"}]
    misses = categorize_misses(events=[], state={"surface": []}, challenges=ch)
    assert misses[0]["category"] == "not-seen"


def test_dispatched_no_candidate_attaches_reasoning():
    ch = [{"name": "reflected-xss", "solved": False, "vuln_class": "xss"}]
    evs = _events(
        {"type": "hunt_verdict", "detail": {"vuln_class": "xss", "outcome": "killed",
         "payloads_tried": ["<script>"], "surface_reached": True,
         "why_no_candidate": "reflected but sanitized"}})
    misses = categorize_misses(events=evs, state={"surface": [{"vuln_class": "xss"}]},
                               challenges=ch)
    m = misses[0]
    assert m["category"] == "dispatched-no-candidate"
    assert "sanitized" in m["reason"]


def test_candidate_rejected_when_finding_unconfirmed():
    ch = [{"name": "login-admin", "solved": False, "vuln_class": "sqli"}]
    evs = _events(
        {"type": "finding", "detail": {"vuln_class": "sqli", "confirmed": False}},
        {"type": "decision", "phase": "validate", "detail": {"vuln_class": "sqli",
         "reason": "no cross-account replay"}})
    misses = categorize_misses(events=evs, state={"surface": [{"vuln_class": "sqli"}]},
                               challenges=ch)
    assert misses[0]["category"] == "candidate-rejected"


def test_solved_challenge_is_not_a_miss():
    ch = [{"name": "login-admin", "solved": True, "vuln_class": "sqli"}]
    assert categorize_misses(events=[], state={"surface": []}, challenges=ch) == []


def test_render_md_has_rollup_and_rows():
    misses = [{"challenge": "reflected-xss", "vuln_class": "xss",
               "category": "dispatched-no-candidate", "reason": "sanitized"}]
    md = render_miss_md(misses)
    assert "reflected-xss" in md and "dispatched-no-candidate" in md
    assert "## " in md  # has a rollup header
