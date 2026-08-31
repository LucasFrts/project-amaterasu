"""pivots fired 26 times in one run with found=0, accepted=0 every time.
pivots.from_agent reads `reply_data["pivots"]`, but the hunt prompt's reply schema
never asked for that field — the deterministic consumer was wired to a producer
that was never told to produce. The other source (extract_pivots) only scans
candidate response bodies, which are empty on exactly the leads that most need a
pivot."""
from __future__ import annotations

from amaterasu.agent.orchestrator import _hunt_body
from amaterasu.agent.pivots import from_agent, make_lead


def _body():
    return _hunt_body({"url": "http://localhost:3000/api/x", "host": "localhost",
                       "param": "id", "vuln_class": "idor"})


def test_the_reply_schema_asks_for_pivots():
    body = _body()
    assert "pivots" in body


def test_the_asked_shape_is_the_one_from_agent_parses():
    # The prompt must name the exact keys from_agent reads, or the array comes back
    # in some other shape and silently yields nothing again.
    body = _body()
    for key in ("url", "vuln_class"):
        assert key in body
    parent = make_lead(url="http://localhost:3000/api/x", host="localhost",
                       param="id", vuln_class="idor", case="seed", depth=0)
    leads = from_agent({"pivots": [{"url": "http://localhost:3000/api/y",
                                    "param": "uid", "vuln_class": "idor"}]}, parent)
    assert len(leads) == 1
    assert leads[0].url.endswith("/api/y") and leads[0].depth == parent.depth + 1


def test_pivots_are_optional_so_a_focused_hunt_is_not_derailed():
    # The lead-discipline instruction ("this lead only") must survive: pivots are
    # reported, never chased mid-hunt.
    body = _body()
    assert "this lead only" in body.lower()


def test_pivots_are_read_from_an_array_reply():
    """The real reply shape: a JSON array of candidates with a trailing pivots
    element. A dict-only reader is why this never fired in production."""
    parent = make_lead(url="http://localhost:3000/api/x", host="localhost",
                       param="id", vuln_class="idor", case="seed", depth=0)
    reply = [
        {"vuln_class": "idor", "url": "http://localhost:3000/api/x", "poc": "..."},
        {"pivots": [{"url": "http://localhost:3000/api/y", "param": "uid",
                     "vuln_class": "idor"}]},
    ]
    leads = from_agent(reply, parent)
    assert [l.url for l in leads] == ["http://localhost:3000/api/y"]


def test_a_reply_with_no_pivots_yields_none_and_never_raises():
    parent = make_lead(url="http://h/x", host="h", param="", vuln_class="xss",
                       case="seed", depth=0)
    for reply in ([], [{"vuln_class": "xss"}], {}, None, "not json"):
        assert from_agent(reply, parent) == []
