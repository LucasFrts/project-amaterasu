"""A run rejected two legitimate XSS payloads with rule `out_of_scope_request`.
Reproducing the gate showed the scope check passes for a well-formed request to
the in-scope host — the real cause was a scenario whose `request` had no parseable
request line, which the fail-closed path reports under the same label.

The label sent the reader hunting a scope bug that did not exist, and the event
carried no request to check against. Distinct reasons, and the request head in
the event."""
from __future__ import annotations

from amaterasu.agent.payload_forge import (NO_DESTINATION_RULE, OUT_OF_SCOPE_RULE,
                                           scope_filter)

_GOOD = ("POST /rest/products/search?q=1 HTTP/1.1\n"
         "Host: localhost:3000\n\n{}")
_OFFSITE = ("POST /x HTTP/1.1\n"
            "Host: evil.example.com\n\n{}")


def test_a_well_formed_in_scope_request_is_allowed():
    allowed, rejected = scope_filter([{"request": _GOOD, "payload": "'"}], ["localhost"])
    assert len(allowed) == 1 and rejected == []


def test_an_off_host_request_is_still_rejected_as_out_of_scope():
    allowed, rejected = scope_filter([{"request": _OFFSITE, "payload": "'"}], ["localhost"])
    assert allowed == []
    assert rejected[0][1] == OUT_OF_SCOPE_RULE


def test_an_unparseable_request_gets_its_own_reason():
    # Still dropped (fail-closed), but no longer misreported as a scope violation.
    bad = {"request": "<img src=x onerror=alert(1)>", "payload": "<img src=x>"}
    allowed, rejected = scope_filter([bad], ["localhost"])
    assert allowed == []
    assert rejected[0][1] == NO_DESTINATION_RULE


def test_a_request_with_no_host_anywhere_is_no_destination():
    bad = {"request": "GET /only/a/path HTTP/1.1\n\n", "payload": "x"}
    allowed, rejected = scope_filter([bad], ["localhost"])
    assert rejected[0][1] == NO_DESTINATION_RULE


def test_a_scenario_without_a_request_still_passes_through():
    allowed, rejected = scope_filter([{"payload": "'"}], ["localhost"])
    assert len(allowed) == 1 and rejected == []
