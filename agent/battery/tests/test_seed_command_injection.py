"""Seed tests for the command-injection / RCE battery class.

RCE/command-injection is the #1 impact tier. It gets TWO deterministic,
FP=0 oracles, both reusing primitives already wired for other classes:

  * oob-dns   -> `oob` oracle: an UNGUESSABLE per-lead token is injected into a
                 benign shell callout (nslookup/curl/ping of the collaborator);
                 confirmation is that exact token observed OUT OF BAND at the
                 collaborator -- never reflection of the payload in the body.
  * time-sleep-> `time` oracle: `sleep N` / `ping -c N` differential against a
                 measured baseline, re-tested to kill jitter false positives.

The decisive FP-safety property, asserted below: neither oracle ever consults
the response body for the payload string, so an app that merely ECHOES the
payload can never mint a confirm.
"""

from pathlib import Path

from amaterasu.agent.battery import executor as ex
from amaterasu.agent.battery.loader import load_templates, match_templates
from amaterasu.agent.battery.oracle import NullCollaborator, evaluate
from amaterasu.agent.battery.payloads import resolve
from amaterasu.agent.battery.schema import OracleSpec
from amaterasu.agent.payload_gate import check as gate_check

CMD_DIR = Path(__file__).resolve().parent.parent / "templates" / "command-injection"

# All six injection contexts the task requires coverage of.
_CONTEXTS = (";", "|", "$(", "`", "&&", "\n")
# OS / command variants.
_COMMANDS = ("nslookup", "curl", "ping")


class _HitCollaborator:
    """A collaborator that observed exactly the per-lead token `want`."""

    def __init__(self, want):
        self.want = want

    def new_token(self):
        return (self.want, f"{self.want}.oob.example")

    def polled(self, token):
        return token == self.want


# --- loading / schema -------------------------------------------------------


def test_command_injection_templates_load():
    ts = load_templates(CMD_DIR)
    ids = {t.id for t in ts}
    assert {"command-injection-oob", "command-injection-time"} <= ids
    assert all(t.vuln_class == "command-injection" for t in ts)
    # binds to the corpus `rce` param bucket (there is no `command-injection`
    # param_patterns bucket) so corpus-ranked RCE endpoints reach these.
    assert all("rce" in t.match.class_profile for t in ts)


def test_payload_refs_resolve():
    for t in load_templates(CMD_DIR):
        out = resolve(t.send, marker="deadbeefcafe")
        assert out
        # the per-lead marker is really substituted into the OOB payload.
        if t.id == "command-injection-oob":
            assert "deadbeefcafe" in out
            assert "{{marker}}" not in out and "{{rand_marker}}" not in out


def test_oob_payload_covers_contexts_and_os_variants():
    t = next(t for t in load_templates(CMD_DIR) if t.id == "command-injection-oob")
    payload = resolve(t.send, marker="tok0")
    for ctx in _CONTEXTS:
        assert ctx in payload, f"OOB payload missing context {ctx!r}"
    assert any(cmd in payload for cmd in _COMMANDS)


def test_time_template_covers_sleep_and_ping_within_cap():
    t = next(t for t in load_templates(CMD_DIR) if t.id == "command-injection-time")
    base = resolve(t.send, marker="m")
    confirms = [c.get("payload", "") for c in t.oracle.confirm]
    allp = " ".join([base] + confirms)
    assert "sleep" in allp
    assert "ping" in allp
    # every sent payload is benign (passes the fail-closed payload gate).
    assert gate_check(base) is None, f"base payload gated: {gate_check(base)!r}"
    for c in confirms:
        assert gate_check(c) is None, f"confirm payload gated: {c!r} -> {gate_check(c)!r}"


def test_oob_payload_is_benign_passes_gate():
    t = next(t for t in load_templates(CMD_DIR) if t.id == "command-injection-oob")
    assert gate_check(resolve(t.send, marker="abc123")) is None


# --- oracle routing + FP safety ---------------------------------------------


def test_oob_weak_without_collaborator():
    """No collaborator wired -> the OOB oracle is a weak signal, never EVIDENCE
    (identical convention to ssrf/url-param)."""
    t = next(t for t in load_templates(CMD_DIR) if t.id == "command-injection-oob")
    resp = {"status": 200, "headers": {}, "body": ""}
    r = evaluate(t.oracle, baseline=None, responses=[resp], marker="tok",
                 collaborator=NullCollaborator())
    assert r.tier != "strong"


def test_oob_strong_only_on_out_of_band_token():
    t = next(t for t in load_templates(CMD_DIR) if t.id == "command-injection-oob")
    resp = {"status": 200, "headers": {}, "body": ""}
    r = evaluate(t.oracle, baseline=None, responses=[resp], marker="tok",
                 collaborator=_HitCollaborator("tok"))
    assert r.hit and r.tier == "strong"


def test_oob_reflection_of_payload_never_confirms():
    """FP-SAFETY CORE: even if the whole payload (token included) is echoed back
    in the response body, with NO out-of-band callback the OOB oracle stays
    weak. Reflection cannot mint a confirm."""
    t = next(t for t in load_templates(CMD_DIR) if t.id == "command-injection-oob")
    echoed = {"status": 200, "headers": {},
              "body": "error: ;nslookup tok.oob; : command not found (tok)"}
    r = evaluate(t.oracle, baseline=None, responses=[echoed], marker="tok",
                 collaborator=NullCollaborator())
    assert r.tier != "strong"


def test_time_strong_needs_two_confirms_over_baseline():
    t = next(t for t in load_templates(CMD_DIR) if t.id == "command-injection-time")
    base = {"elapsed_ms": 40}
    slow = {"elapsed_ms": 5300}
    r = evaluate(t.oracle, baseline=base, responses=[slow, slow], marker=None)
    assert r.hit and r.tier == "strong"


def test_time_single_slow_is_only_weak_jitter():
    t = next(t for t in load_templates(CMD_DIR) if t.id == "command-injection-time")
    base = {"elapsed_ms": 40}
    r = evaluate(t.oracle, baseline=base, responses=[{"elapsed_ms": 5300},
                                                     {"elapsed_ms": 42}], marker=None)
    assert r.tier != "strong"


def test_time_no_delay_is_none_even_if_payload_echoed():
    """FP-SAFETY: a fast response that echoes the sleep payload is NOT a hit --
    the time oracle judges latency only, never the body."""
    t = next(t for t in load_templates(CMD_DIR) if t.id == "command-injection-time")
    base = {"elapsed_ms": 40}
    echoed = {"elapsed_ms": 45, "body": ";sleep 5; : not found"}
    r = evaluate(t.oracle, baseline=base, responses=[echoed, echoed], marker=None)
    assert not r.hit and r.tier == "none"


# --- end-to-end through the executor ----------------------------------------


def _endpoint(param="cmd"):
    return [{"method": "GET", "path": "/run", "params": [param], "url": "http://h/run"}]


def test_executor_mints_unguessable_token_into_payload_and_oracle():
    """to_scenarios mints a fresh per-lead canary, substitutes it into the OOB
    payload AND sets it as the oracle marker -- one token, both places."""
    t = next(t for t in load_templates(CMD_DIR) if t.id == "command-injection-oob")
    matched = match_templates([t], host_tech={}, endpoints=_endpoint())
    scenarios = ex.to_scenarios(matched, base_url="http://h",
                                marker_fn=lambda: "f00dbabef00d")
    assert scenarios
    sc = scenarios[0]
    assert sc.marker == "f00dbabef00d"
    assert "f00dbabef00d" in sc.payload


def test_executor_oob_end_to_end_strong_on_callback():
    t = next(t for t in load_templates(CMD_DIR) if t.id == "command-injection-oob")
    matched = match_templates([t], host_tech={}, endpoints=_endpoint())
    scenarios = ex.to_scenarios(matched, base_url="http://h",
                                marker_fn=lambda: "cafe1234beef")
    calls = []

    def send_fn(method, url, headers, body):
        calls.append(url)
        # app echoes the payload (would fool a reflection oracle) but the real
        # proof is the out-of-band callback below.
        return {"status": 200, "headers": {}, "body": url}

    # collaborator that observed the exact minted canary
    results = ex.run(scenarios, send_fn=send_fn, in_scope=["h"], max_scenarios=50,
                     collaborator=_HitCollaborator("cafe1234beef"))
    strong = [r for r in results if r["oracle"].tier == "strong"]
    assert strong and strong[0]["vuln_class"] == "command-injection"


def test_executor_oob_end_to_end_weak_without_callback():
    t = next(t for t in load_templates(CMD_DIR) if t.id == "command-injection-oob")
    matched = match_templates([t], host_tech={}, endpoints=_endpoint())
    scenarios = ex.to_scenarios(matched, base_url="http://h")

    def send_fn(method, url, headers, body):
        return {"status": 200, "headers": {}, "body": url}  # echoes payload

    results = ex.run(scenarios, send_fn=send_fn, in_scope=["h"], max_scenarios=50,
                     collaborator=NullCollaborator())
    assert results
    assert all(r["oracle"].tier != "strong" for r in results)


def test_executor_time_end_to_end_differential():
    """A real timing vuln: baseline fast, sleep/ping payloads slow -> strong.
    The fake returns latency keyed off the payload content, so no real sleep
    runs in the test."""
    t = next(t for t in load_templates(CMD_DIR) if t.id == "command-injection-time")
    matched = match_templates([t], host_tech={}, endpoints=_endpoint())
    scenarios = ex.to_scenarios(matched, base_url="http://h")

    def send_fn(method, url, headers, body):
        slow = ("sleep" in url) or ("ping" in url) or ("%0" in url and "leep" in url)
        return {"status": 200, "headers": {}, "body": "ok",
                "elapsed_ms": 5300 if slow else 35}

    results = ex.run(scenarios, send_fn=send_fn, in_scope=["h"], max_scenarios=50)
    assert any(r["oracle"].tier == "strong" and r["vuln_class"] == "command-injection"
               for r in results)


def test_executor_time_no_differential_not_strong():
    """Constant latency (a slow-but-uniform endpoint) is never a timing hit --
    the baseline differential kills it."""
    t = next(t for t in load_templates(CMD_DIR) if t.id == "command-injection-time")
    matched = match_templates([t], host_tech={}, endpoints=_endpoint())
    scenarios = ex.to_scenarios(matched, base_url="http://h")

    def send_fn(method, url, headers, body):
        return {"status": 200, "headers": {}, "body": "ok", "elapsed_ms": 5300}

    results = ex.run(scenarios, send_fn=send_fn, in_scope=["h"], max_scenarios=50)
    assert all(r["oracle"].tier != "strong" for r in results)
