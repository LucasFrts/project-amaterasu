"""Mass-assignment -> differential authz-replay confirmation.

The mass-assignment battery probe (`iiv-privileged-field`) sets a privileged
field (`role`/`isAdmin`/`admin`) on the agent's OWN object and the
`invalid-accepted` oracle confirms the field was ACCEPTED/persisted -- NOT that
authorization actually CHANGED. These tests pin the chaining confirmation in
`impact_validation.mass_assign_differential`, which mirrors the JWT
`forge_differential` FP-safety contract but on a TEMPORAL differential (same
agent identity, pre-escalation read vs post-escalation read of a privileged
endpoint):

  * pre 403 (denied), post 200 privileged        => CONFIRM (strong)
  * pre 200, post 200 SAME body (authz unchanged) => NO confirm
  * post read itself denied (escalation bought nothing) => NO confirm
  * escalating write rejected / not performed      => NO confirm (None)
  * pre read never established (refused)            => NO confirm (None)
  * "2xx on the PATCH" / field accepted alone       => NEVER a confirm
"""
from amaterasu.agent import impact_validation as iv


class _Gate:
    def allows(self, _url):
        return True


def _cand():
    # The privileged READ target (an admin-only resource), distinct from the
    # write endpoint the mass-assignment probe mutated.
    return {"vuln_class": "mass-assignment", "url": "https://h.t/api/admin/users",
            "method": "GET"}


def _identity():
    return {"name": "eval-user-a", "headers": {"Cookie": "session=own"},
            "origin_apex": "h.t"}


def _temporal_send(*, pre_resp, post_resp):
    """A send_fn whose privileged-endpoint response flips once the escalating
    write has run. `state["escalated"]` is toggled by the injected escalate_fn."""
    state = {"escalated": False}

    def send(method, url, headers, body):
        return dict(post_resp if state["escalated"] else pre_resp)

    return send, state


def _escalate_fn(state, *, ok=True):
    def run():
        state["escalated"] = True
        return ok  # truthy == the privileged-field minimal-write was accepted
    return run


# --- the FP-safe differential -----------------------------------------------

def test_confirms_when_escalation_unlocks_privilege():
    send, state = _temporal_send(
        pre_resp={"status": 403, "headers": {}, "body": "forbidden"},
        post_resp={"status": 200, "headers": {}, "body": '{"users":["a","b"],"admin":true}'})
    res = iv.mass_assign_differential(
        _cand(), identity=_identity(), escalate_fn=_escalate_fn(state),
        scope_gate=_Gate(), send_fn=send)
    assert res and res["ran"] and res["mass_assign"]
    assert res["top"]["confidence"] == "strong"
    assert res["top"]["vuln_class"] == "mass-assignment"


def test_no_confirm_when_authz_unchanged():
    # field accepted (write ran) but the privileged endpoint returns the SAME
    # body before and after -> authorization did not change -> FP-safe.
    same = {"status": 200, "headers": {}, "body": '{"profile":"your own data"}'}
    send, state = _temporal_send(pre_resp=same, post_resp=dict(same))
    res = iv.mass_assign_differential(
        _cand(), identity=_identity(), escalate_fn=_escalate_fn(state),
        scope_gate=_Gate(), send_fn=send)
    assert res and res["ran"]
    assert res["top"]["confidence"] == "none"


def test_no_confirm_when_post_itself_denied():
    # the escalation bought nothing: the privileged endpoint still denies.
    send, state = _temporal_send(
        pre_resp={"status": 403, "headers": {}, "body": "forbidden"},
        post_resp={"status": 403, "headers": {}, "body": "forbidden"})
    res = iv.mass_assign_differential(
        _cand(), identity=_identity(), escalate_fn=_escalate_fn(state),
        scope_gate=_Gate(), send_fn=send)
    assert res and res["ran"]
    assert res["top"]["confidence"] == "none"


def test_no_confirm_when_write_rejected():
    # escalate_fn reports the privileged-field write was NOT accepted -> there is
    # no escalation to confirm. Returns None (could not run), never a strong.
    send, state = _temporal_send(
        pre_resp={"status": 403, "headers": {}, "body": "forbidden"},
        post_resp={"status": 200, "headers": {}, "body": '{"admin":true}'})
    res = iv.mass_assign_differential(
        _cand(), identity=_identity(), escalate_fn=_escalate_fn(state, ok=False),
        scope_gate=_Gate(), send_fn=send)
    assert res is None


def test_no_escalate_fn_returns_none():
    send, _ = _temporal_send(
        pre_resp={"status": 403, "headers": {}, "body": "no"},
        post_resp={"status": 200, "headers": {}, "body": "yes"})
    res = iv.mass_assign_differential(
        _cand(), identity=_identity(), escalate_fn=None,
        scope_gate=_Gate(), send_fn=send)
    assert res is None


def test_no_confirm_when_pre_not_established():
    # the pre-escalation read is refused -> the differential is untestable ->
    # must NOT confirm (never a false strong on a half-measured differential).
    def send(method, url, headers, body):
        return {"refused": "egress-down"}
    res = iv.mass_assign_differential(
        _cand(), identity=_identity(), escalate_fn=_escalate_fn({"escalated": False}),
        scope_gate=_Gate(), send_fn=send)
    assert res is None


def test_out_of_scope_returns_none():
    class Deny:
        def allows(self, _url):
            return False
    send, state = _temporal_send(
        pre_resp={"status": 403, "headers": {}, "body": "no"},
        post_resp={"status": 200, "headers": {}, "body": "yes"})
    res = iv.mass_assign_differential(
        _cand(), identity=_identity(), escalate_fn=_escalate_fn(state),
        scope_gate=Deny(), send_fn=send)
    assert res is None


def test_priv_cand_overrides_read_target():
    # When a distinct privileged endpoint is supplied, the differential reads IT,
    # not the mass-assignment write target.
    seen = {"urls": []}

    def send(method, url, headers, body):
        seen["urls"].append(url)
        if any("admin" in u for u in seen["urls"]) and len(seen["urls"]) > 1:
            return {"status": 200, "headers": {}, "body": '{"all_users":1}'}
        return {"status": 403, "headers": {}, "body": "forbidden"}

    state = {"escalated": False}
    # flip after first read so the second (post) read differs
    def esc():
        state["escalated"] = True
        return True

    def send2(method, url, headers, body):
        seen["urls"].append(url)
        return ({"status": 200, "headers": {}, "body": '{"all_users":1}'}
                if state["escalated"]
                else {"status": 403, "headers": {}, "body": "forbidden"})

    priv = {"vuln_class": "mass-assignment", "url": "https://h.t/api/admin/panel",
            "method": "GET"}
    write_cand = {"vuln_class": "mass-assignment", "url": "https://h.t/api/users/me",
                  "method": "PATCH"}
    res = iv.mass_assign_differential(
        write_cand, identity=_identity(), escalate_fn=esc, priv_cand=priv,
        scope_gate=_Gate(), send_fn=send2)
    assert res and res["ran"] and res["top"]["confidence"] == "strong"
    assert all("admin/panel" in u for u in seen["urls"])
