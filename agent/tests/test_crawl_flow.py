from amaterasu.agent import crawl as C
from amaterasu.agent.provider import FakeProvider


SNAP = '''## Latest page snapshot
uid=1_0 RootWebArea "App" url="https://app.t.com/"
  uid=1_1 heading "Dashboard" level="1"
  uid=1_2 StaticText "welcome"
  uid=1_3 link "Account" url="https://app.t.com/account"
  uid=1_4 button "Open profile"
  uid=1_5 link "Docs" url="https://external.io/docs"
  uid=1_6 button "Delete account"
'''


def _in_scope(url):
    from urllib.parse import urlparse
    h = (urlparse(url).hostname or "").lower()
    return h == "t.com" or h.endswith(".t.com")


# ── Task 1: parse_snapshot_controls + is_destructive ─────────────────────────

def test_parse_snapshot_controls_clickable_only():
    ctrls = C.parse_snapshot_controls(SNAP)
    uids = {c["uid"] for c in ctrls}
    assert uids == {"1_3", "1_4", "1_5", "1_6"}          # links+buttons; text/heading excluded
    by = {c["uid"]: c for c in ctrls}
    assert by["1_3"]["label"] == "Account" and by["1_3"]["url"] == "https://app.t.com/account"
    assert by["1_4"]["role"] == "button" and by["1_4"]["url"] == ""


def test_is_destructive_denylist():
    assert C.is_destructive("Delete account")
    assert C.is_destructive("Log out")
    assert C.is_destructive("Confirm payment")
    assert not C.is_destructive("Open profile")
    assert not C.is_destructive("Account")


# ── Task 2: plan_clicks ──────────────────────────────────────────────────────

def _controls():
    return [{"uid": "1_3", "role": "link", "label": "Account", "url": "https://app.t.com/account"},
            {"uid": "1_4", "role": "button", "label": "Open profile", "url": ""},
            {"uid": "1_6", "role": "button", "label": "Delete account", "url": ""}]


def test_plan_clicks_parses_uids_filters_destructive_and_caps():
    prov = FakeProvider(['["1_3", "1_4", "1_6", "9_9"]'])   # 1_6 destructive, 9_9 unknown
    uids = C.plan_clicks(_controls(), provider=prov, max_clicks=8)
    assert uids == ["1_3", "1_4"]                          # destructive + unknown dropped


def test_plan_clicks_respects_cap():
    prov = FakeProvider(['["1_3","1_4"]'])
    assert C.plan_clicks(_controls(), provider=prov, max_clicks=1) == ["1_3"]


def test_plan_clicks_failopen_on_provider_error():
    class Boom:
        def complete(self, *a, **k):
            raise RuntimeError("llm down")
    assert C.plan_clicks(_controls(), provider=Boom(), max_clicks=8) == []


def test_plan_clicks_empty_when_all_destructive():
    ctrls = [{"uid": "1_6", "role": "button", "label": "Delete account", "url": ""}]
    assert C.plan_clicks(ctrls, provider=FakeProvider(['["1_6"]']), max_clicks=8) == []


# ── Task 3: flow_walk ────────────────────────────────────────────────────────

def test_flow_walk_clicks_and_harvests():
    clicked = []

    def driver_fn(action, arg=None):
        if action == "snapshot":
            return SNAP
        if action == "click":
            clicked.append(arg)
            return None
        if action == "records":
            last = clicked[-1] if clicked else "none"
            return [{"method": "GET", "url": f"https://app.t.com/api/after/{last}",
                     "resource": "xhr", "status": 200}]
        return None

    prov = FakeProvider(['["1_3","1_4"]'])       # 1_5 out-of-scope link, 1_6 destructive
    eps = C.flow_walk("app.t.com", driver_fn=driver_fn, provider=prov, in_scope_fn=_in_scope)
    assert clicked == ["1_3", "1_4"]              # in-scope, non-destructive only
    paths = {e["path"] for e in eps}
    assert "/api/after/1_3" in paths and "/api/after/1_4" in paths


def test_flow_walk_failopen_no_controls():
    eps = C.flow_walk("app.t.com", driver_fn=lambda a, arg=None: "",
                      provider=FakeProvider([]), in_scope_fn=_in_scope)
    assert eps == []
