# SP2 Slice 4 — Bounded LLM Flow-Walk (Implementation Plan)

> **STATUS: ✅ COMPLETE (2026-07-07).** `parse_snapshot_controls`, `is_destructive`,
> `plan_clicks`, `flow_walk` in `agent/crawl.py`; `FLOW_WALK_MAX_CLICKS` in config;
> `agent/tests/test_crawl_flow.py` (8 tests). Full agent suite green (483). Closes
> SP2's harvest story. Live browser snapshot/click wiring lands with the Slice-1
> driver seam.

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development or superpowers:executing-plans. Steps use `- [ ]`.

**Goal:** The one judgment step of SP2 — an LLM picks which in-scope links/buttons to click to reach the authenticated surface (panel, profile, stream room, account) that a plain `<a href>` crawl misses (SPA buttons, JS-router links). It emits a **bounded click plan** (a list of `take_snapshot` UIDs), executed deterministically; after each click the Slice-1 harvest runs. Read-only, deny-list destructive controls, fail-open to the deterministic crawl.

**Architecture:** `agent/crawl.py` gains `parse_snapshot_controls` (clickable `{uid, role, label, url}` from `take_snapshot` text), `is_destructive` (deny-list), `plan_clicks` (prompt the injected `provider`, parse UIDs, filter destructive/unknown, cap), and `flow_walk` (snapshot → plan → click+harvest via the injected `driver_fn`, fail-open). `agent/config.py` gets `FLOW_WALK_MAX_CLICKS`. The LLM is the existing `LLMProvider` (`provider.complete`); unit tests use `FakeProvider`. No hunt-loop change — flow-walk just yields more harvested endpoints for Slice-2's surface conversion.

**Tech Stack:** Python 3.10, pytest. No new deps.

**Parent spec:** `docs/superpowers/specs/2026-07-07-sp2-deep-crawl-endpoint-harvest-design.md` §3.4 + §4 + §6.3. **Slice 4 of 4.** Depends on Slice 1 (`crawl_host`/`harvest_endpoints`) — DONE.

## Global Constraints

- **One bounded LLM step, fail-open:** any provider error / no controls / empty plan ⇒ `[]`, the deterministic crawl stands. Never raises.
- **Read-only ROE (§6.3):** the flow-walk clicks only; it never submits forms (beyond the already-completed login) and never clicks destructive controls (deny-list: delete/remove/pay/buy/confirm/logout/sign out/deactivate/cancel/transfer/close account).
- **Bounded (§4):** ≤ `FLOW_WALK_MAX_CLICKS` (8) clicks per plan; the per-run plan budget (`max(1, ceil(hosts/3))`, one flow-walk per host) is caller-computed. Budgets are code constants, never LLM.
- **Scope-gate:** a control whose link `url` is out of scope is dropped before the LLM sees it; harvested records pass the existing `in_scope_fn`.
- take_snapshot line format (verified live): `uid=<UID> <Role> "<label>" [url="..."]`, indented tree. Clickable roles: link, button, menuitem, tab.

## File Structure

- `agent/crawl.py` — MODIFY. Add `parse_snapshot_controls`, `is_destructive`, `plan_clicks`, `flow_walk`.
- `agent/tests/test_crawl_flow.py` — NEW. Parser + deny-list + plan (FakeProvider) + flow-walk orchestration + fail-open tests.
- `agent/config.py` — MODIFY. Add `FLOW_WALK_MAX_CLICKS = 8`.

---

### Task 1: `parse_snapshot_controls` + `is_destructive`

- [ ] **Step 1: Failing tests** (`agent/tests/test_crawl_flow.py`):

```python
from amaterasu.agent import crawl as C


SNAP = '''## Latest page snapshot
uid=1_0 RootWebArea "App" url="https://app.t.com/"
  uid=1_1 heading "Dashboard" level="1"
  uid=1_2 StaticText "welcome"
  uid=1_3 link "Account" url="https://app.t.com/account"
  uid=1_4 button "Open profile"
  uid=1_5 link "Docs" url="https://external.io/docs"
  uid=1_6 button "Delete account"
'''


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
```

- [ ] **Step 2: Run — FAIL.**  `cd amaterasu && python3 -m pytest agent/tests/test_crawl_flow.py -v`
- [ ] **Step 3: Implement** in `agent/crawl.py`:

```python
_CLICKABLE_ROLES = ("link", "button", "menuitem", "tab")
_SNAP_LINE = re.compile(r'uid=(\S+)\s+(\w+)\s+"([^"]*)"(?:.*?url="([^"]*)")?')
_DESTRUCTIVE = ("delete", "remove", "pay", "purchase", "buy", "confirm", "logout",
                "log out", "sign out", "deactivate", "cancel", "unsubscribe",
                "transfer", "close account", "send money")


def parse_snapshot_controls(snapshot_text: str) -> list[dict]:
    """Clickable controls {uid, role, label, url} from a take_snapshot tree. Only
    link/button/menuitem/tab roles (text/headings excluded)."""
    out: list[dict] = []
    for line in (snapshot_text or "").splitlines():
        m = _SNAP_LINE.search(line)
        if not m:
            continue
        uid, role, label, url = m.group(1), m.group(2).lower(), m.group(3), m.group(4) or ""
        if role in _CLICKABLE_ROLES:
            out.append({"uid": uid, "role": role, "label": label, "url": url})
    return out


def is_destructive(label: str) -> bool:
    low = (label or "").lower()
    return any(tok in low for tok in _DESTRUCTIVE)
```

- [ ] **Step 4: Run — PASS.**
- [ ] **Step 5: Commit** (`feat(crawl): take_snapshot control parser + destructive deny-list`).

---

### Task 2: `plan_clicks` — the bounded LLM step

- [ ] **Step 1: Add the config constant.** In `agent/config.py` (next to the `CRAWL_*` block):

```python
FLOW_WALK_MAX_CLICKS = 8       # SP2 §4: max clicks per LLM flow-walk plan (per host)
```

- [ ] **Step 2: Append failing tests:**

```python
from amaterasu.agent.provider import FakeProvider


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
```

- [ ] **Step 3: Run — FAIL.**
- [ ] **Step 4: Implement** in `agent/crawl.py`:

```python
import json as _json

from amaterasu.agent.config import DS_API_TIMEOUT, FLOW_WALK_MAX_CLICKS

_UID_RE = re.compile(r'[0-9]+_[0-9]+')

_FLOW_WALK_PROMPT = (
    "You are mapping an authenticated web app's surface. Below are clickable "
    "controls (uid role \"label\"). Pick ONLY the ones that navigate DEEPER into "
    "the authenticated app (account, profile, settings, dashboard, panel, billing "
    "views) to reveal more API endpoints. Do NOT pick destructive or "
    "state-changing actions. Reply with ONLY a JSON array of uids, at most {n}.\n\n{listing}")


def _extract_uids(raw: str) -> list[str]:
    raw = (raw or "").strip()
    try:
        data = _json.loads(raw)
        if isinstance(data, list):
            return [str(x) for x in data]
    except Exception:
        pass
    return _UID_RE.findall(raw)


def plan_clicks(controls: list[dict], *, provider, max_clicks: int = FLOW_WALK_MAX_CLICKS,
                model: str = "") -> list[str]:
    """Ask the LLM which controls to click to reach the authenticated surface.
    Destructive controls are removed before the LLM sees them; the returned uids
    are filtered to known non-destructive controls and capped. Fail-open: any
    provider error -> []."""
    safe = [c for c in controls if not is_destructive(c.get("label", ""))]
    if not safe:
        return []
    listing = "\n".join(f'{c["uid"]} {c["role"]} "{c["label"]}"' for c in safe)
    prompt = _FLOW_WALK_PROMPT.format(n=max_clicks, listing=listing)
    try:
        raw = provider.complete(prompt, model=model, max_turns=1,
                                timeout=DS_API_TIMEOUT, tools_on=False)
    except Exception:
        return []
    valid = {c["uid"] for c in safe}
    out: list[str] = []
    for u in _extract_uids(raw):
        if u in valid and u not in out:
            out.append(u)
    return out[:max_clicks]
```

- [ ] **Step 5: Run — PASS.**
- [ ] **Step 6: Commit** (`feat(crawl): plan_clicks — bounded LLM click plan (fail-open, read-only)`).

---

### Task 3: `flow_walk` — execute the plan + harvest

- [ ] **Step 1: Append failing tests:**

```python
def _in_scope(url):
    from urllib.parse import urlparse
    h = (urlparse(url).hostname or "").lower()
    return h == "t.com" or h.endswith(".t.com")


def test_flow_walk_clicks_and_harvests():
    clicked = []

    def driver_fn(action, arg=None):
        if action == "snapshot":
            return SNAP
        if action == "click":
            clicked.append(arg)
            return None
        if action == "records":
            return [{"method": "GET", "url": f"https://app.t.com/api/after/{arg}",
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
```

- [ ] **Step 2: Run — FAIL.**
- [ ] **Step 3: Implement** in `agent/crawl.py`:

```python
def flow_walk(host, *, driver_fn, provider, in_scope_fn, max_clicks=None, model="") -> list[dict]:
    """LLM-guided nav over the SP1 browser: snapshot the page, let the LLM pick a
    bounded set of non-destructive, in-scope controls to click, execute them
    deterministically, and harvest the endpoints each click surfaces. Fail-open:
    no controls / provider error / empty plan -> []. driver_fn actions:
    ("snapshot", None)->text; ("click", uid)->None; ("records", None)->list."""
    cap = FLOW_WALK_MAX_CLICKS if max_clicks is None else max_clicks
    try:
        snap = driver_fn("snapshot", None) or ""
    except Exception:
        return []
    controls = parse_snapshot_controls(snap)
    # scope-gate link targets (a control with a url must be in scope; buttons have none)
    controls = [c for c in controls if not c.get("url") or in_scope_fn(c["url"])]
    if not controls:
        return []
    uids = plan_clicks(controls, provider=provider, max_clicks=cap, model=model)
    records: list[dict] = []
    for uid in uids:
        try:
            driver_fn("click", uid)
            for rec in (driver_fn("records", None) or []):
                records.append(rec)
        except Exception:
            continue
    return harvest_endpoints(records, in_scope_fn)
```

- [ ] **Step 4: Run — PASS + full agent regression.**  `python3 -m pytest agent/tests -q`
- [ ] **Step 5: Commit** (`feat(crawl): flow_walk — execute the bounded click plan + harvest`).

---

## Self-Review

**Spec coverage (§3.4):** LLM picks controls → Task 2 (`plan_clicks`). Bounded click plan of UIDs → Task 2 (cap) + Task 3 (execute). Deterministic execution + harvest after each click → Task 3 (`flow_walk`). Read-only + destructive deny-list (§6.3) → Task 1 (`is_destructive`) + Task 2 (filtered before + after the LLM). Bounded (§4) → `FLOW_WALK_MAX_CLICKS` + caller plan budget. Fail-open to the deterministic crawl → Tasks 2–3 (every error path returns `[]`). Scope-gate → Task 3 (drop out-of-scope link controls; `harvest_endpoints` gate). The live `driver_fn` snapshot/click actions are the Slice-1 browser seam, injected in tests.

**Placeholder scan:** none — every function is complete; the LLM + browser are injected params.

**Type consistency:** `parse_snapshot_controls -> [{uid,role,label,url}]` feeds `plan_clicks(controls, provider, max_clicks) -> [uid]` feeds `flow_walk` which clicks each uid and returns `harvest_endpoints(...)` Endpoints — same shape Slice-2 `endpoints_to_surface` consumes. `provider.complete(...)` matches the `LLMProvider` Protocol + `FakeProvider`.

**Scope:** the one judgment step of SP2, fully bounded and offline-testable with `FakeProvider` — closes SP2's harvest story (deterministic crawl + LLM-guided depth). The live browser snapshot/click wiring lands with the Slice-1 driver seam.
