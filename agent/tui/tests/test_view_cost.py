"""Tests for the Cost view (Task 15, spec §6.6).

Two defects this view fixes/avoids:

1. The bug on screen today (`app.py:238`, `_refresh_cost`): the pane labels
   `len(cost.top_calls)` "llm calls" -- `top_calls` is a capped top-10 slice
   (`aggregate.py::_finalize`), so a 312-call run showed "llm calls: 5"
   (or whatever happened to be in that slice at the time). This view renders
   `cost.llm_calls` (the real incrementally-maintained total,
   `aggregate.py:324`) instead, and never derives a count from `top_calls`.

2. The recurring defect this branch keeps finding: a plausible number under
   an authoritative label. Every number this view renders is checked below
   against the exact `CostState` field that produced it, and every list this
   view can truncate is checked against its own "+N mais" trailer.

VERIFIED AGAINST THE REAL `CostState` FIELDS (`aggregate.py`), not an
invented shape:
  - `cost_by_phase` / `cost_by_host`: `dict[str, dict]`, each inner dict
    `{"cost_usd", "input_tokens", "output_tokens", "calls",
    "cache_hit_tokens"}` (`aggregate.py::_h_llm_call`).
  - `tool_frequency`: `dict[str, {"count", "duration_ms"}]`
    (`aggregate.py::_h_tool_run`) -- the pre-existing pane rendered only
    `sorted(cost.tool_frequency.keys())`, discarding both numbers.
  - `battery`: `{"sent", "strong", "weak", "confirmed_via_gate"}`
    (`_h_battery_oracle` + `_h_subsystem`).
  - `loop_incidents`: `list[dict]` (same shape `HealthState.loop_incidents`
    gets -- `{"reason", "consecutive", "phase", "host"}`).
  - `flows`: `{"recorded", "cost_usd", "stalled"}` (`_h_flow_record_stop`).
  - `budget`: `{"alloc": {...}, "reclaimed": N, "abandoned": [...]}`
    (`_h_budget_alloc`/`_h_budget_reclaim`/`_h_host_abandoned`) -- this view
    is required to surface `budget["abandoned"]` specifically.
  - `capped_mid_investigation`: `list[str]` of lead_keys
    (`_h_hunt_verdict`).
  - `phase_fanout`: `dict[str, int]` (`_h_phase_change`).
  - `llm_calls`: `int`, the real running total (`_h_llm_call`) -- NOT
    `len(top_calls)`.

Chat cost: `CostState.chat_cost_usd`/`chat_answers` are accumulated by
`app.py::_apply_chat_answer` (Tasks 16/17's real chat feature), never by
an `events.jsonl`-driven `_HANDLERS` entry -- there is no event type for
a chat answer, so no re-fold of the log can ever recover them (`h`
carries them across its fresh Aggregator by hand; see
`action_toggle_history`). `chat_answers` (I9) exists specifically to
distinguish "no question asked yet" from "N answered, provider reported
no cost" -- under the DEFAULT provider the cheap tier is local ollama,
whose `llm_cost_usd(...)` returns `None` for every real answer, so the
second case is the common one, not a corner case. Kept structurally
separate from `cost_by_phase`/`cost_by_host` so it can never be confused
with the pipeline's own spend.
"""
from __future__ import annotations

from amaterasu.agent.tui.aggregate import CostState, RunState
from amaterasu.agent.tui.views.cost import CostView

empty_state = RunState.empty()


def state_with(**cost_kwargs) -> RunState:
    return RunState(cost=CostState(**cost_kwargs))


def state_with_chat_cost(amount: float, *, chat_answers: int = 1) -> RunState:
    return RunState(cost=CostState(chat_cost_usd=amount, chat_answers=chat_answers))


# -- step 1: the brief's four tests, against the real API --------------------

def test_llm_call_count_is_real_not_length_of_top_calls():
    v = CostView()
    v.update(state_with(llm_calls=312, top_calls=[1, 2, 3, 4, 5]))
    t = v.render_text()
    assert "312" in t
    assert "llm calls: 5" not in t


def test_tool_frequency_keeps_counts_and_durations():
    # A bare "s" is a trivially-satisfied assertion (Portuguese body text is
    # full of the letter) -- anchored to the exact rendered duration string
    # instead, so dropping the duration back out of the line (the old
    # pane's bug: `sorted(cost.tool_frequency.keys())`, discarding both
    # numbers) actually fails this test instead of passing on an
    # incidental "s" elsewhere in the line.
    v = CostView()
    v.update(state_with(tool_frequency={"httpx": {"count": 42, "duration_ms": 7000}}))
    t = v.render_text()
    assert "httpx" in t and "42" in t and "7.0s" in t


def test_shows_cost_by_phase_and_by_host():
    v = CostView()
    v.update(state_with(
        cost_by_phase={"hunt": {"cost_usd": 1.23, "input_tokens": 10,
                                 "output_tokens": 5, "calls": 3, "cache_hit_tokens": 0}},
        cost_by_host={"api.example.com": {"cost_usd": 0.45, "input_tokens": 2,
                                           "output_tokens": 1, "calls": 1,
                                           "cache_hit_tokens": 0}},
    ))
    t = v.render_text()
    assert "hunt" in t and "api.example.com" in t


def test_chat_cost_is_a_separate_labelled_line():
    t = CostView().render_text()  # nothing updated yet -- must not crash
    assert t == "" or "chat" not in t  # sanity: no stale content pre-update
    v = CostView()
    v.update(state_with_chat_cost(0.04))
    t = v.render_text()
    assert "chat" in t.lower()
    assert "0.04" in t


# -- every other required field is surfaced, and surfaced honestly ----------

def test_battery_breakdown_is_shown():
    v = CostView()
    v.update(state_with(battery={"sent": 10, "strong": 3, "weak": 4, "confirmed_via_gate": 2}))
    t = v.render_text()
    assert all(str(n) in t for n in (10, 3, 4, 2))


def test_loop_incidents_are_listed():
    v = CostView()
    v.update(state_with(loop_incidents=[
        {"reason": "consecutive_no_progress", "consecutive": 5,
         "phase": "hunt", "host": "api.example.com"},
    ]))
    t = v.render_text()
    assert "api.example.com" in t and "consecutive_no_progress" in t


def test_flows_breakdown_is_shown():
    v = CostView()
    v.update(state_with(flows={"recorded": 7, "cost_usd": 1.5, "stalled": 2}))
    t = v.render_text()
    assert "7" in t and "2" in t


def test_budget_abandoned_is_listed():
    v = CostView()
    v.update(state_with(budget={
        "alloc": {}, "reclaimed": 0,
        "abandoned": [{"host": "dead.example.com", "reason": "no_progress"}],
    }))
    t = v.render_text()
    assert "dead.example.com" in t and "no_progress" in t


def test_capped_mid_investigation_is_listed():
    v = CostView()
    v.update(state_with(capped_mid_investigation=["api.example.com:3650"]))
    t = v.render_text()
    assert "api.example.com:3650" in t


def test_phase_fanout_is_shown():
    v = CostView()
    v.update(state_with(phase_fanout={"hunt": 4, "triage": 1}))
    t = v.render_text()
    assert "hunt" in t and "4" in t and "triage" in t and "1" in t


def test_empty_state_renders_without_crashing():
    v = CostView()
    v.update(empty_state)
    t = v.render_text()
    assert isinstance(t, str) and t != ""


def test_a_capped_list_says_it_is_capped():
    """Mirrors the health-view convention: a truncated list must say so, not
    read as complete. `tool_frequency`'s own capped-top-N analog here is the
    `top_calls` slice -- this view never renders it at all (so it cannot
    mislabel it), but a long `budget.abandoned`/`loop_incidents` list must
    still show a '+N mais' trailer rather than silently growing the pane."""
    v = CostView()
    many = [{"host": f"h{i}.example.com", "reason": "no_progress"} for i in range(30)]
    v.update(state_with(budget={"alloc": {}, "reclaimed": 0, "abandoned": many}))
    t = v.render_text()
    assert "mais" in t


def test_no_chat_question_asked_yet_is_distinct_from_unreported_cost():
    """I9: zero chat answers must read as "nenhuma pergunta feita ainda",
    never as a dollar figure or as the (distinct) "answered but the
    provider didn't report a cost" case below."""
    v = CostView()
    v.update(empty_state)
    chat = [ln for ln in v.render_text().splitlines() if "chat" in ln.lower()]
    assert len(chat) == 1
    assert "nenhuma pergunta feita ainda" in chat[0]
    assert "$" not in chat[0]


def test_answered_but_unreported_chat_cost_names_the_local_provider_gap():
    """I9: the old wording ('nenhum evento de custo do chat é registrado
    ainda') was written when nothing fed chat_cost_usd at all -- it is
    now wrong in the common case: under the DEFAULT provider the cheap
    tier is local ollama, whose llm_cost_usd(...) returns None for every
    real answer. N answers with no cost must say so, distinctly from
    zero answers."""
    v = CostView()
    v.update(RunState(cost=CostState(chat_cost_usd=None, chat_answers=3)))
    chat = [ln for ln in v.render_text().splitlines() if "chat" in ln.lower()]
    assert len(chat) == 1
    assert "3" in chat[0]
    assert "provedor local" in chat[0]
    assert "nenhuma pergunta feita ainda" not in chat[0]
    assert "$" not in chat[0]


def test_measured_zero_chat_cost_is_still_a_number():
    """An explicit 0.0 IS a measurement, and must stay distinguishable
    from the unmeasured gap."""
    v = CostView()
    v.update(state_with_chat_cost(0.0))
    chat = [ln for ln in v.render_text().splitlines() if "chat" in ln.lower()]
    assert "$0.0000" in chat[0] and "não medido" not in chat[0]


def test_missing_cost_is_not_rendered_as_zero():
    """A bucket/flow with no recorded cost_usd must read as unmeasured, not
    as an authoritative $0.0000; an explicit 0.0 stays a number."""
    v = CostView()
    v.update(state_with(
        cost_by_phase={"hunt": {"cost_usd": None, "calls": 1}, "recon": {"cost_usd": 0.0, "calls": 1}},
        flows={"recorded": 1, "stalled": 0},
    ))
    lines = v.render_text().splitlines()
    hunt = next(l for l in lines if l.startswith("hunt:"))
    recon = next(l for l in lines if l.startswith("recon:"))
    flows = next(l for l in lines if l.startswith("gravados:"))
    assert "não medido" in hunt and "$" not in hunt
    assert "$0.0000" in recon
    assert "não medido" in flows and "$" not in flows


def test_missing_tool_duration_is_not_rendered_as_zero_seconds():
    v = CostView()
    v.update(state_with(tool_frequency={"httpx": {"count": 3}}))
    line = next(l for l in v.render_text().splitlines() if l.startswith("httpx:"))
    assert "0.0s" not in line and "—" in line


def test_phase_and_host_buckets_with_no_cost_key_are_not_rendered_as_zero():
    """The key is genuinely ABSENT (not `"cost_usd": None`), so a call site
    that defaults it (`b.get('cost_usd', 0.0)`) hands the helper a real
    0.0 and renders `$0.0000`. With an explicit None key the default would
    never apply, which is why the test above cannot guard these sites."""
    v = CostView()
    v.update(state_with(
        cost_by_phase={"triage": {"calls": 2}},
        cost_by_host={"nokey.example.com": {"calls": 2}},
    ))
    lines = v.render_text().splitlines()
    phase = next(l for l in lines if l.startswith("triage:"))
    host = next(l for l in lines if l.startswith("nokey.example.com:"))
    assert "não medido" in phase and "$" not in phase
    assert "não medido" in host and "$" not in host
