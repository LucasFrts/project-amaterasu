from amaterasu.agent.config import strategist_budget
from amaterasu.agent.strategist import StrategistLedger


class _Clock:
    def __init__(self):
        self.t = 1000.0
    def __call__(self):
        return self.t


def test_budget_is_proportional_min_two():
    assert strategist_budget(0) == 2
    assert strategist_budget(3) == 2
    assert strategist_budget(9) == 3
    assert strategist_budget(30) == 10


def test_no_trigger_never_reflects():
    led = StrategistLedger(9, clock=_Clock())
    assert led.should_reflect(trigger="", state_hash="a", lead_key="k1") is False


def test_floor_blocks_second_reflection_until_elapsed():
    clk = _Clock()
    led = StrategistLedger(9, floor_seconds=60, clock=clk)
    assert led.should_reflect(trigger="probe_interval", state_hash="a", lead_key="k1")
    led.record(state_hash="a", lead_key="k1")
    clk.t += 30                                   # < floor
    assert led.should_reflect(trigger="impact_killed", state_hash="b", lead_key="k2") is False
    clk.t += 31                                   # now > floor
    assert led.should_reflect(trigger="impact_killed", state_hash="b", lead_key="k2") is True


def test_ceiling_one_per_lead():
    clk = _Clock()
    led = StrategistLedger(9, floor_seconds=0, clock=clk)
    assert led.should_reflect(trigger="probe_interval", state_hash="a", lead_key="k1")
    led.record(state_hash="a", lead_key="k1")
    assert led.should_reflect(trigger="probe_interval", state_hash="c", lead_key="k1") is False


def test_state_hash_dedup_skips_identical_state():
    clk = _Clock()
    led = StrategistLedger(9, floor_seconds=0, clock=clk)
    led.record(state_hash="a", lead_key="k1")
    assert led.should_reflect(trigger="probe_interval", state_hash="a", lead_key="k2") is False
    assert led.should_reflect(trigger="probe_interval", state_hash="b", lead_key="k2") is True


def test_budget_exhaustion_stops_reflection():
    clk = _Clock()
    led = StrategistLedger(3, floor_seconds=0, clock=clk)   # budget == 2
    led.record(state_hash="a", lead_key="k1")
    led.record(state_hash="b", lead_key="k2")
    assert led.remaining == 0
    assert led.should_reflect(trigger="probe_interval", state_hash="c", lead_key="k3") is False


def test_ledger_budget_override_replaces_computed_value():
    # live_hosts=20 would normally compute strategist_budget(20) = ceil(20/3) = 7,
    # but an explicit budget override must win instead.
    ledger = StrategistLedger(live_hosts=20, budget=2)
    assert ledger.remaining == 2


def test_ledger_without_budget_override_keeps_existing_behavior():
    ledger = StrategistLedger(live_hosts=20)
    assert ledger.remaining == strategist_budget(20)
