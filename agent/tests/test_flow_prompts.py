import pytest

from amaterasu.agent import flow_prompts as fp


def test_every_flow_type_has_a_non_trivial_preamble():
    assert len(fp.FLOW_TYPES) >= 6
    for t in fp.FLOW_TYPES:
        text = fp.preamble(t)
        assert len(text) > 120, f"{t} preamble is too thin to steer a driver"
        assert t.split("-")[0] in text.lower() or t in text.lower()


def test_unknown_flow_type_falls_back_to_generic_not_an_error():
    text = fp.preamble("something-nobody-defined")
    assert isinstance(text, str) and text.strip()


@pytest.mark.parametrize("flow_type", ["checkout", "refund", "payout"])
def test_money_flows_forbid_completing_the_transaction(flow_type):
    """The recorder cannot un-buy something the driver bought. Every money flow's
    instructions must stop at the confirmation step."""
    text = (fp.preamble(flow_type) + fp.HARD_RULES).lower()
    assert "never" in text
    assert any(w in text for w in ("do not complete", "never complete", "stop at"))


def test_hard_rules_are_appended_to_every_built_task():
    built = fp.build_task("checkout", "add a laptop to the cart and reach payment",
                          target="https://shop.test")
    assert fp.HARD_RULES in built
    assert "add a laptop to the cart" in built
    assert "https://shop.test" in built


def test_build_task_with_no_flow_type_still_carries_the_hard_rules():
    built = fp.build_task(None, "poke around", target="https://shop.test")
    assert fp.HARD_RULES in built
    assert "poke around" in built


def test_hard_rules_forbid_destructive_and_out_of_target_actions():
    r = fp.HARD_RULES.lower()
    assert "payment" in r
    assert "delete" in r or "destructive" in r
    assert "stay on" in r or "do not navigate" in r or "only" in r
