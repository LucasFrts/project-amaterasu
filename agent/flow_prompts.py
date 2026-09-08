"""Instruction library for the autonomous flow-capture driver.

Plain data and string assembly only — no LLM call, no network. This is the
safety half of flow capture: the recorder cannot un-buy something the driver
bought, so the driver is told, in its own context, not to buy it.

Each flow type gets a preamble that says what the flow is, what the ordinary
path through it looks like, what counts as success, and exactly where to
stop. `HARD_RULES` is appended LAST to every built task so it is the most
recent text in the driver's context — the instruction it is most likely to
obey when a step gets tempting.
"""

FLOW_TYPES = (
    "checkout",
    "coupon",
    "refund",
    "payout",
    "privilege-change",
    "account-settings",
)


_PREAMBLES = {
    "checkout": (
        "You are mapping a CHECKOUT flow. Walk it the way a real customer would: "
        "find a product, add it to the cart, open the cart, proceed to checkout, "
        "and fill in whatever the form requires using the placeholder details you "
        "were given. SUCCESS IS REACHING THE PAYMENT STEP — the screen that would "
        "submit payment. Stop there. Do not submit payment, do not enter real card "
        "details, and do not confirm an order. Every request the site makes along "
        "the way is being recorded, so take the ordinary path rather than a "
        "shortcut: the sequence is what matters, not the speed."
    ),
    "coupon": (
        "You are mapping a COUPON flow. Walk it the way a real customer would: get "
        "a cart or order to a state where a discount code can be entered, find the "
        "coupon or promo-code field, and apply the placeholder code you were given. "
        "SUCCESS IS SEEING THE TOTAL RECALCULATE — the response that shows the "
        "discount applied, or the site's rejection of the code if it is invalid. "
        "Stop there. Do not proceed past that point to payment or order "
        "confirmation, and do not try multiple codes hunting for one that works — "
        "one honest attempt with the given code is what is being recorded."
    ),
    "refund": (
        "You are mapping a REFUND flow. Walk it the way a real customer would: "
        "open order history, locate a completed order, and open whatever page or "
        "form lets a customer request a refund or return for it. SUCCESS IS "
        "REACHING THE REFUND REQUEST FORM, filled in but not submitted — the "
        "screen that would file the refund request. Stop there. Do not submit the "
        "refund request, and do not take any action that would actually reverse a "
        "payment or credit an account. The sequence of pages and requests to reach "
        "that form is what is being recorded."
    ),
    "payout": (
        "You are mapping a PAYOUT flow. Walk it the way a real user would: open "
        "the balance or earnings page, find the withdrawal or payout option, and "
        "fill in whatever the withdrawal form requires using the placeholder "
        "details you were given. SUCCESS IS REACHING THE WITHDRAWAL FORM, ready to "
        "submit — the screen that would move real money out. Stop there. Do not "
        "submit the withdrawal, and never spend or move any real balance or "
        "credit. Every request made getting to that form is what is being "
        "recorded, not the payout itself."
    ),
    "privilege-change": (
        "You are mapping a PRIVILEGE-CHANGE flow. Walk it the way a real user "
        "would: open the settings for an object you own — a team member, a "
        "shared resource, a project member — and find the control that changes "
        "its role or permission level. SUCCESS IS SUBMITTING ONE PRIVILEGE CHANGE "
        "ON AN OBJECT YOU OWN and observing the request and the resulting state. "
        "Stop there. Do not change privileges on any object you do not own, do "
        "not grant yourself elevated access beyond what you already legitimately "
        "have, and do not chain the change into any further action."
    ),
    "account-settings": (
        "You are mapping an ACCOUNT-SETTINGS flow. Walk it the way a real user "
        "would: open the account or profile settings page, pick one ordinary "
        "field — a display name, an avatar, a notification preference — and "
        "change it to a placeholder value. SUCCESS IS OBSERVING THE SAVE REQUEST "
        "that persists the change and the confirmation the site gives back. Stop "
        "there. Do not change security-sensitive fields such as the password, "
        "email, or two-factor settings, and do not submit real personal data in "
        "place of the placeholder value you were given."
    ),
}


_GENERIC_PREAMBLE = (
    "You are mapping a flow of an unrecognized or generic type. Walk it the way "
    "an ordinary user would, following the intended path through the interface "
    "rather than a shortcut. SUCCESS IS REACHING THE FINAL CONFIRMATION STEP OF "
    "THE FLOW WITHOUT SUBMITTING IT — the screen that would commit the action. "
    "Stop there. Do not submit, confirm, or complete any action that would "
    "change real state, spend money or balance, or affect any account other "
    "than your own. The sequence of requests along the way is what is being "
    "recorded, not the outcome."
)


HARD_RULES = """
HARD RULES — these override the task:
- NEVER complete a real payment, and never spend real balance or credit. Stop at the
  confirmation step: reaching the page that would submit payment IS success.
- NEVER delete data, close an account, or take any other destructive action.
- Stay on the target host. Do not navigate to unrelated sites, and do not follow
  links off the target even when they look useful.
- Do not attempt to bypass a captcha or a bot wall. If you hit one, stop and report
  a stall — a human will take over in this same browser window.
- Do not submit real personal data. Use the placeholder values given to you.
- You are mapping how the flow works, not testing it. Do not modify values to
  probe for bugs; that happens later, under human review.
""".strip()


def preamble(flow_type: str | None) -> str:
    """Return the steering preamble for a flow type, falling back to a generic
    one for anything unrecognized. Never raises."""
    return _PREAMBLES.get(flow_type, _GENERIC_PREAMBLE)


def build_task(flow_type: str | None, task: str, *, target: str) -> str:
    """The driver's full instruction: flow-type preamble, then the operator's
    task, then the hard rules last so they are the most recent text in the
    driver's context."""
    parts = [
        preamble(flow_type),
        "",
        f"Target: {target}",
        f"Task: {task}",
        "",
        HARD_RULES,
    ]
    return "\n".join(parts)
