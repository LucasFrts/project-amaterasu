"""Direct unit tests on `credentials.is_credentials_actionable` -- Task 8
round-1 review findings 1, 3, 5, 7 all point at the same gap: the
emit-site `remedy` mechanism (the task's headline structural fix) had ZERO
coverage anywhere in the suite. Every existing test (`test_view_health.py`,
`test_e2e_render.py`, the real emit sites) exercises a reason that is
ALSO in `NOT_CREDENTIALS_REASONS`, so the `remedy == "operator"` /
`remedy == "credentials"` branches never actually execute -- deleting both
of them, or reverting the function to the pre-Task-8 one-liner
(`detail.get("reason") not in NOT_CREDENTIALS_REASONS`), left the whole
suite green (verified by the reviewers via a monkeypatch).

These tests use a reason in NEITHER `NOT_CREDENTIALS_REASONS` nor any
answerable set, so the only way to get the expected answer is through the
`remedy` field itself -- each one is red the moment its branch is removed.
"""
from __future__ import annotations

import pytest

from amaterasu.agent.tui.widgets.credentials import (
    NOT_CREDENTIALS_REASONS,
    is_credentials_actionable,
)

_NOVEL_REASON = "x_novel_reason_in_no_registry"
assert _NOVEL_REASON not in NOT_CREDENTIALS_REASONS


def test_remedy_operator_is_not_actionable_even_though_reason_is_novel():
    """Finding 1/3/5/7: `remedy="operator"` on a reason the denylist has
    never seen must still be non-actionable. The pre-Task-8 fallback
    (`reason not in NOT_CREDENTIALS_REASONS`) would wrongly return True
    here -- this only passes because the `remedy` branch runs first."""
    assert is_credentials_actionable(
        {"reason": _NOVEL_REASON, "severity": "critical", "remedy": "operator"}
    ) is False


def test_remedy_credentials_is_actionable_even_though_reason_is_denylisted():
    """Mirror case: `remedy="credentials"` on a reason that IS in
    `NOT_CREDENTIALS_REASONS` must override the denylist and be
    actionable. The pre-Task-8 fallback would wrongly return False here."""
    assert is_credentials_actionable(
        {"reason": "arsenal_mcp_required_but_absent", "severity": "critical",
         "remedy": "credentials"}
    ) is True


def test_no_remedy_key_falls_back_to_denylist_unchanged():
    """A record with no `remedy` at all (every event emitted before the
    field existed) must keep behaving exactly like the pre-Task-8
    denylist-only check -- this is the field's documented back-compat
    contract, not a new behavior."""
    assert is_credentials_actionable(
        {"reason": "arsenal_mcp_required_but_absent", "severity": "critical"}
    ) is False
    assert is_credentials_actionable(
        {"reason": _NOVEL_REASON, "severity": "critical"}
    ) is True


@pytest.mark.parametrize("bad_remedy", [
    "Operator", "operator ", "OPERATOR", ["operator"], None, "mcp_config", "",
])
def test_unrecognized_remedy_fails_closed_to_non_actionable(bad_remedy):
    """Finding 4: a remedy value that isn't exactly "credentials" once
    normalized must NOT fall through to the denylist fallback -- it must
    fail CLOSED (non-actionable), because an emitter that declared *some*
    remedy clearly didn't mean "answerable by typing credentials" unless
    it said so unambiguously. Before the fix, every one of these values
    (including a case variant like "Operator") was indistinguishable from
    "no remedy declared" and fell through to
    `reason not in NOT_CREDENTIALS_REASONS` -> True for `_NOVEL_REASON`."""
    assert is_credentials_actionable(
        {"reason": _NOVEL_REASON, "severity": "critical", "remedy": bad_remedy}
    ) is False


def test_remedy_key_present_but_none_still_fails_closed_not_denylist_fallback():
    """A `remedy` key that is explicitly present with value `None` is NOT
    the same as the key being absent -- it must still fail closed, not
    silently take the "key genuinely absent" fallback path (which would
    wrongly return True for `_NOVEL_REASON`)."""
    assert is_credentials_actionable(
        {"reason": _NOVEL_REASON, "severity": "critical", "remedy": None}
    ) is False
