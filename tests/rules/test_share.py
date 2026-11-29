"""Positive and negative cases for SHARE rules."""

from __future__ import annotations

import pytest

from sfsec.engine.models import Severity
from sfsec.rules.share import _rule_issue
from tests.rules.harness import assert_negative, assert_positive, ids

RULES = ids("SHARE")


@pytest.mark.parametrize("rule_id", RULES)
def test_positive(rule_id: str) -> None:
    assert_positive(rule_id)


@pytest.mark.parametrize("rule_id", RULES)
def test_negative(rule_id: str) -> None:
    assert_negative(rule_id)


def test_named_guest_user_is_a_guest_share() -> None:
    sensitive = {"account", "contact"}
    named = _rule_issue(
        {"fullName": "Account"},
        {
            "fullName": "Account.SFSEC_Vuln_Guest_Account",
            "accessLevel": "Read",
            "sharedTo": {"guestUser": "Site Guest User"},
        },
        sensitive,
    )
    assert named == (Severity.CRITICAL, "guest users")
    absent = _rule_issue(
        {"fullName": "Account"},
        {"fullName": "Account.Internal", "accessLevel": "Read", "sharedTo": {"guestUser": False, "role": "CEO"}},
        sensitive,
    )
    assert absent is None
