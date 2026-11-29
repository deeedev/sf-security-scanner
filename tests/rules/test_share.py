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
    assert named == (Severity.CRITICAL, "unbounded guest user sharing")
    published = _rule_issue(
        {"fullName": "Knowledge__kav"},
        {
            "fullName": "Knowledge__kav.Public",
            "accessLevel": "Read",
            "sharedTo": {"guestUser": "Site Guest User"},
            "criteriaItems": [{"field": "IsVisibleInPkb", "operation": "equals", "value": "true"}],
        },
        sensitive,
    )
    assert published is None
    reviewed = _rule_issue(
        {"fullName": "Account"},
        {
            "fullName": "Account.Named",
            "accessLevel": "Read",
            "_source": "sharingGuestRules",
            "criteriaItems": {"field": "Account.Type", "operation": "equals", "value": "Public"},
        },
        sensitive,
    )
    assert reviewed == (Severity.MEDIUM, "guest user sharing on Account")
    writable = _rule_issue(
        {"fullName": "Article__c"},
        {
            "fullName": "Article__c.Guest",
            "accessLevel": "Edit",
            "sharedTo": {"guestUser": True},
            "criteriaItems": [{"field": "Article__c.Status__c", "operation": "equals", "value": "Live"}],
        },
        sensitive,
    )
    assert writable == (Severity.HIGH, "guest user sharing above Read")
    absent = _rule_issue(
        {"fullName": "Account"},
        {"fullName": "Account.Internal", "accessLevel": "Read", "sharedTo": {"guestUser": False, "role": "CEO"}},
        sensitive,
    )
    assert absent is None
