"""Positive and negative cases for GUEST rules."""

from __future__ import annotations

import pytest

from sfsec.engine.models import Severity, Status
from sfsec.rules.guest import _object_severity, page_controller_names
from tests.rules.harness import assert_negative, assert_positive, ids, results

RULES = ids("GUEST")
_SENSITIVE = {"account", "contact", "case", "user"}


@pytest.mark.parametrize("rule_id", RULES)
def test_positive(rule_id: str) -> None:
    assert_positive(rule_id)


@pytest.mark.parametrize("rule_id", RULES)
def test_negative(rule_id: str) -> None:
    assert_negative(rule_id)


def _perm(**flags: bool) -> dict[str, bool]:
    row = {
        "PermissionsRead": False,
        "PermissionsCreate": False,
        "PermissionsEdit": False,
        "PermissionsDelete": False,
        "PermissionsViewAllRecords": False,
        "PermissionsModifyAllRecords": False,
    }
    row.update(flags)
    return row


def test_least_privilege_guest_access_is_not_critical() -> None:
    assert _object_severity(_perm(PermissionsRead=True), "Knowledge__kav", _SENSITIVE) is None
    assert _object_severity(_perm(PermissionsCreate=True), "Inquiry__c", _SENSITIVE) is None
    assert _object_severity(_perm(PermissionsRead=True), "Account", _SENSITIVE) == Severity.MEDIUM
    assert _object_severity(_perm(PermissionsCreate=True), "Case", _SENSITIVE) == Severity.MEDIUM
    assert _object_severity(_perm(PermissionsEdit=True), "Account", _SENSITIVE) == Severity.HIGH
    assert _object_severity(_perm(PermissionsDelete=True), "Inquiry__c", _SENSITIVE) == Severity.HIGH
    assert _object_severity(_perm(PermissionsRead=True, PermissionsViewAllRecords=True), "Account", _SENSITIVE) == (
        Severity.CRITICAL
    )
    assert _object_severity(_perm(PermissionsModifyAllRecords=True), "Knowledge__kav", _SENSITIVE) == Severity.CRITICAL
    found = results("insecure_org")["GUEST-002"]
    assert found.status == Status.FAIL
    assert {item.severity for item in found.findings} == {Severity.HIGH}
    assert results("hardened_org")["GUEST-002"].status == Status.PASS


def test_guest_visualforce_controller_is_the_config_form_of_custom_controller_discovery() -> None:
    markup = '<!-- controller="Hidden" --><apex:page controller="Safe" extensions="Other, Leak">'
    assert page_controller_names(markup) == ["Safe", "Other", "Leak"]
    found = results("insecure_org")["GUEST-009"]
    assert found.status == Status.FAIL
    assert len(found.findings) == 1
    assert found.findings[0].severity == Severity.CRITICAL
    assert found.findings[0].affected[0].name == "GuestLeak"
    assert "Leak" in found.findings[0].summary
    assert results("hardened_org")["GUEST-009"].status == Status.PASS
