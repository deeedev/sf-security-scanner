"""Positive, negative, boundary, and missing-dataset cases for BPD rules."""

from __future__ import annotations

import pytest

from tests.rules.practices_support import (
    assert_each_dataset_unavailable,
    assert_fail,
    assert_pass,
    assert_skipped,
    base,
    custom_fields,
    evaluate,
    overlay,
    set_edition,
)

POSITIVE: dict[str, list[tuple[str, tuple[str, ...]]]] = {
    "BPD-001": [("medium", ("005USER00000001",))],
    "BPD-002": [("medium", ("001ACCOUNT00001",))],
    "BPD-003": [("low", ("Account",))],
    "BPD-004": [("low", ("Account",))],
    "BPD-005": [("low", ("Account", "Contact", "Lead"))],
    "BPD-006": [("low", ("Account",))],
}


@pytest.mark.parametrize("rule_id", list(POSITIVE))
def test_positive_fails_with_severity_and_ids(rule_id: str) -> None:
    assert_fail(rule_id, base("insecure_org"), POSITIVE[rule_id])


@pytest.mark.parametrize("rule_id", list(POSITIVE))
def test_negative_passes(rule_id: str) -> None:
    assert_pass(rule_id, base("hardened_org"))


@pytest.mark.parametrize("rule_id", list(POSITIVE))
def test_unavailable_dataset(rule_id: str) -> None:
    assert_each_dataset_unavailable(rule_id)


def _skew(kind: str, count: object, parent: str = "001PARENT000001") -> list[dict[str, object]]:
    return [
        {"kind": kind, "object": "Account", "parent_id": parent, "count": count},
        {"kind": "cost", "queries": 8, "cap": 20, "threshold": 10000, "errors": []},
    ]


def test_bpd_001_skew_cutoff_is_exclusive_at_10000() -> None:
    assert_pass("BPD-001", overlay("hardened_org", data_skew=_skew("ownership", 10_000)))
    assert_fail(
        "BPD-001",
        overlay("hardened_org", data_skew=_skew("ownership", 10_001, "005OWNER0000001")),
        [("medium", ("005OWNER0000001",))],
    )
    assert_pass("BPD-001", overlay("hardened_org", data_skew=_skew("ownership", "many")))


def test_bpd_002_skew_cutoff_is_exclusive_at_10000() -> None:
    assert_pass("BPD-002", overlay("hardened_org", data_skew=_skew("account", 10_000)))
    assert_fail(
        "BPD-002",
        overlay("hardened_org", data_skew=_skew("account", 10_001, "001PARENT000099")),
        [("medium", ("001PARENT000099",))],
    )
    assert_pass("BPD-002", overlay("hardened_org", data_skew=_skew("ownership", 20_000)))


def test_bpd_003_field_count_cutoff_is_100() -> None:
    assert_pass("BPD-003", overlay("hardened_org", field_definitions=custom_fields("Account", 99)))
    assert_fail(
        "BPD-003",
        overlay("hardened_org", field_definitions=custom_fields("Account", 100)),
        [("low", ("Account",))],
    )


def test_bpd_004_half_documented_passes_and_one_more_missing_fails() -> None:
    half = custom_fields("Account", 10, documented=5)
    short = custom_fields("Account", 6, documented=4)
    assert_pass("BPD-004", overlay("hardened_org", field_definitions=half))
    assert_fail(
        "BPD-004",
        overlay("hardened_org", field_definitions=custom_fields("Account", 10, documented=4)),
        [("low", ("Account",))],
    )
    assert_pass("BPD-004", overlay("hardened_org", field_definitions=custom_fields("Account", 9, documented=0)))
    assert_skipped(
        "BPD-004",
        overlay("hardened_org", field_definitions=[{"QualifiedApiName": "Secret__c"}]),
        "Description and InlineHelpText were not collected",
    )
    assert_pass("BPD-004", overlay("hardened_org", field_definitions=short))


def test_bpd_005_each_standard_object_needs_an_active_rule() -> None:
    def rules(*active: str) -> list[dict[str, object]]:
        return [
            {"Id": f"0Bm{index}", "SobjectType": name, "IsActive": name in active}
            for index, name in enumerate(("Account", "Contact", "Lead"))
        ]

    assert_pass("BPD-005", overlay("hardened_org", duplicate_rules=rules("Account", "Contact", "Lead")))
    assert_fail(
        "BPD-005",
        overlay("hardened_org", duplicate_rules=rules("Account")),
        [("low", ("Contact", "Lead"))],
    )


def test_bpd_006_inactive_validation_cutoff_is_ten() -> None:
    def rules(count: int, *, active: bool = False) -> list[dict[str, object]]:
        return [
            {
                "Id": f"03d{index:012d}",
                "Active": active,
                "EntityDefinition": {"QualifiedApiName": "Account"},
            }
            for index in range(count)
        ]

    assert_pass("BPD-006", overlay("hardened_org", validation_rules=rules(10)))
    assert_fail(
        "BPD-006",
        overlay("hardened_org", validation_rules=rules(11)),
        [("low", ("Account",))],
    )
    assert_pass("BPD-006", overlay("hardened_org", validation_rules=rules(11, active=True)))
    assert_skipped(
        "BPD-006",
        overlay("hardened_org", validation_rules=[{"Id": "03d000000000001", "Active": False}]),
        "EntityDefinition was not collected on validation rules",
    )


def test_bpd_003_unknown_object_grouping_is_not_evaluated() -> None:
    rows = [{"QualifiedApiName": "Field__c", "Description": "x", "InlineHelpText": "y"}]
    result = evaluate("BPD-003", overlay("hardened_org", field_definitions=rows))
    assert result.status.value == "NOT_EVALUATED"
    assert result.reason == "EntityDefinition was not collected"
    assert_pass("BPD-003", set_edition(base("hardened_org"), "Enterprise Edition"))
