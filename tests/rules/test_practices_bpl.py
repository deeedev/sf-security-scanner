"""Positive, negative, boundary, and missing-dataset cases for BPL rules."""

from __future__ import annotations

import pytest

from tests.rules.practices_support import (
    assert_each_dataset_unavailable,
    assert_fail,
    assert_pass,
    assert_skipped,
    base,
    custom_fields,
    custom_objects,
    limit_row,
    overlay,
    set_edition,
)

_OBJECTS = tuple(sorted(["Secret__c", *[f"SFSEC_Obj_{index:03d}__c" for index in range(179)]])[:20])

POSITIVE: dict[str, list[tuple[str, tuple[str, ...]]]] = {
    "BPL-001": [("high", ("DataStorageMB",))],
    "BPL-002": [("high", ("FileStorageMB",))],
    "BPL-003": [("high", ("DailyApiRequests",))],
    "BPL-004": [("high", ("DailyAsyncApexExecutions",))],
    "BPL-005": [("high", ("DailyBulkApiBatches",))],
    "BPL-006": [("high", ("SingleEmail",))],
    "BPL-007": [("high", ("HourlyPublishedPlatformEvents",))],
    "BPL-008": [("high", _OBJECTS)],
    "BPL-009": [("high", ("Account",))],
}

_SINGLE = (
    ("BPL-001", "DataStorageMB"),
    ("BPL-002", "FileStorageMB"),
    ("BPL-003", "DailyApiRequests"),
    ("BPL-004", "DailyAsyncApexExecutions"),
)


@pytest.mark.parametrize("rule_id", list(POSITIVE))
def test_positive_fails_with_severity_and_ids(rule_id: str) -> None:
    assert_fail(rule_id, base("insecure_org"), POSITIVE[rule_id])


@pytest.mark.parametrize("rule_id", list(POSITIVE))
def test_negative_passes(rule_id: str) -> None:
    snapshot = base("hardened_org")
    if rule_id == "BPL-008":
        snapshot = set_edition(snapshot, "Enterprise Edition")
    assert_pass(rule_id, snapshot)


@pytest.mark.parametrize("rule_id", list(POSITIVE))
def test_unavailable_dataset(rule_id: str) -> None:
    assert_each_dataset_unavailable(rule_id)


def _at(name: str, percent: str) -> dict[str, object]:
    remaining = {"74.99": 2_501, "75": 2_500, "89.99": 1_001, "90": 1_000}[percent]
    return limit_row(name, remaining=remaining)


@pytest.mark.parametrize(("rule_id", "name"), _SINGLE)
def test_single_limit_bands(rule_id: str, name: str) -> None:
    def snap(percent: str):
        return overlay("hardened_org", org_limits=[_at(name, percent)])

    assert_pass(rule_id, snap("74.99"))
    assert_fail(rule_id, snap("75"), [("medium", (name,))])
    assert_fail(rule_id, snap("89.99"), [("medium", (name,))])
    assert_fail(rule_id, snap("90"), [("high", (name,))])
    assert_skipped(rule_id, overlay("hardened_org", org_limits=[]), f"not evaluated; missing limit {name}")


def test_bpl_005_prefers_batches_and_falls_back() -> None:
    batches = overlay(
        "hardened_org", org_limits=[_at("DailyBulkApiBatches", "74.99"), _at("DailyBulkApiRequests", "90")]
    )
    fallback = overlay("hardened_org", org_limits=[_at("DailyBulkApiRequests", "75")])
    high = overlay("hardened_org", org_limits=[_at("DailyBulkApiBatches", "90")])
    assert_pass("BPL-005", batches)
    assert_fail("BPL-005", fallback, [("medium", ("DailyBulkApiRequests",))])
    assert_fail("BPL-005", high, [("high", ("DailyBulkApiBatches",))])
    assert_skipped(
        "BPL-005",
        overlay("hardened_org", org_limits=[]),
        "not evaluated; missing limit DailyBulkApiBatches",
    )


def test_bpl_006_reports_the_worse_email_limit() -> None:
    under = overlay("hardened_org", org_limits=[_at("SingleEmail", "74.99"), _at("MassEmail", "74.99")])
    one = overlay("hardened_org", org_limits=[_at("SingleEmail", "75"), _at("MassEmail", "74.99")])
    worse = overlay("hardened_org", org_limits=[_at("SingleEmail", "74.99"), _at("MassEmail", "90")])
    both = overlay("hardened_org", org_limits=[_at("SingleEmail", "90"), _at("MassEmail", "90")])
    missing = overlay("hardened_org", org_limits=[_at("SingleEmail", "74.99")])
    assert_pass("BPL-006", under)
    assert_fail("BPL-006", one, [("medium", ("SingleEmail",))])
    assert_fail("BPL-006", worse, [("high", ("MassEmail",))])
    assert_fail("BPL-006", both, [("high", ("SingleEmail",))])
    assert_skipped("BPL-006", missing, "not evaluated; missing limit MassEmail")


def test_bpl_007_platform_event_bands_and_negative_remaining() -> None:
    under = overlay(
        "hardened_org",
        org_limits=[_at("HourlyPublishedPlatformEvents", "74.99"), _at("DailyDeliveredPlatformEvents", "74.99")],
    )
    warn = overlay(
        "hardened_org",
        org_limits=[_at("HourlyPublishedPlatformEvents", "75"), _at("DailyDeliveredPlatformEvents", "74.99")],
    )
    grace = overlay(
        "hardened_org",
        org_limits=[
            {"Name": "HourlyPublishedPlatformEvents", "Max": 100, "Remaining": -1},
            _at("DailyDeliveredPlatformEvents", "74.99"),
        ],
    )
    assert_pass("BPL-007", under)
    assert_fail("BPL-007", warn, [("medium", ("HourlyPublishedPlatformEvents",))])
    assert_fail("BPL-007", grace, [("high", ("HourlyPublishedPlatformEvents",))])


def test_bpl_008_object_cap_bands() -> None:
    def snap(count: int, edition: str = "Enterprise Edition"):
        return set_edition(overlay("hardened_org", sharing_models=custom_objects(count)), edition)

    assert_pass("BPL-008", snap(149))
    assert_fail("BPL-008", snap(150), [("medium", tuple(f"Obj_{index:04d}__c" for index in range(20)))])
    assert_fail("BPL-008", snap(179), [("medium", tuple(f"Obj_{index:04d}__c" for index in range(20)))])
    assert_fail("BPL-008", snap(180), [("high", tuple(f"Obj_{index:04d}__c" for index in range(20)))])
    assert_skipped(
        "BPL-008",
        snap(180, "Developer Edition"),
        "custom object cap is not verified for edition developer edition",
    )


def test_bpl_009_field_cap_bands() -> None:
    def snap(count: int, edition: str = "Enterprise Edition"):
        return set_edition(
            overlay("hardened_org", field_definitions=custom_fields("Account", count)),
            edition,
        )

    assert_pass("BPL-009", snap(374))
    assert_fail("BPL-009", snap(375), [("medium", ("Account",))])
    assert_fail("BPL-009", snap(449), [("medium", ("Account",))])
    assert_fail("BPL-009", snap(450), [("high", ("Account",))])
    assert_skipped(
        "BPL-009",
        snap(450, "Private Cloud"),
        "custom field cap is not verified for edition private cloud",
    )
