"""Positive, negative, boundary, and missing-dataset cases for BPX rules."""

from __future__ import annotations

import pytest

from sfsec.engine.models import Status
from tests.rules.harness import hide_dataset
from tests.rules.practices_support import (
    assert_each_dataset_unavailable,
    assert_fail,
    assert_pass,
    assert_skipped,
    base,
    evaluate,
    overlay,
)

POSITIVE: dict[str, list[tuple[str, tuple[str, ...]]]] = {
    "BPX-001": [("low", ("005USER00000005",))],
    "BPX-002": [("info", ("066000000000002",))],
    "BPX-003": [("info", ("0Ad000000000001",))],
    "BPX-004": [("medium", ("sites",))],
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


def _user(preferred: bool | None) -> dict[str, object]:
    row: dict[str, object] = {
        "Id": "005USER00000005",
        "IsActive": True,
        "UserType": "Standard",
        "Profile": {"Name": "Standard User"},
    }
    if preferred is not None:
        row["UserPreferencesLightningExperiencePreferred"] = preferred
    return row


def test_bpx_001_classic_preference() -> None:
    assert_fail("BPX-001", overlay("hardened_org", users=[_user(False)]), [("low", ("005USER00000005",))])
    assert_pass("BPX-001", overlay("hardened_org", users=[_user(True)]))
    assert_skipped(
        "BPX-001",
        overlay("hardened_org", users=[_user(None)]),
        "UserPreferencesLightningExperiencePreferred was not collected",
    )


@pytest.mark.parametrize(
    ("version", "status"),
    [("0", Status.FAIL), ("44.9", Status.FAIL), ("45.0", Status.PASS)],
)
def test_bpx_002_page_version_cutoffs(version: str, status: Status) -> None:
    row = {"Id": "066EDGE00000001", "Name": "Old", "Markup": "<apex:page/>", "ApiVersion": version}
    snapshot = overlay("hardened_org", visualforce_pages=[row])
    result = evaluate("BPX-002", snapshot)
    assert result.status == status
    if status == Status.FAIL:
        assert_fail("BPX-002", snapshot, [("info", ("066EDGE00000001",))])


def test_bpx_003_same_name_is_case_insensitive() -> None:
    aura = {"Id": "0Ad000000000001", "AuraDefinitionBundle": {"DeveloperName": "Example"}}
    same = {"Id": "0Rd000000000001", "LightningComponentBundle": {"DeveloperName": "example"}}
    other = {"Id": "0Rd000000000001", "LightningComponentBundle": {"DeveloperName": "other"}}
    assert_pass("BPX-003", overlay("hardened_org", aura_sources=[aura], lwc_sources=[same]))
    assert_fail(
        "BPX-003",
        overlay("hardened_org", aura_sources=[aura], lwc_sources=[other]),
        [("info", ("0Ad000000000001",))],
    )


def test_bpx_004_enhanced_domain_and_a_missing_experience() -> None:
    def snap(host: str, *, active: bool = True):
        return overlay(
            "hardened_org",
            domains=[{"Id": "0I4000000000001", "Domain": host, "DomainType": "DNS"}],
            sites=[{"Id": "0DM000000000001", "Status": "Active" if active else "Inactive"}],
            networks=[],
        )

    assert_fail("BPX-004", snap("customer.force.com"), [("medium", ("sites",))])
    assert_pass("BPX-004", snap("example.my.site.com"))
    assert_pass("BPX-004", snap("customer.force.com", active=False))
    hidden = hide_dataset(hide_dataset(snap("customer.force.com"), "sites"), "networks")
    assert_skipped("BPX-004", hidden, "not evaluated; sites and networks were not collected")
