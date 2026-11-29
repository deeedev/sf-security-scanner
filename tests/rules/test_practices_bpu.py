"""Positive, negative, boundary, and missing-dataset cases for BPU rules."""

from __future__ import annotations

import pytest

from tests.rules.practices_support import (
    assert_each_dataset_unavailable,
    assert_fail,
    assert_pass,
    base,
    overlay,
    roles,
)

_PROFILES = tuple(sorted(["Cloned Admin", *[f"SFSEC Custom {index:02d}" for index in range(1, 20)]]))

POSITIVE: dict[str, list[tuple[str, tuple[str, ...]]]] = {
    "BPU-001": [("medium", _PROFILES)],
    "BPU-002": [("low", ("0PSUNUSED000001",))],
    "BPU-003": [("low", ("00E000000000010",))],
    "BPU-004": [("medium", ("08e000000000001",))],
    "BPU-005": [("low", ("005USER00000008",))],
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


def test_bpu_001_profile_cutoff_is_20() -> None:
    def profiles(count: int) -> list[dict[str, object]]:
        return [{"fullName": f"Custom {index:02d}", "custom": True} for index in range(count)]

    assert_pass("BPU-001", overlay("hardened_org", profiles_metadata=profiles(19)))
    names = tuple(f"Custom {index:02d}" for index in range(20))
    assert_fail("BPU-001", overlay("hardened_org", profiles_metadata=profiles(20)), [("medium", names)])


def test_bpu_002_an_assignment_or_a_group_passes() -> None:
    perm = {
        "Id": "0PS000000000001",
        "Name": "Extra",
        "Label": "Extra",
        "IsOwnedByProfile": False,
        "Type": "Regular",
    }
    bare = overlay(
        "hardened_org",
        permission_sets=[perm],
        permission_set_assignments=[],
        permission_set_group_components=[],
    )
    assigned = overlay(
        "hardened_org",
        permission_sets=[perm],
        permission_set_assignments=[
            {"Id": "0Pa000000000001", "PermissionSetId": "0PS000000000001", "AssigneeId": "005USER00000001"}
        ],
        permission_set_group_components=[],
    )
    grouped = overlay(
        "hardened_org",
        permission_sets=[perm],
        permission_set_assignments=[],
        permission_set_group_components=[{"Id": "0PG000000000001", "PermissionSetId": "0PS000000000001"}],
    )
    assert_fail("BPU-002", bare, [("low", ("0PS000000000001",))])
    assert_pass("BPU-002", assigned)
    assert_pass("BPU-002", grouped)


def test_bpu_003_role_depth_cutoff_is_ten() -> None:
    assert_pass("BPU-003", overlay("hardened_org", user_roles=roles(10)))
    assert_fail("BPU-003", overlay("hardened_org", user_roles=roles(11)), [("low", ("00E000000000010",))])


def test_bpu_004_only_open_jobs_owned_by_an_inactive_user() -> None:
    inactive = [{"Id": "005USER00000011", "IsActive": False}]
    waiting = {
        "Id": "08e000000000001",
        "State": "WAITING",
        "OwnerId": "005USER00000011",
        "CronJobDetail": {"Name": "Nightly"},
    }
    done = {**waiting, "State": "COMPLETE"}
    assert_fail(
        "BPU-004",
        overlay("hardened_org", users=inactive, cron_triggers=[waiting]),
        [("medium", ("08e000000000001",))],
    )
    assert_pass("BPU-004", overlay("hardened_org", users=inactive, cron_triggers=[done]))
    assert_pass(
        "BPU-004",
        overlay(
            "hardened_org",
            users=[{"Id": "005USER00000011", "IsActive": True}],
            cron_triggers=[waiting],
        ),
    )


def test_bpu_005_api_only_and_minimum_access_pass() -> None:
    def user(profile: str, user_id: str = "005API000000001") -> dict[str, object]:
        return {
            "Id": user_id,
            "IsActive": True,
            "UserType": "Standard",
            "Username": "etl-sync@example.test",
            "Name": "ETL",
            "ProfileId": "00eAPI000000001",
            "Profile": {"Name": profile},
        }

    named = overlay(
        "hardened_org",
        users=[user("Standard User")],
        permission_sets=[],
        permission_set_assignments=[],
    )
    api_only = overlay(
        "hardened_org",
        users=[user("API Only")],
        permission_sets=[],
        permission_set_assignments=[],
    )
    minimum = overlay(
        "hardened_org",
        users=[user("Minimum Access - Salesforce")],
        permission_sets=[],
        permission_set_assignments=[],
    )
    permitted = overlay(
        "hardened_org",
        users=[user("Standard User")],
        permission_sets=[
            {
                "Id": "0PSAPI000000001",
                "IsOwnedByProfile": True,
                "ProfileId": "00eAPI000000001",
                "PermissionsApiUserOnly": True,
            }
        ],
        permission_set_assignments=[],
    )
    assert_fail("BPU-005", named, [("low", ("005API000000001",))])
    assert_pass("BPU-005", api_only)
    assert_pass("BPU-005", minimum)
    assert_pass("BPU-005", permitted)
