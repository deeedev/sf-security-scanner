"""Active-assignee filter for permission sets and profiles."""

from __future__ import annotations

from datetime import datetime, timezone

from sfsec.engine.models import Status
from sfsec.engine.registry import get_rule
from sfsec.engine.runner import analyze
from sfsec.rules import load_rules
from sfsec.rules.support import permset_label
from sfsec.snapshot import Snapshot
from tests.org_factory import (
    PROFILE_ADMIN,
    PS_ADMIN,
    PS_GUEST,
    PS_POWER,
    PS_STD,
    USER_A,
    USER_CLONE,
    USER_E,
    build_snapshot,
)

WHEN = datetime(2026, 11, 28, 10, 0, tzinfo=timezone.utc)
GENERATED = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)
_WIDE = [{"startAddress": "0.0.0.0", "endAddress": "255.255.255.255"}]


def _rule(snapshot: Snapshot, rule_id: str) -> object:
    load_rules()
    rule = get_rule(rule_id)
    assert rule is not None
    report = analyze(snapshot, rules=[rule], now=WHEN, generated_at=GENERATED)
    return report.results[0]


def _permset(
    perm_id: str,
    label: str,
    *,
    owned: bool = False,
    profile_id: str | None = None,
    profile_name: str | None = None,
    user_type: str = "Standard",
    group_id: str | None = None,
    modify_all_data: bool = False,
) -> dict[str, object]:
    return {
        "Id": perm_id,
        "Name": label.replace(" ", "_"),
        "Label": label,
        "Type": "Group" if group_id else "Regular",
        "IsOwnedByProfile": owned,
        "ProfileId": profile_id,
        "Profile": {"Name": profile_name, "UserType": user_type} if profile_name else None,
        "PermissionSetGroupId": group_id,
        "PermissionsModifyAllData": modify_all_data,
    }


def _object(item_id: str, parent: str, sobject: str, *, view: bool = False, modify: bool = False) -> dict[str, object]:
    return {
        "Id": item_id,
        "ParentId": parent,
        "SobjectType": sobject,
        "PermissionsViewAllRecords": view,
        "PermissionsModifyAllRecords": modify,
    }


def test_profile_owned_permission_set_uses_the_profile_name() -> None:
    assert (
        permset_label(
            {
                "Label": "00eFAKEPROFILE1",
                "Name": "X00eFAKEPROFILE1",
                "Profile": {"Name": "Analytics Cloud Integration User", "UserType": "Standard"},
            }
        )
        == "Analytics Cloud Integration User"
    )


def test_priv009_one_finding_per_assigned_permission_set() -> None:
    snapshot = build_snapshot("insecure_org")
    snapshot.datasets["permission_sets"].records.extend(
        [
            _permset("0PSDIRECT000001", "Direct View"),
            _permset("0PSUNUSED000001", "Unused View"),
            _permset("0PSOLD000000001", "Old View"),
            _permset("0PSGROUP0000001", "Grouped View", group_id="0PG000000000099"),
            _permset("0PSADMINVIEW001", "Admin Object", modify_all_data=True),
        ]
    )
    snapshot.datasets["users"].records.append(
        {
            "Id": "005INACTIVE0001",
            "Username": "old@example.test",
            "Name": "old",
            "Email": "old@example.test",
            "IsActive": False,
            "UserType": "Standard",
            "ProfileId": PROFILE_ADMIN,
            "Profile": {"Name": "System Administrator", "UserType": "Standard"},
        }
    )
    snapshot.datasets["permission_set_assignments"].records.extend(
        [
            {
                "Id": "0PaDIRECT000001",
                "AssigneeId": USER_E,
                "PermissionSetId": "0PSDIRECT000001",
                "PermissionSetGroupId": None,
            },
            {
                "Id": "0PaOLD000000001",
                "AssigneeId": "005INACTIVE0001",
                "PermissionSetId": "0PSOLD000000001",
                "PermissionSetGroupId": None,
            },
            {
                "Id": "0PaGROUP0000001",
                "AssigneeId": USER_E,
                "PermissionSetId": "0PaGROUPIGNORE",
                "PermissionSetGroupId": "0PG000000000099",
            },
            {
                "Id": "0PaADMINVIEW001",
                "AssigneeId": USER_A,
                "PermissionSetId": "0PSADMINVIEW001",
                "PermissionSetGroupId": None,
            },
        ]
    )
    snapshot.datasets["object_permissions"].records.extend(
        [
            _object("110ACCT00000002", PS_STD, "Account", modify=True),
            _object("110LEAD00000001", "0PSDIRECT000001", "Lead", view=True, modify=True),
            _object("110CASE00000001", "0PSUNUSED000001", "Case", view=True),
            _object("110OPP000000001", "0PSOLD000000001", "Opportunity", view=True),
            _object("110OPP000000002", "0PSGROUP0000001", "Opportunity", view=True),
            _object("110QUOTE0000001", "0PSADMINVIEW001", "Quote", view=True),
            _object("110USER00000001", PS_GUEST, "User", view=True),
        ]
    )
    result = _rule(snapshot, "PRIV-009")
    assert result.status == Status.FAIL
    by_name = {finding.summary.split(" can ", 1)[0]: finding for finding in result.findings}
    assert set(by_name) == {"Standard User", "Direct View", "Grouped View"}
    standard = by_name["Standard User"]
    assert [(item.name, item.detail) for item in standard.affected] == [
        ("Account", "view_all=false, modify_all=true"),
        ("Contact", "view_all=true, modify_all=false"),
    ]
    assert standard.evidence["assignees"] >= 1
    assert standard.evidence["objects"] == [
        {"sobject": "Account", "modify_all": True, "view_all": False},
        {"sobject": "Contact", "modify_all": False, "view_all": True},
    ]
    direct = by_name["Direct View"].affected[0]
    assert direct.name == "Lead"
    assert direct.detail == "view_all=true, modify_all=true"
    assert direct.id == "0PSDIRECT000001:Lead"


def test_priv007_and_priv011_ignore_inactive_holders() -> None:
    snapshot = build_snapshot("insecure_org")
    for user in snapshot.datasets["users"].records:
        if user["Id"] in {USER_CLONE, USER_A}:
            user["IsActive"] = False
    assert _rule(snapshot, "PRIV-007").status == Status.PASS
    assert _rule(snapshot, "PRIV-011").status == Status.PASS


def test_priv003_ignores_an_unassigned_powerful_set() -> None:
    snapshot = build_snapshot("insecure_org")
    snapshot.datasets["permission_sets"].records.append(
        _permset("0PSLONELY000001", "Lonely Power", modify_all_data=True)
    )
    result = _rule(snapshot, "PRIV-003")
    names = [item.name for finding in result.findings for item in finding.affected]
    assert "Lonely Power" not in names
    assert "Superuser" in names


def test_auth003_ignores_a_profile_nobody_privileged_holds() -> None:
    snapshot = build_snapshot("insecure_org")
    snapshot.datasets["profiles_metadata"].records.append(
        {"fullName": "Dormant Admin", "custom": True, "loginIpRanges": []}
    )
    snapshot.datasets["permission_sets"].records.append(
        _permset(
            "0PSDORMANT00001",
            "Dormant Admin",
            owned=True,
            profile_id="00eDORMANT00001",
            profile_name="Dormant Admin",
            modify_all_data=True,
        )
    )
    result = _rule(snapshot, "AUTH-003")
    names = [item.name for finding in result.findings for item in finding.affected]
    assert "Dormant Admin" not in names
    assert "System Administrator" in names


def test_net002_skips_a_profile_only_when_it_is_tied_to_nobody() -> None:
    snapshot = build_snapshot("insecure_org")
    snapshot.datasets["profiles_metadata"].records.extend(
        [
            {"fullName": "Unused Wide", "custom": True, "loginIpRanges": _WIDE},
            {"fullName": "Admin", "custom": False, "loginIpRanges": _WIDE},
            {"fullName": "Mystery Wide", "custom": True, "loginIpRanges": _WIDE},
        ]
    )
    snapshot.datasets["permission_sets"].records.append(
        _permset(
            "0PSUNUSEDWIDE1",
            "Unused Wide",
            owned=True,
            profile_id="00eUNUSEDWIDE1",
            profile_name="Unused Wide",
        )
    )
    held = _rule(snapshot, "NET-002")
    held_names = {item.name for finding in held.findings for item in finding.affected}
    assert "Cloned Admin" in held_names
    assert "Admin" in held_names
    assert "Mystery Wide" in held_names
    assert "Unused Wide" not in held_names

    for user in snapshot.datasets["users"].records:
        if user.get("ProfileId") == PROFILE_ADMIN:
            user["IsActive"] = False
    quiet = _rule(snapshot, "NET-002")
    quiet_names = {item.name for finding in quiet.findings for item in finding.affected}
    assert "Admin" not in quiet_names
    assert "Cloned Admin" in quiet_names

    users = snapshot.datasets["users"]
    snapshot.datasets["users"] = users.model_copy(update={"status": "unavailable", "reason": "hidden", "records": []})
    unknown = _rule(snapshot, "NET-002")
    unknown_names = {item.name for finding in unknown.findings for item in finding.affected}
    assert "Unused Wide" in unknown_names
    assert "Mystery Wide" in unknown_names


def test_guest_profile_counts_for_an_active_guest_or_an_active_site() -> None:
    snapshot = build_snapshot("insecure_org")
    for user in snapshot.datasets["users"].records:
        if user.get("UserType") == "Guest":
            user["IsActive"] = False
    snapshot.datasets["sites"].records.clear()
    snapshot.datasets["networks"].records.clear()
    assert _rule(snapshot, "GUEST-003").status == Status.PASS

    snapshot.datasets["sites"].records.append(
        {"Id": "0DM000000000009", "Name": "Spare", "Status": "Active", "GuestUserId": None}
    )
    assert _rule(snapshot, "GUEST-003").status == Status.FAIL

    snapshot.datasets["sites"].records.clear()
    for user in snapshot.datasets["users"].records:
        if user.get("UserType") == "Guest":
            user["IsActive"] = True
    assert _rule(snapshot, "GUEST-003").status == Status.FAIL


def test_standard_user_profile_is_held_without_an_assignment_row() -> None:
    """The fixture assigns Standard User through ProfileId, not PermissionSetAssignment."""
    snapshot = build_snapshot("insecure_org")
    assigned = {row.get("PermissionSetId") for row in snapshot.datasets["permission_set_assignments"].records}
    assert PS_STD not in assigned
    assert PS_ADMIN in assigned
    assert PS_POWER in assigned
    result = _rule(snapshot, "PRIV-009")
    assert result.status == Status.FAIL
    assert result.findings[0].affected[0].name == "Contact"
