"""Privileged access rules. Effective permissions come from the rule context index."""

from __future__ import annotations

from typing import Any

from sfsec.coerce import as_true
from sfsec.engine.models import AffectedItem, Severity
from sfsec.engine.rule import RuleContext, RuleOutcome, build_finding, registered, rule
from sfsec.rules.support import (
    POWER_PERMS,
    active_users,
    done,
    failed,
    granted_names,
    has_field,
    integration_text,
    is_guest_permset,
    one,
    permset_label,
    profile_name,
    sensitive_names,
    skip,
    user_item,
    users_with,
)

_PERMS = ("https://help.salesforce.com/s/articleView?id=sf.admin_userperms.htm&type=5",)
_PERMSETS = ("https://help.salesforce.com/s/articleView?id=sf.perm_sets_overview.htm&type=5",)
_PASSWORD = ("https://help.salesforce.com/s/articleView?id=sf.user_password_expiration.htm&type=5",)
_MFA = ("https://help.salesforce.com/s/articleView?id=sf.security_mfa.htm&type=5",)
_REQUIRES = ("permission_sets", "permission_set_assignments", "users")
_BYPASS = "PermissionsBypassMFAForUiLogins"


@rule(
    id="PRIV-001",
    title="Too many users hold Modify All Data",
    category="Privileged Access",
    severity=Severity.HIGH,
    requires=_REQUIRES,
    description=(
        "Counts active users whose effective permissions include Modify All Data "
        "through a profile, a permission set, or a permission set group."
    ),
    risk=(
        "Modify All Data bypasses sharing. Every extra holder is an account that "
        "can read and change records the sharing model was meant to protect."
    ),
    remediation=(
        "Open Setup > Users > Permission Sets and Setup > Users > Profiles. "
        "Remove Modify All Data from every permission set that does not belong to "
        "a named break-glass administrator, then unassign it until the active count "
        "is within max_modify_all_data_users (default 3)."
    ),
    references=_PERMS,
    tags=("least-privilege",),
)
def check_modify_all_data(ctx: RuleContext) -> RuleOutcome:
    """Fail when active Modify All Data users exceed the configured threshold."""
    return _count_permission(
        ctx,
        "PRIV-001",
        "PermissionsModifyAllData",
        ctx.config.thresholds.max_modify_all_data_users,
        "Modify All Data",
    )


@rule(
    id="PRIV-002",
    title="Too many users hold View All Data",
    category="Privileged Access",
    severity=Severity.MEDIUM,
    requires=_REQUIRES,
    description="Counts active users whose effective permissions include View All Data.",
    risk=(
        "View All Data ignores sharing for every object. A wide set of holders makes a single stolen password a full "
        "read of the org."
    ),
    remediation=(
        "Open Setup > Users > Permission Sets and Setup > Users > Profiles. "
        "Remove View All Data until the active count is within max_view_all_data_users (default 5)."
    ),
    references=_PERMS,
    tags=("least-privilege",),
)
def check_view_all_data(ctx: RuleContext) -> RuleOutcome:
    """Fail when active View All Data users exceed the configured threshold."""
    return _count_permission(
        ctx,
        "PRIV-002",
        "PermissionsViewAllData",
        ctx.config.thresholds.max_view_all_data_users,
        "View All Data",
    )


@rule(
    id="PRIV-003",
    title="Non-profile permission set grants powerful permissions",
    category="Privileged Access",
    severity=Severity.MEDIUM,
    requires=_REQUIRES,
    description=(
        "One finding per permission set or permission set group that is not owned by a profile, "
        "grants a powerful system permission, and has at least one active assignee. "
        "Modify All Data or Author Apex raises the finding to high."
    ),
    risk=(
        "A permission set is easy to assign and hard to notice. Powerful permissions on it spread admin rights without "
        "a profile change."
    ),
    remediation=(
        "Open Setup > Users > Permission Sets. Remove Modify All Data, Author Apex, Manage Users, "
        "and the other powerful permissions from sets that are not a named admin role, or remove the "
        "active assignments."
    ),
    references=_PERMSETS,
    tags=("least-privilege",),
)
def check_powerful_permsets(ctx: RuleContext) -> RuleOutcome:
    """Profile-owned sets are excluded. A set with no active assignee is not a finding."""
    findings = []
    for permset in ctx.records("permission_sets"):
        if as_true(permset.get("IsOwnedByProfile")) or not isinstance(permset.get("Id"), str):
            continue
        granted = granted_names(permset) & set(POWER_PERMS)
        if not granted:
            continue
        holders = ctx.active_assignees(permset)
        if not holders:
            continue
        high = "PermissionsModifyAllData" in granted or "PermissionsAuthorApex" in granted
        label = permset_label(permset)
        findings.append(
            build_finding(
                registered("PRIV-003"),
                summary=f"{label} grants {', '.join(sorted(granted))} to {len(holders)} active user(s)",
                severity=Severity.HIGH if high else Severity.MEDIUM,
                affected=[
                    AffectedItem(
                        type="PermissionSet",
                        id=permset["Id"],
                        name=label,
                        detail=", ".join(sorted(name.removeprefix("Permissions") for name in granted)),
                    )
                ],
                evidence={"total": 1, "permissions": sorted(granted), "assignees": len(holders)},
            )
        )
    return failed(findings)


@rule(
    id="PRIV-004",
    title="Integration user holds Modify All Data or View All Data",
    category="Privileged Access",
    severity=Severity.HIGH,
    requires=_REQUIRES,
    description=(
        "Active API-only users, and users whose username, profile, or permission set name matches "
        "integration, api, service, etl, sync, mulesoft, boomi, or informatica, must not hold "
        "Modify All Data or View All Data."
    ),
    risk=(
        "An integration account is often unattended and long-lived. Broad data rights on it outlive the integration "
        "that needed them."
    ),
    remediation=(
        "Open Setup > Users > Users, open the integration user, and replace Modify All Data or View All Data "
        "with object permissions on the objects the integration actually writes. Prefer a named integration "
        "user per system."
    ),
    references=_PERMS,
    tags=("integrations",),
)
def check_integration_admins(ctx: RuleContext) -> RuleOutcome:
    """A name match is enough; PermissionsApiUserOnly is enough on its own."""
    flagged = []
    for user in active_users(ctx):
        user_id = str(user["Id"])
        granted = ctx.effective_permissions(user_id)
        if "PermissionsModifyAllData" not in granted and "PermissionsViewAllData" not in granted:
            continue
        if "PermissionsApiUserOnly" in granted or _integration_user(ctx, user):
            flagged.append(user)
    if not flagged:
        return done()
    return one(
        "PRIV-004",
        summary=f"{len(flagged)} integration or API-only user(s) hold Modify All Data or View All Data",
        affected=[user_item(user, "integration admin") for user in flagged],
        evidence={"total": len(flagged)},
    )


@rule(
    id="PRIV-005",
    title="Active users with Password Never Expires",
    category="Privileged Access",
    severity=Severity.MEDIUM,
    requires=_REQUIRES,
    description="Active users whose effective permissions include Password Never Expires.",
    risk=(
        "A password that never expires stays valid after the person leaves, unless someone remembers to deactivate the "
        "user."
    ),
    remediation=(
        "Open Setup > Users > Profiles or Setup > Users > Permission Sets and clear Password Never Expires. "
        "Use a permission set with an expiration date for the few accounts that are break-glass."
    ),
    references=_PASSWORD,
    tags=("passwords",),
)
def check_password_never_expires(ctx: RuleContext) -> RuleOutcome:
    """Any active holder is a finding. The threshold is zero."""
    holders = users_with(ctx, "PermissionsPasswordNeverExpires")
    if not holders:
        return done()
    return one(
        "PRIV-005",
        summary=f"{len(holders)} active user(s) have Password Never Expires",
        affected=[user_item(user, "Password Never Expires") for user in holders],
        evidence={"total": len(holders)},
    )


@rule(
    id="PRIV-006",
    title="Users can change access without being full admins",
    category="Privileged Access",
    severity=Severity.MEDIUM,
    requires=_REQUIRES,
    description=(
        "Active users who can manage users, assign permission sets, or manage profiles, "
        "but who do not have Modify All Data."
    ),
    risk=(
        "These users can grant themselves or someone else a stronger permission set without holding the admin "
        "permission the org watches."
    ),
    remediation=(
        "Open Setup > Users > Permission Sets. Remove Manage Users, Assign Permission Sets, "
        "and Manage Profiles and Permission Sets from users who are not full administrators."
    ),
    references=_PERMS,
    tags=("least-privilege",),
)
def check_privilege_escalation(ctx: RuleContext) -> RuleOutcome:
    """Modify All Data holders are full admins and are not listed here."""
    keys = (
        "PermissionsManageUsers",
        "PermissionsAssignPermissionSets",
        "PermissionsManageProfilesPermissionsets",
    )
    flagged = []
    for user in active_users(ctx):
        granted = ctx.effective_permissions(str(user["Id"]))
        if "PermissionsModifyAllData" in granted:
            continue
        held = [key for key in keys if key in granted]
        if held:
            flagged.append((user, held))
    if not flagged:
        return done()
    return one(
        "PRIV-006",
        summary=f"{len(flagged)} user(s) can change access without Modify All Data",
        affected=[user_item(user, ", ".join(held)) for user, held in flagged],
        evidence={"total": len(flagged)},
    )


@rule(
    id="PRIV-007",
    title="Custom profile cloned from System Administrator",
    category="Privileged Access",
    severity=Severity.MEDIUM,
    requires=_REQUIRES,
    description=(
        "Profile-owned permission sets with Modify All Data whose profile name is not System Administrator "
        "and that have at least one active user. When profile metadata is present, only profiles marked custom "
        "are reported."
    ),
    risk=(
        "A cloned admin profile keeps Modify All Data under a name that reviews and Health Check do not treat as the "
        "standard admin."
    ),
    remediation=(
        "Open Setup > Users > Profiles. Clone nothing from System Administrator. "
        "Move the extra rights onto a permission set and delete the cloned profile, or remove Modify All Data from it."
    ),
    references=_PERMS,
    tags=("profiles",),
)
def check_cloned_admin_profiles(ctx: RuleContext) -> RuleOutcome:
    """System Administrator is never flagged. Custom comes from profiles_metadata when that dataset is ok."""
    custom_names = _custom_profile_names(ctx)
    metadata_ok, _reason = ctx.dataset_status("profiles_metadata")
    findings = []
    seen: set[str] = set()
    for permset in ctx.records("permission_sets"):
        if not as_true(permset.get("IsOwnedByProfile")) or not isinstance(permset.get("Id"), str):
            continue
        if "PermissionsModifyAllData" not in granted_names(permset):
            continue
        if not ctx.active_assignees(permset):
            continue
        name = profile_name(permset)
        if name == "System Administrator" or name in seen:
            continue
        if metadata_ok == "ok" and name not in custom_names:
            continue
        seen.add(name)
        findings.append(
            build_finding(
                registered("PRIV-007"),
                summary=f"Custom profile {name} has Modify All Data",
                affected=[
                    AffectedItem(type="Profile", id=str(permset.get("ProfileId") or permset["Id"]), name=name),
                ],
                evidence={"total": 1, "custom": name in custom_names},
            )
        )
    return failed(findings)


@rule(
    id="PRIV-008",
    title="Export Reports is held by most internal users",
    category="Privileged Access",
    severity=Severity.LOW,
    requires=_REQUIRES,
    description="Export Reports is a finding when more than half of active internal users hold it.",
    risk=(
        "Report export copies data out of sharing. When most users can do it, a stolen mailbox is enough to take the "
        "org's reports."
    ),
    remediation=(
        "Open Setup > Users > Profiles and Setup > Users > Permission Sets. "
        "Clear Export Reports except for the people who publish data outside the org."
    ),
    references=_PERMS,
    tags=("reports",),
)
def check_export_reports(ctx: RuleContext) -> RuleOutcome:
    """Exactly half of the internal users is not a finding. The comparison is strict."""
    internal = [user for user in ctx.active_internal_users() if isinstance(user.get("Id"), str)]
    if not internal:
        return done()
    holders = [user for user in internal if "PermissionsExportReport" in ctx.effective_permissions(str(user["Id"]))]
    if len(holders) * 2 <= len(internal):
        return done()
    return one(
        "PRIV-008",
        summary=f"{len(holders)} of {len(internal)} active internal users can export reports",
        affected=[user_item(user, "Export Reports") for user in holders],
        evidence={"total": len(holders), "internal_users": len(internal)},
    )


@rule(
    id="PRIV-009",
    title="Non-admin permission set can view or modify all records",
    category="Privileged Access",
    severity=Severity.MEDIUM,
    requires=("object_permissions", "permission_sets", "users", "permission_set_assignments"),
    description=(
        "One finding per permission set that has at least one active assignee, does not grant "
        "Modify All Data, and is not a guest profile, when it grants View All or Modify All on a "
        "sensitive object. Each object is an affected item with view_all and modify_all flags. "
        "A profile-owned set is included when an active user's profile matches it."
    ),
    risk=(
        "View All Records on Account or Contact ignores sharing for that object even when the user is not an "
        "administrator."
    ),
    remediation=(
        "Open Setup > Users > Permission Sets, then Object Settings for the sensitive object. "
        "Clear View All Records and Modify All Records. Use sharing rules when a team needs read access."
    ),
    references=_PERMS,
    tags=("sharing",),
)
def check_object_view_all(ctx: RuleContext) -> RuleOutcome:
    """Guest object rights are reported by GUEST-002, not here. One finding per permission set."""
    by_id = {permset["Id"]: permset for permset in ctx.records("permission_sets") if isinstance(permset.get("Id"), str)}
    sensitive = sensitive_names(ctx)
    grouped: dict[str, dict[str, tuple[bool, bool]]] = {}
    for perm in ctx.records("object_permissions"):
        parent = perm.get("ParentId")
        if not isinstance(parent, str):
            continue
        permset = by_id.get(parent)
        if permset is None or is_guest_permset(permset):
            continue
        if "PermissionsModifyAllData" in granted_names(permset):
            continue
        if not ctx.active_assignees(permset):
            continue
        sobject = str(perm.get("SobjectType") or "")
        if sobject.lower() not in sensitive:
            continue
        view_all = as_true(perm.get("PermissionsViewAllRecords"))
        modify_all = as_true(perm.get("PermissionsModifyAllRecords"))
        if not view_all and not modify_all:
            continue
        current = grouped.setdefault(parent, {}).get(sobject, (False, False))
        grouped[parent][sobject] = (current[0] or view_all, current[1] or modify_all)
    findings = []
    for parent in sorted(grouped):
        permset = by_id[parent]
        label = permset_label(permset)
        objects = grouped[parent]
        affected = [
            AffectedItem(
                type="ObjectPermissions",
                id=f"{parent}:{sobject}",
                name=sobject,
                detail=f"view_all={str(flags[0]).lower()}, modify_all={str(flags[1]).lower()}",
            )
            for sobject, flags in sorted(objects.items())
        ]
        findings.append(
            build_finding(
                registered("PRIV-009"),
                summary=f"{label} can view or modify all records on {len(affected)} sensitive object(s)",
                affected=affected,
                evidence={
                    "total": len(affected),
                    "assignees": len(ctx.active_assignees(permset)),
                    "objects": [
                        {"sobject": sobject, "view_all": flags[0], "modify_all": flags[1]}
                        for sobject, flags in sorted(objects.items())
                    ],
                },
            )
        )
    return failed(findings)


@rule(
    id="PRIV-010",
    title="User can bypass MFA for UI logins",
    category="Privileged Access",
    severity=Severity.HIGH,
    requires=_REQUIRES,
    description=(
        "Active users who hold PermissionsBypassMFAForUiLogins. "
        "When that field is absent from describe, the rule is not evaluated: the permission is not present "
        "in this org's API version/edition."
    ),
    risk=(
        "A bypass permission lets the user sign in to the UI with a password alone, which removes the MFA control the "
        "rest of the org relies on."
    ),
    remediation=(
        "Open Setup > Users > Permission Sets and Setup > Users > Profiles. "
        "Clear Bypass Multi-Factor Authentication for UI Logins, then confirm the user enrols an MFA method."
    ),
    references=_MFA,
    tags=("mfa",),
)
def check_mfa_bypass(ctx: RuleContext) -> RuleOutcome:
    """Missing field means the org's describe did not expose it. An explicit false is a pass."""
    if not has_field(ctx.records("permission_sets"), _BYPASS):
        return skip("permission not present in this org's API version/edition")
    holders = users_with(ctx, _BYPASS)
    if not holders:
        return done()
    return one(
        "PRIV-010",
        summary=f"{len(holders)} active user(s) can bypass MFA for UI logins",
        affected=[user_item(user, _BYPASS) for user in holders],
        evidence={"total": len(holders)},
    )


@rule(
    id="PRIV-011",
    title="Privileged permission set assignment has no expiration",
    category="Privileged Access",
    severity=Severity.INFO,
    requires=_REQUIRES,
    description=(
        "Assignments of a permission set that grants a powerful system permission to an active user, "
        "when the assignment has an ExpirationDate field and the value is blank. "
        "An inactive assignee is not a finding. The rule is not evaluated when the field was not collected."
    ),
    risk=(
        "A permanent assignment of a powerful permission set has no built-in end date, so access survives the project "
        "that justified it."
    ),
    remediation=(
        "Open Setup > Users > Permission Set Assignments, or the user's permission set assignments. "
        "Set an expiration date on every powerful assignment and review it before it renews."
    ),
    references=_PERMSETS,
    tags=("permission-sets",),
)
def check_assignment_expiry(ctx: RuleContext) -> RuleOutcome:
    """A blank ExpirationDate is unused. A missing key on every row is not evaluated."""
    assignments = ctx.records("permission_set_assignments")
    if not assignments:
        return done()
    if not has_field(assignments, "ExpirationDate"):
        return skip("ExpirationDate was not in the snapshot")
    privileged = {
        permset["Id"]: permset
        for permset in ctx.records("permission_sets")
        if isinstance(permset.get("Id"), str) and granted_names(permset) & set(POWER_PERMS)
    }
    active_ids = {user["Id"] for user in active_users(ctx)}
    flagged = []
    for row in assignments:
        if row.get("AssigneeId") not in active_ids:
            continue
        if "ExpirationDate" not in row or row.get("ExpirationDate"):
            continue
        permset = privileged.get(row.get("PermissionSetId"))
        if permset is None:
            continue
        item_id = str(row.get("Id") or f"{row.get('AssigneeId')}:{row.get('PermissionSetId')}")
        flagged.append(
            AffectedItem(
                type="PermissionSetAssignment",
                id=item_id,
                name=permset_label(permset),
                detail=str(row.get("AssigneeId") or ""),
            )
        )
    if not flagged:
        return done()
    return one(
        "PRIV-011",
        summary=f"{len(flagged)} privileged permission set assignment(s) have no expiration",
        affected=flagged,
        evidence={"total": len(flagged)},
    )


def _count_permission(
    ctx: RuleContext,
    rule_id: str,
    permission: str,
    threshold: int,
    label: str,
) -> RuleOutcome:
    holders = users_with(ctx, permission)
    if len(holders) <= threshold:
        return done()
    return one(
        rule_id,
        summary=f"{len(holders)} active users have {label} (threshold {threshold})",
        affected=[user_item(user, permission) for user in holders],
        evidence={"total": len(holders), "threshold": threshold},
    )


def _integration_user(ctx: RuleContext, user: dict[str, Any]) -> bool:
    texts = [user.get("Username"), profile_name(user)]
    user_id = str(user["Id"])
    assigned = {
        row.get("PermissionSetId")
        for row in ctx.records("permission_set_assignments")
        if row.get("AssigneeId") == user_id
    }
    profile_id = user.get("ProfileId")
    for permset in ctx.records("permission_sets"):
        if permset.get("Id") in assigned or (
            as_true(permset.get("IsOwnedByProfile")) and permset.get("ProfileId") == profile_id
        ):
            texts.extend([permset.get("Name"), permset.get("Label"), profile_name(permset)])
    return integration_text(*texts)


def _custom_profile_names(ctx: RuleContext) -> set[str]:
    names: set[str] = set()
    for record in ctx.records("profiles_metadata"):
        if not as_true(record.get("custom")):
            continue
        full_name = record.get("fullName")
        if isinstance(full_name, str) and full_name:
            names.add(full_name)
    return names
