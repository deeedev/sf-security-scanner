"""Guest user object-permission seed rule."""

from __future__ import annotations

from typing import Any

from sfsec.coerce import as_true
from sfsec.engine.models import AffectedItem, Severity, Status
from sfsec.engine.rule import RuleContext, RuleOutcome, build_finding, registered, rule

_REFERENCE = ("https://help.salesforce.com/s/articleView?id=sf.networks_secure_guest_users.htm&type=5",)


@rule(
    id="GUEST-002",
    title="Guest users can access objects",
    category="Guest Access",
    severity=Severity.CRITICAL,
    requires=("object_permissions", "permission_sets", "users", "permission_set_assignments"),
    description=(
        "One finding per guest permission set and object. View All or Modify All "
        "on any object is critical, create/edit/delete on any object is critical, "
        "and read on a sensitive object is high."
    ),
    risk=(
        "Guest users are unauthenticated. Object permissions on that profile are "
        "reachable by anyone who can open the Experience Cloud site."
    ),
    remediation=(
        "Open Setup > Digital Experiences > All Sites, then Workspaces > Administration "
        "> Members, and open the guest user profile. Remove object permissions so "
        "guests have no create, edit, delete, view-all, or modify-all rights, and no "
        "read on sensitive objects such as Account or Contact."
    ),
    references=_REFERENCE,
    tags=("guest", "sharing"),
)
def check_guest_objects(ctx: RuleContext) -> RuleOutcome:
    """Highest severity wins when one object permission trips more than one condition."""
    guests = {permset["Id"]: permset for permset in ctx.guest_permission_sets() if permset.get("Id")}
    if not guests:
        return RuleOutcome(Status.PASS)
    sensitive = {name.lower() for name in ctx.config.thresholds.sensitive_objects}
    findings = []
    for perm in ctx.records("object_permissions"):
        parent = perm.get("ParentId")
        if parent not in guests:
            continue
        sobject = str(perm.get("SobjectType") or "")
        severity = _severity(perm, sobject, sensitive)
        if severity is None:
            continue
        permset = guests[parent]
        label = permset.get("Label") or permset.get("Name") or parent
        item_id = str(perm.get("Id") or f"{parent}:{sobject}")
        findings.append(
            build_finding(
                registered("GUEST-002"),
                summary=f"Guest permission set {label} can access {sobject}",
                severity=severity,
                affected=[
                    AffectedItem(
                        type="ObjectPermissions",
                        id=item_id,
                        name=sobject,
                        detail=str(label),
                    )
                ],
                evidence={
                    "total": 1,
                    "parent_id": parent,
                    "sobject": sobject,
                    "read": as_true(perm.get("PermissionsRead")),
                    "create": as_true(perm.get("PermissionsCreate")),
                    "edit": as_true(perm.get("PermissionsEdit")),
                    "delete": as_true(perm.get("PermissionsDelete")),
                    "view_all": as_true(perm.get("PermissionsViewAllRecords")),
                    "modify_all": as_true(perm.get("PermissionsModifyAllRecords")),
                },
            )
        )
    if not findings:
        return RuleOutcome(Status.PASS)
    return RuleOutcome(Status.FAIL, findings=findings)


def _severity(perm: dict[str, Any], sobject: str, sensitive: set[str]) -> Severity | None:
    if as_true(perm.get("PermissionsViewAllRecords")) or as_true(perm.get("PermissionsModifyAllRecords")):
        return Severity.CRITICAL
    if (
        as_true(perm.get("PermissionsCreate"))
        or as_true(perm.get("PermissionsEdit"))
        or as_true(perm.get("PermissionsDelete"))
    ):
        return Severity.CRITICAL
    if as_true(perm.get("PermissionsRead")) and sobject.lower() in sensitive:
        return Severity.HIGH
    return None
