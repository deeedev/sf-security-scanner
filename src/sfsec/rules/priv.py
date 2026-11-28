"""Privileged access seed rule."""

from __future__ import annotations

from sfsec.engine.models import AffectedItem, Severity, Status
from sfsec.engine.rule import RuleContext, RuleOutcome, build_finding, registered, rule

_REFERENCE = ("https://help.salesforce.com/s/articleView?id=sf.admin_userperms.htm&type=5",)


@rule(
    id="PRIV-001",
    title="Too many users hold Modify All Data",
    category="Privileged Access",
    severity=Severity.HIGH,
    requires=("permission_sets", "permission_set_assignments", "users"),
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
    references=_REFERENCE,
    tags=("least-privilege",),
)
def check_modify_all_data(ctx: RuleContext) -> RuleOutcome:
    """Fail when active Modify All Data users exceed the configured threshold."""
    threshold = ctx.config.thresholds.max_modify_all_data_users
    holders = [
        user
        for user in ctx.users_with_permission("PermissionsModifyAllData")
        if user.get("IsActive") is True and isinstance(user.get("Id"), str)
    ]
    holders.sort(key=lambda user: str(user["Id"]))
    if len(holders) <= threshold:
        return RuleOutcome(Status.PASS)
    affected = [
        AffectedItem(
            type="User",
            id=str(user["Id"]),
            name=_label(user),
            detail="PermissionsModifyAllData",
        )
        for user in holders
    ]
    finding = build_finding(
        registered("PRIV-001"),
        summary=(f"{len(holders)} active users have Modify All Data (threshold {threshold})"),
        affected=affected,
        evidence={"total": len(holders), "threshold": threshold},
    )
    return RuleOutcome(Status.FAIL, findings=[finding])


def _label(user: dict[str, object]) -> str | None:
    for key in ("Username", "Name"):
        value = user.get(key)
        if isinstance(value, str) and value:
            return value
    return None
