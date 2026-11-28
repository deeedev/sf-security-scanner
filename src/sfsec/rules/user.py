"""User hygiene seed rule."""

from __future__ import annotations

from datetime import timedelta

from sfsec.engine.models import AffectedItem, Severity, Status
from sfsec.engine.rule import RuleContext, RuleOutcome, build_finding, registered, rule
from sfsec.timeutil import parse_datetime

_REFERENCE = ("https://help.salesforce.com/s/articleView?id=sf.users_deactivate.htm&type=5",)


@rule(
    id="USER-001",
    title="Active users with no recent login",
    category="User Hygiene",
    severity=Severity.MEDIUM,
    requires=("users",),
    description=(
        "Active users who have never logged in, or whose last login is older than "
        "inactive_days (default 90), still consume a licence and keep their access."
    ),
    risk=(
        "Dormant active users are unmonitored credentials. A password reset or a "
        "stolen session on one of them is less likely to be noticed."
    ),
    remediation=(
        "Open Setup > Users > Users. Deactivate accounts with no login in the "
        "configured window, or confirm the owner still needs the licence. "
        "Freeze the user first if you need to keep the record for audit."
    ),
    references=_REFERENCE,
    tags=("hygiene",),
)
def check_inactive_users(ctx: RuleContext) -> RuleOutcome:
    """A login on the cutoff instant is still recent. Older than that fails."""
    window = ctx.config.thresholds.inactive_days
    cutoff = ctx.now - timedelta(days=window)
    stale: list[dict[str, object]] = []
    for user in ctx.records("users"):
        if user.get("IsActive") is not True or not isinstance(user.get("Id"), str):
            continue
        last_login = parse_datetime(user.get("LastLoginDate"))
        if last_login is None or last_login < cutoff:
            stale.append(user)
    stale.sort(key=lambda user: str(user["Id"]))
    if not stale:
        return RuleOutcome(Status.PASS)
    affected = [
        AffectedItem(
            type="User",
            id=str(user["Id"]),
            name=_label(user),
            detail="no login within threshold" if user.get("LastLoginDate") else "never logged in",
        )
        for user in stale
    ]
    finding = build_finding(
        registered("USER-001"),
        summary=f"{len(stale)} active users have not logged in for {window} days",
        affected=affected,
        evidence={"total": len(stale), "inactive_days": window},
    )
    return RuleOutcome(Status.FAIL, findings=[finding])


def _label(user: dict[str, object]) -> str | None:
    for key in ("Username", "Name"):
        value = user.get(key)
        if isinstance(value, str) and value:
            return value
    return None
