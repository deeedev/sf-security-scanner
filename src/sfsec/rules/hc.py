"""Health Check seed rule."""

from __future__ import annotations

from sfsec.engine.models import AffectedItem, Severity, Status
from sfsec.engine.rule import RuleContext, RuleOutcome, build_finding, registered, rule

_REFERENCE = ("https://help.salesforce.com/s/articleView?id=sf.security_health_check.htm&type=5",)


@rule(
    id="HC-001",
    title="Health Check score below baseline",
    category="Health Check",
    severity=Severity.HIGH,
    requires=("health_check",),
    description=(
        "Salesforce Health Check summarizes org settings against a baseline. "
        "A score under 80 means medium or high risk settings are still open."
    ),
    risk=(
        "A low Health Check score means session, password, or access settings "
        "are weaker than Salesforce's baseline and are easier to abuse."
    ),
    remediation=(
        "Open Setup > Security > Health Check. Fix each high-risk setting, "
        "then re-check until the score is at least 80."
    ),
    references=_REFERENCE,
    tags=("health-check",),
)
def check_health_score(ctx: RuleContext) -> RuleOutcome:
    """Score under 55 is high, under 80 is medium, and 80 or above passes."""
    records = ctx.records("health_check")
    if not records or records[0].get("Score") is None:
        return RuleOutcome(Status.NOT_EVALUATED, reason="health check score is missing")
    try:
        score = float(records[0]["Score"])
    except (TypeError, ValueError):
        return RuleOutcome(Status.NOT_EVALUATED, reason="health check score is not numeric")
    if score >= 80:
        return RuleOutcome(Status.PASS)
    severity = Severity.HIGH if score < 55 else Severity.MEDIUM
    record = records[0]
    finding = build_finding(
        registered("HC-001"),
        summary=f"Health Check score is {score:g} (baseline review starts at 80)",
        severity=severity,
        affected=[
            AffectedItem(
                type="SecurityHealthCheck",
                id=str(record.get("Id") or record.get("DurableId") or "health-check"),
                name="Health Check",
                detail=f"score {score:g}",
            )
        ],
        evidence={"score": score, "total": 1},
    )
    return RuleOutcome(Status.FAIL, findings=[finding])
