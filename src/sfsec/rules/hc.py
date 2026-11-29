"""Health Check rules."""

from __future__ import annotations

import re
from typing import Any

from sfsec.engine.models import AffectedItem, Severity, Status
from sfsec.engine.rule import RuleContext, RuleOutcome, build_finding, registered, rule
from sfsec.rules.support import done, failed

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
        return done()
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


@rule(
    id="HC-002",
    title="Health Check high-risk setting",
    category="Health Check",
    severity=Severity.HIGH,
    requires=("health_check_risks",),
    description=(
        "Each SecurityHealthCheckRisks row whose risk is HIGH_RISK becomes one finding. "
        "The title names the setting group and the setting, and the evidence keeps the org value beside the "
        "standard value."
    ),
    risk="A high-risk Health Check setting is a configuration Salesforce's baseline treats as materially unsafe.",
    remediation=(
        "Open Setup > Security > Health Check. Expand the high-risk row and apply the standard value shown there, then "
        "refresh Health Check."
    ),
    references=_REFERENCE,
    tags=("health-check",),
)
def check_high_risks(ctx: RuleContext) -> RuleOutcome:
    """One high finding per HIGH_RISK row. Other risk levels belong to HC-003."""
    return failed(_risk_findings(ctx, "HC-002", {"HIGH_RISK": Severity.HIGH}))


@rule(
    id="HC-003",
    title="Health Check medium or low risk setting",
    category="Health Check",
    severity=Severity.MEDIUM,
    requires=("health_check_risks",),
    description=(
        "Each MEDIUM_RISK setting is a medium finding and each LOW_RISK setting is a low finding. "
        "INFORMATIONAL and MEETS_STANDARD rows are ignored."
    ),
    risk="Medium and low Health Check gaps are weaker than the baseline even when they are not the highest risk items.",
    remediation=(
        "Open Setup > Security > Health Check. Review the medium-risk and low-risk rows and align each org value with "
        "the standard value."
    ),
    references=_REFERENCE,
    tags=("health-check",),
)
def check_other_risks(ctx: RuleContext) -> RuleOutcome:
    """Severity comes from the row: medium risk stays medium, low risk is low."""
    return failed(_risk_findings(ctx, "HC-003", {"MEDIUM_RISK": Severity.MEDIUM, "LOW_RISK": Severity.LOW}))


def _risk_findings(ctx: RuleContext, rule_id: str, accepted: dict[str, Severity]) -> list[Any]:
    findings = []
    for record in ctx.records("health_check_risks"):
        risk = _risk_name(record)
        severity = accepted.get(risk)
        if severity is None:
            continue
        group = str(record.get("SettingGroup") or "Settings")
        setting = str(record.get("Setting") or risk)
        item_id = str(record.get("DurableId") or record.get("Id") or f"{group}:{setting}")
        org_value = record.get("OrgValue", record.get("OrgValueRaw"))
        standard_value = record.get("StandardValue", record.get("StandardValueRaw"))
        findings.append(
            build_finding(
                registered(rule_id),
                title=f"{group} {setting}",
                summary=f"{group} / {setting} is {risk}",
                severity=severity,
                affected=[
                    AffectedItem(type="SecurityHealthCheckRisks", id=item_id, name=setting, detail=group),
                ],
                evidence={
                    "total": 1,
                    "risk": risk,
                    "org_value": org_value,
                    "standard_value": standard_value,
                    "setting_group": group,
                    "setting": setting,
                },
            )
        )
    return findings


def _risk_name(record: dict[str, Any]) -> str:
    """Normalise Health Check risk labels across API versions.

    ``High Risk``, ``HIGH_RISK``, and ``HIGH-RISK`` all become ``HIGH_RISK``.
    """
    value = record.get("risk") or record.get("RiskType") or record.get("SettingRiskCategory") or ""
    text = re.sub(r"[^A-Za-z0-9]+", "_", str(value).strip()).strip("_").upper()
    aliases = {
        "HIGH": "HIGH_RISK",
        "MEDIUM": "MEDIUM_RISK",
        "LOW": "LOW_RISK",
        "INFO": "INFORMATIONAL",
        "INFORMATION": "INFORMATIONAL",
    }
    return aliases.get(text, text)
