"""Certificate seed rule."""

from __future__ import annotations

from sfsec.coerce import as_int, as_true
from sfsec.engine.models import AffectedItem, Severity, Status
from sfsec.engine.rule import RuleContext, RuleOutcome, build_finding, registered, rule
from sfsec.timeutil import parse_datetime

_REFERENCE = ("https://help.salesforce.com/s/articleView?id=sf.security_keys_about.htm&type=5",)


@rule(
    id="INTEG-006",
    title="Certificate expiry, key size, or exportable private key",
    category="Integrations",
    severity=Severity.HIGH,
    requires=("certificates",),
    description=(
        "One finding per certificate. Expiry inside cert_expiry_warning_days (default 30) "
        "is high, an already expired certificate is medium, a key shorter than 2048 bits "
        "is medium, and an exportable private key is low. The highest issue sets the severity."
    ),
    risk=(
        "An expired or weak certificate breaks SSO and signed requests, and an exportable "
        "private key can be copied out of the org."
    ),
    remediation=(
        "Open Setup > Security > Certificate and Key Management. Create a replacement "
        "certificate of at least 2048 bits, switch consumers to it before the old one "
        "expires, and leave the private key non-exportable unless a documented process "
        "requires the export."
    ),
    references=_REFERENCE,
    tags=("certificates",),
)
def check_certificates(ctx: RuleContext) -> RuleOutcome:
    """Boundary day of the warning window is included. Expired is not also 'expiring'."""
    window = ctx.config.thresholds.cert_expiry_warning_days
    findings = []
    for record in ctx.records("certificates"):
        if not isinstance(record.get("Id"), str):
            continue
        issues = _issues(record, ctx, window)
        if not issues:
            continue
        severity = max(issues, key=lambda item: item[0].rank)[0]
        detail = "; ".join(text for _severity, text in issues)
        name = str(record.get("DeveloperName") or record.get("MasterLabel") or record["Id"])
        findings.append(
            build_finding(
                registered("INTEG-006"),
                summary=f"Certificate {name}: {detail}",
                severity=severity,
                affected=[AffectedItem(type="Certificate", id=record["Id"], name=name, detail=detail)],
                evidence={"total": len(issues), "issues": [text for _severity, text in issues]},
            )
        )
    if not findings:
        return RuleOutcome(Status.PASS)
    return RuleOutcome(Status.FAIL, findings=findings)


def _issues(record: dict[str, object], ctx: RuleContext, window: int) -> list[tuple[Severity, str]]:
    issues: list[tuple[Severity, str]] = []
    expires = parse_datetime(record.get("ExpirationDate"))
    if expires is not None:
        days = (expires.date() - ctx.now.date()).days
        if days < 0:
            issues.append((Severity.MEDIUM, f"expired {-days} days ago"))
        elif days <= window:
            issues.append((Severity.HIGH, f"expires in {days} days"))
    key_size = as_int(record.get("KeySize"))
    if key_size is not None and key_size < 2048:
        issues.append((Severity.MEDIUM, f"key size {key_size}"))
    if as_true(record.get("IsPrivateKeyExportable")):
        issues.append((Severity.LOW, "private key is exportable"))
    return issues
