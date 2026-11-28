"""Data exposure seed rule."""

from __future__ import annotations

from datetime import datetime, timezone

from sfsec.coerce import as_true
from sfsec.engine.models import AffectedItem, Severity, Status
from sfsec.engine.rule import RuleContext, RuleOutcome, build_finding, registered, rule
from sfsec.timeutil import parse_datetime

_REFERENCE = ("https://help.salesforce.com/s/articleView?id=sf.content_delivery_about.htm&type=5",)
_SHOWN = 50


@rule(
    id="DATA-001",
    title="Public file links without a password or expiry",
    category="Data Exposure",
    severity=Severity.MEDIUM,
    requires=("content_distributions",),
    description=(
        "Content deliveries that do not require a password and do not have an expiry "
        "date are public for as long as the link exists. The finding lists the 50 most "
        "recent and puts the full count in evidence."
    ),
    risk=(
        "Anyone with the link can open the file. Without a password or an end date the "
        "link stays valid after it is forwarded or indexed."
    ),
    remediation=(
        "Open the file in Salesforce Files, or Setup > Files if you are cleaning these "
        "up in bulk. Delete the public link or edit the content delivery so it requires "
        "a password and an expiry date. Prefer library sharing over public links."
    ),
    references=_REFERENCE,
    tags=("files",),
)
def check_public_links(ctx: RuleContext) -> RuleOutcome:
    """Both protections must be missing. A password or a real expiry is enough to pass a row."""
    exposed = [record for record in ctx.records("content_distributions") if _exposed(record)]
    if not exposed:
        return RuleOutcome(Status.PASS)
    exposed.sort(key=_recent, reverse=True)
    shown = exposed[:_SHOWN]
    affected = [
        AffectedItem(
            type="ContentDistribution",
            id=str(record["Id"]),
            name=str(record.get("Name") or record["Id"]),
            detail=str(record.get("DistributionPublicUrl") or ""),
        )
        for record in shown
        if isinstance(record.get("Id"), str)
    ]
    finding = build_finding(
        registered("DATA-001"),
        summary=f"{len(exposed)} public file links have no password and no expiry",
        affected=affected,
        evidence={"total": len(exposed), "shown": len(affected)},
    )
    return RuleOutcome(Status.FAIL, findings=[finding])


def _exposed(record: dict[str, object]) -> bool:
    if "PreferencesPasswordRequired" not in record:
        return False
    if "PreferencesExpires" not in record and "ExpiryDate" not in record:
        return False
    if not isinstance(record.get("Id"), str):
        return False
    has_password = as_true(record.get("PreferencesPasswordRequired"))
    has_expiry = as_true(record.get("PreferencesExpires")) and bool(record.get("ExpiryDate"))
    return not has_password and not has_expiry


def _recent(record: dict[str, object]) -> datetime:
    parsed = parse_datetime(record.get("CreatedDate"))
    if parsed is None:
        return datetime.min.replace(tzinfo=timezone.utc)
    return parsed
