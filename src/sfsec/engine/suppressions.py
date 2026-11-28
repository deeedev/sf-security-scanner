"""Suppressions. An expires date is inclusive; the next day the suppression is ignored."""

from __future__ import annotations

from datetime import date, datetime

from sfsec.config import Suppression
from sfsec.engine.models import Finding, finding_fingerprint


def apply_suppressions(
    findings: list[Finding],
    suppressions: list[Suppression],
    now: datetime,
) -> list[str]:
    """Mark matching findings suppressed. Expired suppressions become warnings."""
    warnings: list[str] = []
    active: dict[str, list[Suppression]] = {}
    today = now.date()
    for suppression in suppressions:
        if suppression.expires is not None and _expired(suppression.expires, today):
            warnings.append(
                f"suppression for {suppression.rule} expired on {suppression.expires.isoformat()} and was ignored"
            )
            continue
        active.setdefault(suppression.rule, []).append(suppression)
    for finding in findings:
        matched = active.get(finding.rule_id, [])
        whole = [item for item in matched if item.entity is None]
        if whole:
            finding.suppressed = True
            finding.suppression_reason = whole[0].reason
            continue
        by_entity = {item.entity: item.reason for item in matched if item.entity}
        if not by_entity or not finding.affected:
            continue
        remaining = [item for item in finding.affected if item.id not in by_entity]
        removed = [item.id for item in finding.affected if item.id in by_entity]
        if not removed:
            continue
        if not remaining:
            finding.suppressed = True
            finding.suppression_reason = by_entity[removed[0]]
            continue
        finding.affected = remaining
        finding.fingerprint = finding_fingerprint(finding.rule_id, [item.id for item in remaining])
        evidence = dict(finding.evidence)
        evidence["suppressed_entities"] = removed
        finding.evidence = evidence
    return warnings


def _expired(expires: date, today: date) -> bool:
    """True the day after expires. The expires date itself is still active."""
    return expires < today
