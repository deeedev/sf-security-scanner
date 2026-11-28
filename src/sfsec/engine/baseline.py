"""Fingerprint diff between two reports."""

from __future__ import annotations

from sfsec.engine.models import Diff, DiffItem, Finding, Report, Status


def diff_reports(current: Report, previous: Report) -> Diff:
    """Compare unsuppressed FAIL findings by fingerprint."""
    current_items = _index(current)
    previous_items = _index(previous)
    new_ids = sorted(set(current_items) - set(previous_items))
    resolved_ids = sorted(set(previous_items) - set(current_items))
    unchanged = len(set(current_items) & set(previous_items))
    return Diff(
        new=[_item(current_items[fingerprint]) for fingerprint in new_ids],
        resolved=[_item(previous_items[fingerprint]) for fingerprint in resolved_ids],
        unchanged_count=unchanged,
    )


def _index(report: Report) -> dict[str, Finding]:
    indexed: dict[str, Finding] = {}
    for result in report.results:
        if result.status != Status.FAIL:
            continue
        for finding in result.findings:
            if finding.suppressed:
                continue
            indexed[finding.fingerprint] = finding
    return indexed


def _item(finding: Finding) -> DiffItem:
    return DiffItem(
        fingerprint=finding.fingerprint,
        rule_id=finding.rule_id,
        title=finding.title,
        severity=finding.severity,
    )
