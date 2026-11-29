"""CSV report. One row per finding and affected item, with formula injection guarded."""

from __future__ import annotations

import csv
import io

from sfsec.engine.models import AffectedItem, Finding, Report

COLUMNS = (
    "rule_id",
    "severity",
    "category",
    "title",
    "status",
    "affected_type",
    "affected_id",
    "affected_name",
    "detail",
    "remediation",
)

# Excel treats a cell as a formula when the first non-whitespace character is one of these.
_FORMULA = frozenset("=+-@")


def report_to_csv(report: Report) -> str:
    """Render findings. A finding with no affected items still produces one row."""
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(COLUMNS)
    for finding in _findings(report):
        items: list[AffectedItem | None] = list(finding.affected) or [None]
        for item in items:
            writer.writerow(
                [
                    guard_cell(finding.rule_id),
                    guard_cell(finding.severity.value),
                    guard_cell(finding.category),
                    guard_cell(finding.title),
                    guard_cell(finding.status.value),
                    guard_cell(None if item is None else item.type),
                    guard_cell(None if item is None else item.id),
                    guard_cell(None if item is None else item.name),
                    guard_cell(None if item is None else item.detail),
                    guard_cell(finding.remediation),
                ]
            )
    return buffer.getvalue()


def guard_cell(value: object) -> str:
    """Prefix a quote when the cell would be a spreadsheet formula."""
    if value is None:
        return ""
    text = str(value)
    stripped = text.lstrip(" \t\r\n")
    if stripped and stripped[0] in _FORMULA:
        return "'" + text
    return text


def _findings(report: Report) -> list[Finding]:
    found: list[Finding] = []
    for result in report.results:
        found.extend(result.findings)
    return found
