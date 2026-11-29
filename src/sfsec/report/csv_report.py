"""CSV report. One row per finding and affected item, with formula injection guarded."""

from __future__ import annotations

import csv
import io

from sfsec.engine.models import AffectedItem, Finding, Report
from sfsec.textsafe import guard_formula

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
    "module",
)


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
                    guard_cell(finding.module),
                ]
            )
    return buffer.getvalue()


def guard_cell(value: object) -> str:
    """Prefix a quote when the cell would be a spreadsheet formula.

    Leading tab, CR, and LF are guarded, as are the full-width forms of
    ``= + - @`` and a full-width space in front of them.
    """
    return guard_formula(value)


def _findings(report: Report) -> list[Finding]:
    found: list[Finding] = []
    for result in report.results:
        found.extend(result.findings)
    return found
