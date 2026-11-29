"""Markdown report for a pull request or a ticket. Derived from the JSON model."""

from __future__ import annotations

from sfsec.engine.models import SEVERITY_SORT, AffectedItem, Finding, Report, Severity, Status
from sfsec.textsafe import markdown_text

_SEVERITY_ORDER = (
    Severity.CRITICAL.value,
    Severity.HIGH.value,
    Severity.MEDIUM.value,
    Severity.LOW.value,
    Severity.INFO.value,
)


def report_to_markdown(report: Report) -> str:
    """Summary, then unsuppressed findings grouped from critical to info."""
    title = "# sfsec security report" if report.score is not None else "# sfsec platform health report"
    lines: list[str] = [title, ""]
    lines.extend(_meta_table(report))
    lines.extend(_summary(report))
    grouped = _grouped(report)
    if not any(grouped.values()):
        lines.extend(["## Findings", "", "No unsuppressed findings.", ""])
    for severity in _SEVERITY_ORDER:
        items = grouped[severity]
        if not items:
            continue
        lines.append(f"## {severity.capitalize()}")
        lines.append("")
        for finding in items:
            lines.extend(_finding(finding))
    suppressed = [finding for finding in _all(report) if finding.suppressed]
    if suppressed:
        lines.append("## Suppressed")
        lines.append("")
        for finding in suppressed:
            reason = finding.suppression_reason or "suppressed by configuration"
            lines.append(f"- `{finding.rule_id}` {finding.fingerprint} — {_inline(finding.title)} ({reason})")
        lines.append("")
    skipped = [result for result in report.results if result.status == Status.NOT_EVALUATED]
    if skipped:
        lines.append("## Not evaluated")
        lines.append("")
        for result in sorted(skipped, key=lambda item: item.rule_id):
            lines.append(f"- `{result.rule_id}`: {_inline(result.reason or 'not evaluated')}")
        lines.append("")
    errors = [result for result in report.results if result.status == Status.ERROR]
    if errors:
        lines.append("## Errors")
        lines.append("")
        for result in sorted(errors, key=lambda item: item.rule_id):
            lines.append(f"- `{result.rule_id}`: {_inline(result.reason or 'error')}")
        lines.append("")
    if report.warnings:
        lines.append("## Warnings")
        lines.append("")
        for warning in report.warnings:
            lines.append(f"- {_inline(warning)}")
        lines.append("")
    if report.diff is not None:
        lines.extend(_diff(report))
    return "\n".join(lines).rstrip() + "\n"


def _meta_table(report: Report) -> list[str]:
    meta = report.meta
    if meta.org_is_sandbox is True:
        edition = f"{meta.org_edition or 'unknown edition'} (sandbox)"
    elif meta.org_is_sandbox is False:
        edition = f"{meta.org_edition or 'unknown edition'} (production)"
    else:
        edition = meta.org_edition or "unknown edition"
    rows = [
        ("Org", meta.org_name or "unknown"),
        ("Edition", edition),
    ]
    if report.score is not None:
        rows.append(("Score", f"{report.score.overall} ({report.score.grade})"))
        rows.append(("Coverage", f"{report.score.coverage:.0%}"))
    health = report.modules.get("practices")
    if health is not None:
        rows.append(("Platform Health", f"{health.score.overall} ({health.score.grade})"))
        rows.append(("Platform Health coverage", f"{health.score.coverage:.0%}"))
    rows.extend(
        [
            ("Generated", meta.generated_at),
            ("Collected", meta.collected_at or "-"),
            ("API version", meta.api_version or "-"),
            ("Scanning user", meta.scanning_user or "-"),
            ("Profile", meta.scanning_profile or "-"),
            ("Tool", f"sfsec {meta.tool_version}"),
        ]
    )
    lines = ["| | |", "| --- | --- |"]
    for label, value in rows:
        lines.append(f"| {label} | {_cell(value)} |")
    lines.append("")
    return lines


def _summary(report: Report) -> list[str]:
    visible = report.active_summary()
    counts = visible.get("findings", {})
    lines = ["## Summary", "", "| Severity | Findings |", "| --- | --- |"]
    for severity in _SEVERITY_ORDER:
        number = counts.get(severity, 0) if isinstance(counts, dict) else 0
        lines.append(f"| {severity} | {number} |")
    lines.append("")
    rules = visible.get("rules", {})
    if isinstance(rules, dict) and rules:
        parts = [f"{status} {rules.get(status, 0)}" for status in ("FAIL", "PASS", "NOT_EVALUATED", "ERROR")]
        suppressed = visible.get("suppressed", 0)
        lines.append(f"Rules: {', '.join(parts)}. Suppressed findings: {suppressed}.")
        lines.append("")
    return lines


def _grouped(report: Report) -> dict[str, list[Finding]]:
    grouped: dict[str, list[Finding]] = {severity: [] for severity in _SEVERITY_ORDER}
    for finding in _all(report):
        if finding.suppressed:
            continue
        grouped.setdefault(finding.severity.value, []).append(finding)
    for items in grouped.values():
        items.sort(key=lambda finding: (finding.rule_id, finding.fingerprint))
    return grouped


def _all(report: Report) -> list[Finding]:
    found: list[Finding] = []
    for result in report.results:
        if result.status != Status.FAIL:
            continue
        found.extend(result.findings)
    found.sort(key=lambda finding: (SEVERITY_SORT.get(finding.severity.value, 9), finding.rule_id, finding.fingerprint))
    return found


def _finding(finding: Finding) -> list[str]:
    lines = [
        f"### {finding.rule_id} — {_inline(finding.title)}",
        "",
        f"**Severity:** {finding.severity.value}  ",
        f"**Module:** {finding.module}  ",
        f"**Status:** {finding.status.value}  ",
        f"**Fingerprint:** `{finding.fingerprint}`",
        "",
        _inline(finding.summary),
        "",
    ]
    if finding.risk:
        lines.extend([f"**Risk.** {_inline(finding.risk)}", ""])
    if finding.remediation:
        lines.extend([f"**Remediation.** {_inline(finding.remediation)}", ""])
    if finding.affected:
        lines.append("**Affected**")
        lines.append("")
        for item in finding.affected:
            lines.append(f"- {_affected(item)}")
        lines.append("")
    if finding.references:
        lines.append("**References**")
        lines.append("")
        for reference in finding.references:
            lines.append(f"- {reference}")
        lines.append("")
    return lines


def _affected(item: AffectedItem) -> str:
    name = f" {item.name}" if item.name else ""
    detail = f" — {_inline(item.detail)}" if item.detail else ""
    return f"{item.type} `{item.id}`{name}{detail}"


def _diff(report: Report) -> list[str]:
    diff = report.diff
    if diff is None:
        return []
    lines = [
        "## Diff",
        "",
        f"New: {len(diff.new)}. Resolved: {len(diff.resolved)}. Unchanged: {diff.unchanged_count}.",
        "",
    ]
    if diff.new:
        lines.append("### New")
        lines.append("")
        for item in diff.new:
            lines.append(f"- `{item.fingerprint}` **{item.severity.value}** {item.rule_id} — {_inline(item.title)}")
        lines.append("")
    if diff.resolved:
        lines.append("### Resolved")
        lines.append("")
        for item in diff.resolved:
            lines.append(f"- `{item.fingerprint}` **{item.severity.value}** {item.rule_id} — {_inline(item.title)}")
        lines.append("")
    return lines


def _cell(value: object) -> str:
    return markdown_text(value)


def _inline(value: object) -> str:
    return markdown_text(value)
