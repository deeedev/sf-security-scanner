"""Console report. --quiet prints a single summary line."""

from __future__ import annotations

import sys
from typing import TextIO

from rich.console import Console
from rich.table import Table

from sfsec.engine.models import SEVERITY_SORT, Finding, Report, Status
from sfsec.textsafe import terminal_text

_TOP = 15


def render_console(
    report: Report,
    *,
    quiet: bool = False,
    paths: list[str] | None = None,
    stream: TextIO | None = None,
) -> None:
    """Print the human report. Rich colour is off so captured output stays plain text."""
    console = Console(file=stream or sys.stdout, force_terminal=False, no_color=True, width=120)
    if quiet:
        console.print(_summary_line(report))
        return
    meta = report.meta
    if meta.org_is_sandbox is True:
        sandbox = "sandbox"
    elif meta.org_is_sandbox is False:
        sandbox = "production"
    else:
        sandbox = "unknown"
    console.print(
        terminal_text(
            f"sfsec {meta.tool_version}  {meta.org_name or '(unknown org)'} "
            f"({meta.org_edition or 'unknown edition'}, {sandbox})"
        )
    )
    console.print(
        terminal_text(
            f"user: {meta.scanning_user or '-'}  profile: {meta.scanning_profile or '-'}  "
            f"api: {meta.api_version or '-'}  collected: {meta.collected_at or '-'}"
        )
    )
    if report.score is not None:
        console.print(f"score: {report.score.overall} ({report.score.grade})  coverage: {report.score.coverage:.0%}")
    health = report.modules.get("practices")
    if health is not None:
        console.print(
            f"platform health: {health.score.overall} ({health.score.grade})  coverage: {health.score.coverage:.0%}"
        )
    counts = report.active_summary().get("findings", {})
    if isinstance(counts, dict):
        parts = [f"{name}={counts.get(name, 0)}" for name in ("critical", "high", "medium", "low", "info")]
        console.print("findings: " + "  ".join(parts))
    top = _top_findings(report)
    if top:
        table = Table(title="Top findings", show_lines=False)
        table.add_column("Severity")
        table.add_column("Rule")
        table.add_column("Title")
        table.add_column("Affected", justify="right")
        for finding in top:
            total = finding.evidence.get("total", len(finding.affected))
            table.add_row(
                terminal_text(finding.severity.value),
                terminal_text(finding.rule_id),
                terminal_text(finding.summary),
                str(total),
            )
        console.print(table)
    skipped = [result for result in report.results if result.status == Status.NOT_EVALUATED]
    if skipped:
        console.print("Not evaluated:")
        for result in skipped:
            console.print(terminal_text(f"  {result.rule_id}: {result.reason or 'not evaluated'}"))
    errors = [result for result in report.results if result.status == Status.ERROR]
    if errors:
        console.print("Errors:")
        for result in errors:
            console.print(terminal_text(f"  {result.rule_id}: {result.reason or 'error'}"))
    for warning in report.warnings:
        console.print(terminal_text(f"warning: {warning}"))
    if report.diff is not None:
        console.print(
            f"diff: {len(report.diff.new)} new, {len(report.diff.resolved)} resolved, "
            f"{report.diff.unchanged_count} unchanged"
        )
    for path in paths or []:
        console.print(f"wrote {path}")


def _summary_line(report: Report) -> str:
    health = report.modules.get("practices")
    if report.score is not None:
        counts = report.active_summary().get("findings", {})
        high = counts.get("high", 0) if isinstance(counts, dict) else 0
        line = (
            f"score={report.score.overall} grade={report.score.grade} high={high} coverage={report.score.coverage:.0%}"
        )
        if health is not None:
            line += f" health={health.score.overall}"
        return line
    if health is not None:
        counts = health.summary.get("findings", {})
        high = counts.get("high", 0) if isinstance(counts, dict) else 0
        return (
            f"health={health.score.overall} grade={health.score.grade} high={high} coverage={health.score.coverage:.0%}"
        )
    return "high=0 coverage=0%"


def _top_findings(report: Report) -> list[Finding]:
    findings: list[Finding] = []
    for result in report.results:
        if result.status != Status.FAIL:
            continue
        findings.extend(finding for finding in result.findings if not finding.suppressed)
    findings.sort(
        key=lambda finding: (
            SEVERITY_SORT.get(finding.severity.value, 9),
            finding.rule_id,
            finding.fingerprint,
        )
    )
    return findings[:_TOP]
