"""Report writers. JSON is canonical; the other formats are derived from the report model."""

from sfsec.report.console import render_console
from sfsec.report.csv_report import report_to_csv
from sfsec.report.diff_report import diff_to_json, render_diff_console
from sfsec.report.html_report import report_to_html
from sfsec.report.json_report import load_report, report_to_json
from sfsec.report.markdown_report import report_to_markdown
from sfsec.report.sarif_report import report_to_sarif

__all__ = [
    "diff_to_json",
    "load_report",
    "render_console",
    "render_diff_console",
    "report_to_csv",
    "report_to_html",
    "report_to_json",
    "report_to_markdown",
    "report_to_sarif",
]
