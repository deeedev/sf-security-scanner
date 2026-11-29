"""Self-contained HTML report. Jinja autoescape is on. The filter script is static."""

from __future__ import annotations

import base64
import hashlib
import json
import math
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from jinja2 import Environment, StrictUndefined, Template

from sfsec.engine.models import Finding, Report, Status
from sfsec.engine.scoring import grade_for

_SEVERITIES = ("critical", "high", "medium", "low", "info")
_DIAL_CIRCUMFERENCE = 2 * math.pi * 46

# One script block, no inline handlers. The CSP hashes this exact text.
FILTER_SCRIPT = """\
(function () {
  var severity = document.getElementById("filter-severity");
  var category = document.getElementById("filter-category");
  var status = document.getElementById("filter-status");
  var query = document.getElementById("filter-search");
  var moduleFilter = document.getElementById("filter-module");
  var empty = document.getElementById("filter-empty");
  if (!severity || !category || !status || !query) {
    return;
  }
  var rows = document.querySelectorAll("tr[data-finding]");
  function apply() {
    var sev = severity.value;
    var cat = category.value;
    var st = status.value;
    var mod = moduleFilter ? moduleFilter.value : "all";
    var needle = query.value.trim().toLowerCase();
    var shown = 0;
    for (var i = 0; i < rows.length; i++) {
      var row = rows[i];
      var text = (row.getAttribute("data-text") || "").toLowerCase();
      var visible = (sev === "all" || row.getAttribute("data-severity") === sev)
        && (cat === "all" || row.getAttribute("data-category") === cat)
        && (st === "all" || row.getAttribute("data-status") === st)
        && (mod === "all" || row.getAttribute("data-module") === mod)
        && (needle === "" || text.indexOf(needle) !== -1);
      row.hidden = !visible;
      if (visible) {
        shown += 1;
      }
    }
    if (empty) {
      empty.hidden = rows.length === 0 || shown !== 0;
    }
  }
  severity.addEventListener("change", apply);
  category.addEventListener("change", apply);
  status.addEventListener("change", apply);
  query.addEventListener("input", apply);
  if (moduleFilter) {
    moduleFilter.addEventListener("change", apply);
  }
})();
"""


def report_to_html(report: Report) -> str:
    """Render one HTML file. Dynamic values are escaped by the template."""
    template = _template()
    return template.render(**_context(report))


def _context(report: Report) -> dict[str, Any]:
    meta = report.meta
    counts = _counts(report)
    total = sum(counts.values())
    findings = [_finding(finding) for finding in _fail_findings(report)]
    security = report.score
    health = report.modules.get("practices")
    categories = [
        {"name": name, "score": score, "grade": grade_for(score)}
        for name, score in sorted(security.by_category.items() if security is not None else [])
    ]
    if meta.org_is_sandbox is True:
        sandbox = "sandbox"
    elif meta.org_is_sandbox is False:
        sandbox = "production"
    else:
        sandbox = "unknown"
    dial_filled, dial_gap = _dial(security.overall) if security is not None else ("0.00", "0.00")
    health_filled, health_gap = _dial(health.score.overall) if health is not None else ("0.00", "0.00")
    if security is not None:
        coverage = security.coverage
    elif health is not None:
        coverage = health.score.coverage
    else:
        coverage = None
    return {
        "csp_hash": _csp_hash(FILTER_SCRIPT),
        "style_hash": _csp_hash(_style_text()),
        "filter_script": FILTER_SCRIPT,
        "org_name": meta.org_name or "Unknown org",
        "org_id": meta.org_id or "-",
        "org_edition": meta.org_edition or "unknown edition",
        "sandbox_label": sandbox,
        "scanning_user": meta.scanning_user or "-",
        "scanning_profile": meta.scanning_profile or "-",
        "api_version": meta.api_version or "-",
        "collected_at": meta.collected_at or "-",
        "generated_at": meta.generated_at,
        "tool_version": meta.tool_version,
        "show_security": security is not None,
        "score": security.overall if security is not None else None,
        "grade": security.grade if security is not None else None,
        "health_score": health.score.overall if health is not None else None,
        "health_grade": health.score.grade if health is not None else None,
        "health_categories": [
            {"name": name, "score": score, "grade": grade_for(score)}
            for name, score in sorted(health.score.by_category.items() if health is not None else [])
        ],
        "dial_filled": dial_filled,
        "dial_gap": dial_gap,
        "health_dial_filled": health_filled,
        "health_dial_gap": health_gap,
        "coverage_label": f"{coverage:.0%}" if coverage is not None else None,
        "coverage_low": coverage is not None and coverage < 0.70,
        "severities": [
            {
                "name": name,
                "count": counts[name],
                "width": f"{(counts[name] * 100 / total) if total else 0:.2f}",
            }
            for name in _SEVERITIES
        ],
        "severity_total": total,
        "categories": categories,
        "findings": findings,
        "category_options": sorted({item["category"] for item in findings}),
        "not_evaluated": [
            {"rule_id": result.rule_id, "reason": result.reason or "not evaluated"}
            for result in sorted(report.results, key=lambda item: item.rule_id)
            if result.status == Status.NOT_EVALUATED
        ],
        "errors": [
            {"rule_id": result.rule_id, "reason": result.reason or "error"}
            for result in sorted(report.results, key=lambda item: item.rule_id)
            if result.status == Status.ERROR
        ],
        "warnings": list(report.warnings),
        "diff": _diff(report),
        "has_findings": bool(findings),
    }


def _finding(finding: Finding) -> dict[str, Any]:
    links = [reference for reference in finding.references if _https_reference(reference)]
    plain = [
        reference
        for reference in finding.references
        if reference not in links and urlsplit(reference).username is None and urlsplit(reference).password is None
    ]
    affected = [
        {"type": item.type, "id": item.id, "name": item.name or "", "detail": item.detail or ""}
        for item in finding.affected
    ]
    status = "SUPPRESSED" if finding.suppressed else finding.status.value
    return {
        "rule_id": finding.rule_id,
        "title": finding.title,
        "severity": finding.severity.value,
        "category": finding.category,
        "module": finding.module,
        "status": status,
        "summary": finding.summary,
        "description": finding.description,
        "risk": finding.risk,
        "remediation": finding.remediation,
        "fingerprint": finding.fingerprint,
        "references": links,
        "plain_references": plain,
        "affected": affected,
        "evidence": json.dumps(finding.evidence, indent=2, sort_keys=True, default=str),
        "search": _search(finding, affected),
    }


def _diff(report: Report) -> dict[str, Any] | None:
    if report.diff is None:
        return None
    return {
        "new_count": len(report.diff.new),
        "resolved_count": len(report.diff.resolved),
        "unchanged": report.diff.unchanged_count,
        "new": [_diff_item(item) for item in report.diff.new],
        "resolved": [_diff_item(item) for item in report.diff.resolved],
    }


def _diff_item(item: Any) -> dict[str, str]:
    return {
        "fingerprint": item.fingerprint,
        "severity": item.severity.value,
        "rule_id": item.rule_id,
        "title": item.title,
    }


def _dial(overall: int) -> tuple[str, str]:
    ratio = min(100, max(0, overall)) / 100
    return f"{_DIAL_CIRCUMFERENCE * ratio:.2f}", f"{_DIAL_CIRCUMFERENCE * (1 - ratio):.2f}"


def _counts(report: Report) -> dict[str, int]:
    raw = report.active_summary().get("findings", {})
    counts = {name: 0 for name in _SEVERITIES}
    if isinstance(raw, dict):
        for name in _SEVERITIES:
            value = raw.get(name, 0)
            counts[name] = value if isinstance(value, int) else 0
    return counts


def _fail_findings(report: Report) -> list[Finding]:
    found: list[Finding] = []
    for result in report.results:
        if result.status != Status.FAIL:
            continue
        found.extend(result.findings)
    return found


def _search(finding: Finding, affected: list[dict[str, str]]) -> str:
    parts = [
        finding.rule_id,
        finding.title,
        finding.summary,
        finding.description,
        finding.risk,
        finding.remediation,
        finding.category,
        finding.fingerprint,
    ]
    for item in affected:
        parts.extend([item["type"], item["id"], item["name"], item["detail"]])
    text = " ".join(part for part in parts if part)
    return " ".join(text.split())[:12000]


def _https_reference(reference: str) -> bool:
    """True for an https URL with a host and no embedded credentials."""
    parts = urlsplit(reference)
    return parts.scheme == "https" and parts.username is None and parts.password is None and bool(parts.hostname)


def _csp_hash(script: str) -> str:
    digest = hashlib.sha256(script.encode("utf-8")).digest()
    return base64.b64encode(digest).decode("ascii")


def _style_text() -> str:
    """The stylesheet exactly as it appears between the style tags.

    The CSP hash is of these bytes. The block is static and has no template
    expressions, so the rendered element matches.
    """
    path = Path(__file__).resolve().parent / "templates" / "report.html.j2"
    text = path.read_text(encoding="utf-8")
    start = text.index("<style>") + len("<style>")
    end = text.index("</style>")
    return text[start:end]


@lru_cache(maxsize=1)
def _template() -> Template:
    path = Path(__file__).resolve().parent / "templates" / "report.html.j2"
    environment = Environment(autoescape=True, undefined=StrictUndefined)
    return environment.from_string(path.read_text(encoding="utf-8"))
