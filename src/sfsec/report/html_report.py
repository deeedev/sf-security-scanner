"""Self-contained HTML report. Jinja autoescape is on. The review script is static."""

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

from sfsec.engine.models import Finding, Report, RuleResult, Status
from sfsec.engine.registry import get_rule
from sfsec.engine.scoring import grade_for
from sfsec.rules import load_rules

_SEVERITIES = ("critical", "high", "medium", "low", "info")
_SEVERITY_RANK = {name: index for index, name in enumerate(_SEVERITIES)}
_STATUS_RANK = {"FAIL": 0, "SUPPRESSED": 1, "ERROR": 2, "NOT_EVALUATED": 3}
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
  var detail = document.getElementById("review-detail");
  var count = document.getElementById("review-count");
  var views = document.getElementById("review-views");
  var legend = document.getElementById("severity-legend");
  if (!severity || !category || !status || !query) {
    return;
  }
  document.documentElement.classList.add("js");
  var rows = document.querySelectorAll("tr[data-finding]");

  function shownCount(visible) {
    if (count) {
      count.textContent = visible + " shown";
    }
  }

  function apply() {
    var sev = severity.value;
    var cat = category.value;
    var st = status.value;
    var mod = moduleFilter ? moduleFilter.value : "all";
    var needle = query.value.trim().toLowerCase();
    var shown = 0;
    var i;
    var row;
    var text;
    var visible;
    for (i = 0; i < rows.length; i++) {
      row = rows[i];
      text = (row.getAttribute("data-text") || "").toLowerCase();
      visible = (sev === "all" || row.getAttribute("data-severity") === sev);
      visible = visible && (cat === "all" || row.getAttribute("data-category") === cat);
      visible = visible && (st === "all" || row.getAttribute("data-status") === st);
      visible = visible && (mod === "all" || row.getAttribute("data-module") === mod);
      visible = visible && (needle === "" || text.indexOf(needle) !== -1);
      row.hidden = !visible;
      if (visible) {
        shown += 1;
      }
    }
    if (empty) {
      empty.hidden = rows.length === 0 || shown !== 0;
    }
    shownCount(shown);
    markViews();
    refreshSelection();
  }

  function markViews() {
    var buttons;
    var button;
    var chosen;
    var i;
    if (!views) {
      return;
    }
    buttons = views.querySelectorAll("button");
    for (i = 0; i < buttons.length; i++) {
      button = buttons[i];
      chosen = button.getAttribute("data-status");
      button.setAttribute("aria-pressed", chosen === status.value ? "true" : "false");
    }
  }

  function clearDetail() {
    var note;
    if (!detail) {
      return;
    }
    while (detail.firstChild) {
      detail.removeChild(detail.firstChild);
    }
    note = document.createElement("p");
    note.className = "muted";
    note.textContent = "No row matches the filters.";
    detail.appendChild(note);
  }

  function select(row) {
    var previous = document.querySelector("tr.is-selected");
    var source;
    var copy;
    if (previous) {
      previous.classList.remove("is-selected");
      previous.setAttribute("aria-selected", "false");
      previous.tabIndex = -1;
    }
    if (!row) {
      clearDetail();
      return;
    }
    row.classList.add("is-selected");
    row.setAttribute("aria-selected", "true");
    row.tabIndex = 0;
    if (!detail) {
      return;
    }
    while (detail.firstChild) {
      detail.removeChild(detail.firstChild);
    }
    source = row.getElementsByTagName("details")[0];
    if (!source) {
      return;
    }
    copy = source.cloneNode(true);
    copy.open = true;
    detail.appendChild(copy);
  }

  function firstVisible() {
    var i;
    for (i = 0; i < rows.length; i++) {
      if (!rows[i].hidden) {
        return rows[i];
      }
    }
    return null;
  }

  function refreshSelection() {
    var current = document.querySelector("tr.is-selected");
    if (current && !current.hidden) {
      return;
    }
    select(firstVisible());
  }

  function rowFrom(node) {
    var current = node;
    while (current && current !== document) {
      if (current.tagName === "TR" && current.getAttribute("data-finding") !== null) {
        return current;
      }
      current = current.parentNode;
    }
    return null;
  }

  function visibleRows() {
    var open = [];
    var i;
    for (i = 0; i < rows.length; i++) {
      if (!rows[i].hidden) {
        open.push(rows[i]);
      }
    }
    return open;
  }

  function indexOf(list, row) {
    var i;
    for (i = 0; i < list.length; i++) {
      if (list[i] === row) {
        return i;
      }
    }
    return -1;
  }

  function move(delta) {
    var open = visibleRows();
    var index;
    var next;
    if (!open.length) {
      return;
    }
    index = indexOf(open, document.querySelector("tr.is-selected"));
    if (index < 0) {
      index = delta > 0 ? -1 : open.length;
    }
    next = index + delta;
    if (next < 0) {
      next = 0;
    }
    if (next >= open.length) {
      next = open.length - 1;
    }
    select(open[next]);
    open[next].focus();
  }

  function typing(target) {
    var tag;
    if (!target || !target.tagName) {
      return false;
    }
    tag = target.tagName;
    return tag === "INPUT" || tag === "SELECT" || tag === "TEXTAREA";
  }

  function statusFrom(node, root) {
    var current = node;
    var chosen;
    while (current && current !== root) {
      chosen = current.getAttribute && current.getAttribute("data-status");
      if (chosen) {
        return chosen;
      }
      current = current.parentNode;
    }
    return "";
  }

  function severityFrom(node) {
    var current = node;
    var chosen;
    while (current && current !== legend) {
      chosen = current.getAttribute && current.getAttribute("data-severity");
      if (chosen) {
        return chosen;
      }
      current = current.parentNode;
    }
    return "";
  }

  severity.addEventListener("change", apply);
  category.addEventListener("change", apply);
  status.addEventListener("change", apply);
  query.addEventListener("input", apply);
  if (moduleFilter) {
    moduleFilter.addEventListener("change", apply);
  }
  if (views) {
    views.addEventListener("click", function (event) {
      var chosen = statusFrom(event.target, views);
      if (chosen) {
        status.value = chosen;
        apply();
      }
    });
  }
  if (legend) {
    legend.addEventListener("click", function (event) {
      var chosen = severityFrom(event.target);
      if (!chosen) {
        return;
      }
      severity.value = severity.value === chosen ? "all" : chosen;
      apply();
    });
  }
  document.addEventListener("click", function (event) {
    var row = rowFrom(event.target);
    if (row && !row.hidden) {
      select(row);
    }
  });
  document.addEventListener("keydown", function (event) {
    if (typing(event.target)) {
      if (event.key === "Escape") {
        query.value = "";
        apply();
      }
      return;
    }
    if (event.key === "/") {
      event.preventDefault();
      query.focus();
      return;
    }
    if (event.key === "ArrowDown" || event.key === "j") {
      event.preventDefault();
      move(1);
      return;
    }
    if (event.key === "ArrowUp" || event.key === "k") {
      event.preventDefault();
      move(-1);
      return;
    }
    if (event.key === "Home") {
      event.preventDefault();
      move(-rows.length);
      return;
    }
    if (event.key === "End") {
      event.preventDefault();
      move(rows.length);
    }
  });
  apply();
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
    reviews = _reviews(report)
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
        "passed": sum(1 for result in report.results if result.status == Status.PASS),
        "review_counts": {
            "fail": _status_count(reviews, "FAIL"),
            "suppressed": _status_count(reviews, "SUPPRESSED"),
            "gap": _status_count(reviews, "NOT_EVALUATED"),
            "error": _status_count(reviews, "ERROR"),
        },
        "categories": categories,
        "reviews": reviews,
        "category_options": sorted({item["category"] for item in reviews}),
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
        "has_reviews": bool(reviews),
    }


def _reviews(report: Report) -> list[dict[str, Any]]:
    """FAIL findings, then suppressed, errors, and coverage gaps. Order is stable."""
    load_rules()
    rows = [_finding(finding) for finding in _fail_findings(report)]
    for result in report.results:
        if result.status == Status.NOT_EVALUATED:
            rows.append(_skipped(result, "Gap"))
        elif result.status == Status.ERROR:
            rows.append(_skipped(result, "Error"))
    rows.sort(
        key=lambda item: (
            _STATUS_RANK.get(str(item["status"]), 9),
            _SEVERITY_RANK.get(str(item["severity"]), 9),
            str(item["rule_id"]),
            str(item["fingerprint"]),
        )
    )
    return rows


def _finding(finding: Finding) -> dict[str, Any]:
    links, plain = _split_references(list(finding.references))
    affected = [
        {"type": item.type, "id": item.id, "name": item.name or "", "detail": item.detail or ""}
        for item in finding.affected
    ]
    status = "SUPPRESSED" if finding.suppressed else finding.status.value
    return {
        "kind": "finding",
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
        "gap": "",
        "gap_label": "",
        "suppression_reason": finding.suppression_reason or "",
        "search": _search(finding, affected),
    }


def _skipped(result: RuleResult, label: str) -> dict[str, Any]:
    """A rule that did not produce a finding. The catalogue supplies feedback when it is registered."""
    rule = get_rule(result.rule_id)
    reason = result.reason or ("not evaluated" if label == "Gap" else "error")
    if rule is None:
        title = result.rule_id
        category = "Coverage" if label == "Gap" else "Error"
        module = ""
        severity = "info"
        description = ""
        risk = ""
        remediation = ""
        references: list[str] = []
        needs = ""
    else:
        title = rule.title
        category = rule.category
        module = rule.module
        severity = rule.severity.value
        description = rule.description
        risk = rule.risk
        remediation = rule.remediation
        references = list(rule.references)
        needs = ", ".join(rule.requires)
    if label == "Gap":
        evidence = "No org evidence was collected because this check did not run."
    else:
        evidence = "The check raised an error and did not produce a finding."
    if needs:
        evidence = f"{evidence} Datasets: {needs}."
    links, plain = _split_references(references)
    parts = [result.rule_id, title, reason, description, risk, remediation, category, evidence, needs]
    return {
        "kind": "gap" if label == "Gap" else "error",
        "rule_id": result.rule_id,
        "title": title,
        "severity": severity,
        "category": category,
        "module": module,
        "status": result.status.value,
        "summary": reason,
        "description": description,
        "risk": risk,
        "remediation": remediation,
        "fingerprint": "",
        "references": links,
        "plain_references": plain,
        "affected": [],
        "evidence": evidence,
        "gap": reason,
        "gap_label": label,
        "suppression_reason": "",
        "search": _bounded(parts),
    }


def _split_references(references: list[str]) -> tuple[list[str], list[str]]:
    links = [reference for reference in references if _https_reference(reference)]
    plain = [
        reference
        for reference in references
        if reference not in links and urlsplit(reference).username is None and urlsplit(reference).password is None
    ]
    return links, plain


def _status_count(rows: list[dict[str, Any]], status: str) -> int:
    return sum(1 for row in rows if row["status"] == status)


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
        finding.suppression_reason or "",
    ]
    for item in affected:
        parts.extend([item["type"], item["id"], item["name"], item["detail"]])
    return _bounded(parts)


def _bounded(parts: list[str]) -> str:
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
