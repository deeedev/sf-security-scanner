"""SARIF 2.1.0. CODE findings carry an SFDX physical location and a line number."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import quote

from sfsec.engine.models import AffectedItem, Finding, Report, Severity, Status
from sfsec.engine.registry import get_rule
from sfsec.engine.rule import Rule

SCHEMA_URI = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
_DX = "force-app/main/default"

# GitHub code scanning reads security-severity as a string score.
SECURITY_SEVERITY: dict[str, str] = {
    Severity.CRITICAL.value: "9.5",
    Severity.HIGH.value: "8.0",
    Severity.MEDIUM.value: "5.5",
    Severity.LOW.value: "3.0",
    Severity.INFO.value: "0.0",
}
LEVEL: dict[str, str] = {
    Severity.CRITICAL.value: "error",
    Severity.HIGH.value: "error",
    Severity.MEDIUM.value: "warning",
    Severity.LOW.value: "note",
    Severity.INFO.value: "note",
}
_TYPE_PATH: dict[str, tuple[str, str]] = {
    "ApexClass": ("classes", ".cls"),
    "ApexTrigger": ("triggers", ".trigger"),
    "ApexPage": ("pages", ".page"),
    "ApexComponent": ("components", ".component"),
}
_LINE = re.compile(r"line\s+(\d+)")


def report_to_sarif(report: Report) -> str:
    """One driver rule per rule id. Results are the FAIL findings."""
    from sfsec.rules import load_rules

    load_rules()
    rules = _rules(report)
    index = {rule["id"]: position for position, rule in enumerate(rules)}
    payload = {
        "$schema": SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "sfsec",
                        "version": report.meta.tool_version,
                        "semanticVersion": report.meta.tool_version,
                        "rules": rules,
                    }
                },
                "language": "en",
                "results": [_result(finding, index, report) for finding in _fail_findings(report)],
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "endTimeUtc": report.meta.generated_at,
                    }
                ],
                "properties": _properties(report),
            }
        ],
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def _properties(report: Report) -> dict[str, Any]:
    """Security score keys are present only when the security module ran."""
    if report.score is None:
        return {}
    return {
        "score": report.score.overall,
        "grade": report.score.grade,
        "coverage": report.score.coverage,
    }


def artifact_uri(item: AffectedItem) -> str | None:
    """SFDX path for a code entity. None when the affected type is not source."""
    if item.type in _TYPE_PATH:
        folder, extension = _TYPE_PATH[item.type]
        stem = _stem(item.name or item.id)
        return _encode(f"{_DX}/{folder}/{stem}{extension}")
    if item.type == "AuraDefinition":
        stem = _stem(item.name or item.id)
        return _encode(f"{_DX}/aura/{stem}/{stem}.cmp")
    if item.type == "LightningComponentResource":
        return _lwc_uri(item.name or item.id)
    return None


def _rules(report: Report) -> list[dict[str, Any]]:
    descriptors: list[dict[str, Any]] = []
    for result in sorted(report.results, key=lambda item: item.rule_id):
        registered = get_rule(result.rule_id)
        if isinstance(registered, Rule):
            descriptors.append(_from_rule(registered))
            continue
        finding = next(iter(result.findings), None)
        descriptors.append(_from_finding(result.rule_id, finding))
    return descriptors


def _from_rule(rule: Rule) -> dict[str, Any]:
    severity = rule.severity.value
    descriptor: dict[str, Any] = {
        "id": rule.id,
        "name": rule.title,
        "shortDescription": {"text": _plain(rule.title, rule.id)},
        "fullDescription": {"text": _plain(rule.description, rule.title)},
        "help": {"text": _plain(rule.remediation, rule.title)},
        "defaultConfiguration": {"level": LEVEL[severity]},
        "properties": {
            "security-severity": SECURITY_SEVERITY[severity],
            "tags": _tags(rule.tags),
            "category": rule.category,
            "module": rule.module,
        },
    }
    link = next((reference for reference in rule.references if reference.startswith("https://")), None)
    if link is not None:
        descriptor["helpUri"] = link
    return descriptor


def _from_finding(rule_id: str, finding: Finding | None) -> dict[str, Any]:
    severity = finding.severity.value if finding is not None else Severity.INFO.value
    title = finding.title if finding is not None else rule_id
    description = finding.description if finding is not None else title
    remediation = finding.remediation if finding is not None else title
    category = finding.category if finding is not None else ""
    descriptor: dict[str, Any] = {
        "id": rule_id,
        "name": title,
        "shortDescription": {"text": _plain(title, rule_id)},
        "fullDescription": {"text": _plain(description, title)},
        "help": {"text": _plain(remediation, title)},
        "defaultConfiguration": {"level": LEVEL[severity]},
        "properties": {
            "security-severity": SECURITY_SEVERITY[severity],
            "tags": ["security"],
            "category": category,
        },
    }
    if finding is not None:
        link = next((reference for reference in finding.references if reference.startswith("https://")), None)
        if link is not None:
            descriptor["helpUri"] = link
    return descriptor


def _result(finding: Finding, index: dict[str, int], report: Report) -> dict[str, Any]:
    severity = finding.severity.value
    summary = _plain(finding.summary, finding.title)
    body = summary if not finding.remediation else f"{summary}\n\n{finding.remediation}"
    result: dict[str, Any] = {
        "ruleId": finding.rule_id,
        "ruleIndex": index.get(finding.rule_id, -1),
        "kind": "fail",
        "level": LEVEL[severity],
        "message": {"text": summary, "markdown": body},
        "fingerprints": {"sfsecFingerprint": finding.fingerprint},
        "partialFingerprints": {"sfsecFingerprint": finding.fingerprint},
        "properties": {"security-severity": SECURITY_SEVERITY[severity], "module": finding.module},
    }
    if finding.rule_id not in index:
        result.pop("ruleIndex")
    locations = _locations(finding)
    if locations:
        result["locations"] = locations
    if finding.suppressed:
        result["suppressions"] = [
            {
                "kind": "external",
                "justification": finding.suppression_reason or "suppressed by configuration",
            }
        ]
    elif report.diff is not None:
        fresh = {item.fingerprint for item in report.diff.new}
        result["baselineState"] = "new" if finding.fingerprint in fresh else "unchanged"
    return result


def _locations(finding: Finding) -> list[dict[str, Any]]:
    locations: list[dict[str, Any]] = []
    code = finding.rule_id.startswith(("CODE-", "BPA-", "BPX-"))
    line = _line_number(finding)
    snippet = finding.evidence.get("snippet")
    snippet_text = snippet.replace("\x00", "") if isinstance(snippet, str) else ""
    for item in finding.affected:
        location: dict[str, Any] = {
            "logicalLocations": [
                {
                    "name": item.name or item.id,
                    "fullyQualifiedName": f"{item.type}/{item.id}",
                    "kind": item.type,
                }
            ]
        }
        uri = artifact_uri(item) if code else None
        if uri is not None:
            physical: dict[str, Any] = {"artifactLocation": {"uri": uri}}
            # A region without startLine, charOffset, or byteOffset fails the SARIF schema.
            if line is not None:
                region: dict[str, Any] = {"startLine": line}
                if snippet_text.strip():
                    region["snippet"] = {"text": snippet_text}
                language = _language(item.type, uri)
                if language is not None:
                    region["sourceLanguage"] = language
                physical["region"] = region
            location["physicalLocation"] = physical
        locations.append(location)
    return locations


def _line_number(finding: Finding) -> int | None:
    line = finding.evidence.get("line")
    if isinstance(line, bool):
        return None
    if isinstance(line, int) and line >= 1:
        return line
    if isinstance(line, str) and line.isdigit() and int(line) >= 1:
        return int(line)
    for item in finding.affected:
        if not item.detail:
            continue
        match = _LINE.fullmatch(item.detail.strip())
        if match is not None:
            number = int(match.group(1))
            if number >= 1:
                return number
    return None


def _lwc_uri(name: str) -> str:
    raw = name.replace("\\", "/").lstrip("/")
    if raw.startswith("force-app/"):
        return _encode(raw)
    if raw.startswith("lwc/") or raw.startswith("aura/"):
        return _encode(f"{_DX}/{raw}")
    stem = _stem(raw)
    return _encode(f"{_DX}/lwc/{stem}/{stem}.js")


def _stem(name: str) -> str:
    segment = name.replace("\\", "/").rstrip("/").split("/")[-1].strip()
    return segment or "unknown"


def _encode(path: str) -> str:
    segments: list[str] = []
    for segment in path.split("/"):
        if segment in {"", ".", ".."}:
            continue
        segments.append(quote(segment, safe=""))
    return "/".join(segments)


def _language(type_name: str, uri: str) -> str | None:
    if type_name in {"ApexClass", "ApexTrigger"}:
        return "apex"
    if type_name in {"ApexPage", "ApexComponent", "AuraDefinition"}:
        return "html"
    if type_name == "LightningComponentResource":
        return "html" if uri.endswith(".html") or uri.endswith(".cmp") else "javascript"
    return None


def _fail_findings(report: Report) -> list[Finding]:
    found: list[Finding] = []
    for result in report.results:
        if result.status != Status.FAIL:
            continue
        found.extend(result.findings)
    return found


def _tags(tags: tuple[str, ...]) -> list[str]:
    return sorted({*tags, "security"})


def _plain(value: str, fallback: str) -> str:
    text = value.replace("\x00", "").strip()
    if text:
        return text
    return fallback.replace("\x00", "").strip() or "sfsec"
