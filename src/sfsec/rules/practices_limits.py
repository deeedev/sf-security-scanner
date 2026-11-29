"""Org limit and edition-cap checks. Usage is (Max - Remaining) / Max."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from sfsec.engine.models import AffectedItem, Finding, Severity
from sfsec.engine.rule import RuleContext, RuleOutcome, build_finding, registered, rule
from sfsec.rules.practices_common import (
    FIELD_LIMITS,
    LIMITS_REST,
    MODULE,
    OBJECT_LIMITS,
    edition_name,
    field_cap,
    limit_map,
    object_cap,
    usage_percent,
)
from sfsec.rules.support import done, failed, skip

_SETUP = "Open Setup > Company Settings > Company Information and review System Overview for this limit."


@rule(
    id="BPL-001",
    title="Data storage usage is high",
    category="Limits",
    severity=Severity.HIGH,
    requires=("org_limits",),
    module=MODULE,
    description=(
        "DataStorageMB usage at or above 75 percent (medium) or 90 percent (high). A missing block is not "
        "evaluated. Data storage also requires Manage Users, so a missing key is reported that way."
    ),
    risk="A full data allocation blocks new records and integrations until storage is freed or bought.",
    remediation=_SETUP + " Archive or delete data, or buy more data storage, before usage passes 75 percent.",
    references=(LIMITS_REST,),
    tags=("limits",),
)
def check_data_storage(ctx: RuleContext) -> RuleOutcome:
    """DataStorageMB."""
    return _limits(ctx, "BPL-001", ("DataStorageMB",), "all")


@rule(
    id="BPL-002",
    title="File storage usage is high",
    category="Limits",
    severity=Severity.HIGH,
    requires=("org_limits",),
    module=MODULE,
    description=(
        "FileStorageMB usage at or above 75 percent (medium) or 90 percent (high). A missing block is not evaluated."
    ),
    risk="A full file allocation blocks uploads, attachments, and files.",
    remediation=_SETUP + " Delete unused files or buy more file storage.",
    references=(LIMITS_REST,),
    tags=("limits",),
)
def check_file_storage(ctx: RuleContext) -> RuleOutcome:
    """FileStorageMB."""
    return _limits(ctx, "BPL-002", ("FileStorageMB",), "all")


@rule(
    id="BPL-003",
    title="Daily API request usage is high",
    category="Limits",
    severity=Severity.HIGH,
    requires=("org_limits",),
    module=MODULE,
    description="DailyApiRequests usage at or above 75 percent (medium) or 90 percent (high).",
    risk="Once daily API requests are exhausted, integrations and this scanner receive request-limit errors.",
    remediation=_SETUP + " Reduce API clients or ask Salesforce to raise the daily request allocation.",
    references=(LIMITS_REST,),
    tags=("limits",),
)
def check_daily_api(ctx: RuleContext) -> RuleOutcome:
    """DailyApiRequests."""
    return _limits(ctx, "BPL-003", ("DailyApiRequests",), "all")


@rule(
    id="BPL-004",
    title="Daily async Apex usage is high",
    category="Limits",
    severity=Severity.HIGH,
    requires=("org_limits",),
    module=MODULE,
    description="DailyAsyncApexExecutions usage at or above 75 percent (medium) or 90 percent (high).",
    risk="Batch, queueable, future, and scheduled Apex stop for the day when this allocation is spent.",
    remediation=_SETUP + " Spread async work across the day or reduce how many jobs each transaction enqueues.",
    references=(LIMITS_REST,),
    tags=("limits",),
)
def check_async_apex(ctx: RuleContext) -> RuleOutcome:
    """DailyAsyncApexExecutions."""
    return _limits(ctx, "BPL-004", ("DailyAsyncApexExecutions",), "all")


@rule(
    id="BPL-005",
    title="Bulk API batch usage is high",
    category="Limits",
    severity=Severity.HIGH,
    requires=("org_limits",),
    module=MODULE,
    description=(
        "DailyBulkApiBatches usage, or DailyBulkApiRequests when the batch limit is absent, at or above 75 "
        "percent (medium) or 90 percent (high)."
    ),
    risk="Bulk loads fail for the rest of the day once the batch allocation is spent.",
    remediation=_SETUP + " Shrink bulk jobs or move them to a quieter hour.",
    references=(LIMITS_REST,),
    tags=("limits",),
)
def check_bulk_api(ctx: RuleContext) -> RuleOutcome:
    """Prefer the batch limit. Fall back to the request limit."""
    return _limits(ctx, "BPL-005", ("DailyBulkApiBatches", "DailyBulkApiRequests"), "either")


@rule(
    id="BPL-006",
    title="Daily email usage is high",
    category="Limits",
    severity=Severity.HIGH,
    requires=("org_limits",),
    module=MODULE,
    description="The worse of SingleEmail and MassEmail, at or above 75 percent (medium) or 90 percent (high).",
    risk="Workflow email, Apex email, and mass email stop when the daily allocation is spent.",
    remediation=_SETUP + " Reduce single or mass email before the allocation is exhausted.",
    references=(LIMITS_REST,),
    tags=("limits",),
)
def check_email(ctx: RuleContext) -> RuleOutcome:
    """Report the email limit that is furthest through its allocation."""
    return _limits(ctx, "BPL-006", ("SingleEmail", "MassEmail"), "worst")


@rule(
    id="BPL-007",
    title="Platform event usage is high",
    category="Limits",
    severity=Severity.HIGH,
    requires=("org_limits",),
    module=MODULE,
    description=(
        "The worse of HourlyPublishedPlatformEvents and DailyDeliveredPlatformEvents. A negative Remaining, "
        "which is the published grace behaviour, is over 100 percent and high."
    ),
    risk="Publishers and subscribers stop when the hourly or daily platform-event allocation is spent.",
    remediation=_SETUP + " Reduce event volume or raise the allocation before publishers start failing.",
    references=(LIMITS_REST,),
    tags=("limits",),
)
def check_platform_events(ctx: RuleContext) -> RuleOutcome:
    """Report the platform-event limit that is furthest through its allocation."""
    return _limits(ctx, "BPL-007", ("HourlyPublishedPlatformEvents", "DailyDeliveredPlatformEvents"), "worst")


@rule(
    id="BPL-008",
    title="Custom object count is near the edition cap",
    category="Limits",
    severity=Severity.HIGH,
    requires=("sharing_models", "organization"),
    module=MODULE,
    description=(
        "Custom objects, counted as QualifiedApiName ending in __c, at or above 75 percent (medium) or 90 percent "
        "(high) of the edition cap. Enterprise is 200 and Unlimited is 2,000. Other editions, including Developer, "
        "are not evaluated because that cap was not on a fetched page."
    ),
    risk="An org at its custom-object cap cannot create the next object a project needs.",
    remediation=(
        "Open Setup > Schema Builder. Delete unused custom objects, or move them to another org, before the "
        "edition cap is reached."
    ),
    references=(OBJECT_LIMITS,),
    tags=("limits", "data"),
)
def check_custom_objects(ctx: RuleContext) -> RuleOutcome:
    """Count __c objects. Unknown editions are not evaluated."""
    cap = object_cap(edition_name(ctx))
    if cap is None:
        return skip(f"custom object cap is not verified for edition {edition_name(ctx) or 'unknown'}")
    names = _custom_objects(ctx)
    return _near_cap(ctx, "BPL-008", "CustomObject", "custom objects", count=len(names), cap=cap, names=names[:20])


@rule(
    id="BPL-009",
    title="Custom fields are near the edition cap",
    category="Limits",
    severity=Severity.HIGH,
    requires=("field_definitions", "organization"),
    module=MODULE,
    description=(
        "Custom fields on one object at or above 75 percent (medium) or 90 percent (high) of the edition cap. "
        "A truncated field list is a lower bound and is named in the evidence."
    ),
    risk="An object at its field cap cannot take the next field, and describes and layouts get slower as it fills.",
    remediation=(
        "Open Setup > Object Manager, open the object, and delete unused custom fields before the edition cap."
    ),
    references=(FIELD_LIMITS,),
    tags=("limits", "data"),
)
def check_custom_fields(ctx: RuleContext) -> RuleOutcome:
    """Group custom fields by object and compare each object to the edition cap."""
    cap = field_cap(edition_name(ctx))
    if cap is None:
        return skip(f"custom field cap is not verified for edition {edition_name(ctx) or 'unknown'}")
    if _missing_entity(ctx):
        return skip("EntityDefinition was not collected, so fields cannot be grouped")
    grouped = _fields_by_object(ctx)
    findings: list[Finding] = []
    truncated = _truncated(ctx, "field_definitions")
    for obj in sorted(grouped):
        count = len(grouped[obj])
        outcome = _near_cap(
            ctx, "BPL-009", "CustomObject", f"custom fields on {obj}", count=count, cap=cap, names=[obj]
        )
        for finding in outcome.findings:
            finding.evidence["truncated"] = truncated
            finding.affected = [AffectedItem(type="CustomObject", id=obj, name=obj, detail=f"{count} fields")]
            findings.append(finding)
    return failed(findings)


def _limits(ctx: RuleContext, rule_id: str, names: tuple[str, ...], mode: str) -> RuleOutcome:
    limits = limit_map(ctx)
    watched: tuple[str, ...]
    if mode == "either":
        chosen = next((name for name in names if name in limits), None)
        if chosen is None:
            return skip(f"not evaluated; missing limit {names[0]}")
        watched = (chosen,)
    else:
        watched = names
    present = [name for name in watched if name in limits]
    missing = [name for name in watched if name not in limits]
    ranked: list[tuple[float, str, int, int, Severity]] = []
    for name in present:
        maximum, remaining = limits[name]
        percent = usage_percent(maximum, remaining)
        if percent is None:
            missing.append(name)
            continue
        severity = _band(ctx, percent)
        if severity is None:
            continue
        ranked.append((percent, name, maximum, remaining, severity))
    if mode == "worst" and ranked:
        ranked = [max(ranked)]
    if ranked:
        findings = [
            build_finding(
                registered(rule_id),
                summary=f"{name} is {percent:.0f}% used",
                severity=severity,
                affected=[AffectedItem(type="Limit", id=name, name=name, detail=f"{percent:.0f}%")],
                evidence={
                    "total": 1,
                    "limit": name,
                    "max": maximum,
                    "remaining": remaining,
                    "percent": round(percent, 1),
                },
            )
            for percent, name, maximum, remaining, severity in ranked
        ]
        return failed(findings)
    if missing:
        return skip("not evaluated; missing limit " + ", ".join(missing))
    return done()


def _band(ctx: RuleContext, percent: float) -> Severity | None:
    if percent >= ctx.config.thresholds.limits_high_percent:
        return Severity.HIGH
    if percent >= ctx.config.thresholds.limits_warn_percent:
        return Severity.MEDIUM
    return None


def _near_cap(
    ctx: RuleContext,
    rule_id: str,
    type_name: str,
    label: str,
    *,
    count: int,
    cap: int,
    names: list[str],
) -> RuleOutcome:
    if cap <= 0:
        return done()
    percent = count * 100 / cap
    severity = _band(ctx, percent)
    if severity is None:
        return done()
    return failed(
        [
            build_finding(
                registered(rule_id),
                summary=f"{count} {label} is {percent:.0f}% of the {cap} cap",
                severity=severity,
                affected=[AffectedItem(type=type_name, id=name, name=name) for name in names]
                or [AffectedItem(type=type_name, id=label, name=label)],
                evidence={"total": count, "count": count, "cap": cap, "percent": round(percent, 1)},
            )
        ]
    )


def _custom_objects(ctx: RuleContext) -> list[str]:
    names: list[str] = []
    for row in ctx.records("sharing_models"):
        name = row.get("QualifiedApiName")
        if isinstance(name, str) and name.endswith("__c"):
            names.append(name)
    return sorted(set(names))


def _fields_by_object(ctx: RuleContext) -> dict[str, list[dict[str, Any]]]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in ctx.records("field_definitions"):
        name = row.get("QualifiedApiName")
        if not isinstance(name, str) or not name.endswith("__c"):
            continue
        entity = _entity(row)
        if entity is None:
            continue
        grouped[entity].append(row)
    return grouped


def _missing_entity(ctx: RuleContext) -> bool:
    custom = [
        row
        for row in ctx.records("field_definitions")
        if isinstance(row.get("QualifiedApiName"), str) and str(row.get("QualifiedApiName")).endswith("__c")
    ]
    if not custom:
        return False
    return all(_entity(row) is None for row in custom)


def _entity(row: dict[str, Any]) -> str | None:
    nested = row.get("EntityDefinition")
    if isinstance(nested, dict):
        name = nested.get("QualifiedApiName")
        if isinstance(name, str) and name:
            return name
    return None


def _truncated(ctx: RuleContext, name: str) -> bool:
    dataset = ctx.snapshot.datasets.get(name)
    return bool(dataset is not None and dataset.truncated)
