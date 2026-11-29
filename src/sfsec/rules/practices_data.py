"""Data model, skew, duplicate rules, and inactive validation rules."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from sfsec.coerce import as_false, as_true
from sfsec.engine.models import AffectedItem, Finding, Severity
from sfsec.engine.rule import RuleContext, RuleOutcome, build_finding, registered, rule
from sfsec.rules.practices_common import (
    DUPLICATES,
    FIELD_LIMITS,
    FLOW_TYPE,
    MODULE,
    ORDER,
    SKEW_OWNER,
    SKEW_PARENT,
    SKEW_THRESHOLD,
    cost_record,
)
from sfsec.rules.support import done, failed

_STANDARD = ("Account", "Contact", "Lead")


@rule(
    id="BPD-001",
    title="Ownership skew over 10,000 records",
    category="Data Model",
    severity=Severity.MEDIUM,
    requires=("data_skew",),
    module=MODULE,
    description=(
        "One owner holds more than 10,000 Account, Contact, Lead, Case, or Opportunity records. The query runs "
        "only with --deep and keeps at most 20 groups per object."
    ),
    risk="Ownership skew makes sharing recalculation and owner changes time out once one user holds that many rows.",
    remediation=(
        "Open Setup > Users > Users. Move the records off the skewed owner onto a real user or a queue, and keep "
        "any one owner under 10,000 rows of the same object."
    ),
    references=(SKEW_OWNER,),
    tags=("data",),
)
def check_ownership_skew(ctx: RuleContext) -> RuleOutcome:
    """Fail only when a stored group is over 10,000. Exactly 10,000 passes."""
    return _skew(ctx, "BPD-001", "ownership")


@rule(
    id="BPD-002",
    title="Account data skew over 10,000 children",
    category="Data Model",
    severity=Severity.MEDIUM,
    requires=("data_skew",),
    module=MODULE,
    description=(
        "One Account is the parent of more than 10,000 Contact, Opportunity, or Case records. Lead has no "
        "AccountId and is not queried. The query runs only with --deep."
    ),
    risk="A parent with that many children makes account merges, owner changes, and sharing recalculation fail.",
    remediation=(
        "Open Setup > Object Manager > Account. Move child records onto more than one parent so no account has "
        "more than 10,000 children of the same object."
    ),
    references=(SKEW_PARENT,),
    tags=("data",),
)
def check_account_skew(ctx: RuleContext) -> RuleOutcome:
    """AccountId groups above 10,000 children."""
    return _skew(ctx, "BPD-002", "account")


@rule(
    id="BPD-003",
    title="Object has a large number of custom fields",
    category="Data Model",
    severity=Severity.LOW,
    requires=("field_definitions",),
    module=MODULE,
    description=(
        "An object with at least many_custom_fields custom fields (default 100). This is below the edition cap, "
        "which is a separate limit check. 100 is our default for the point where layouts become hard to own."
    ),
    risk="A very wide object is slow to describe and hard to lay out, even when it is under the edition cap.",
    remediation=(
        "Open Setup > Object Manager, open the object, and move rarely used custom fields onto a related object "
        "or delete the ones nothing reads."
    ),
    references=(FIELD_LIMITS,),
    tags=("data",),
)
def check_many_fields(ctx: RuleContext) -> RuleOutcome:
    """Count custom fields per object. The edition cap is BPL-009."""
    if _missing_entity(ctx):
        return _entity_skip()
    limit = ctx.config.thresholds.many_custom_fields
    findings: list[Finding] = []
    for obj, rows in sorted(_fields(ctx).items()):
        if len(rows) < limit:
            continue
        findings.append(
            _object_finding(
                "BPD-003",
                f"{obj} has {len(rows)} custom fields",
                obj,
                {"count": len(rows), "limit": limit, "truncated": _truncated(ctx)},
                Severity.LOW,
            )
        )
    return failed(findings)


@rule(
    id="BPD-004",
    title="Custom fields have no description or help text",
    category="Data Model",
    severity=Severity.LOW,
    requires=("field_definitions",),
    module=MODULE,
    description=(
        "On an object with at least 10 custom fields, more than half have neither Description nor InlineHelpText. "
        "Objects with fewer fields are ignored. If both fields are absent from the records, the check is not "
        "evaluated."
    ),
    risk="Fields without a description or help text get reused for the wrong purpose and break reports.",
    remediation=(
        "Open Setup > Object Manager, open the field, and fill in Description and Help Text for the fields that "
        "users and admins have to interpret."
    ),
    references=(FIELD_LIMITS,),
    tags=("data",),
)
def check_field_docs(ctx: RuleContext) -> RuleOutcome:
    """Half of a wide object's custom fields should carry a description or help text."""
    rows = [
        row
        for row in ctx.records("field_definitions")
        if isinstance(row.get("QualifiedApiName"), str) and str(row["QualifiedApiName"]).endswith("__c")
    ]
    if rows and all("Description" not in row and "InlineHelpText" not in row for row in rows):
        return _entity_skip("Description and InlineHelpText were not collected")
    if _missing_entity(ctx):
        return _entity_skip()
    minimum = ctx.config.thresholds.field_doc_min_fields
    findings: list[Finding] = []
    for obj, fields in sorted(_fields(ctx).items()):
        if len(fields) < minimum:
            continue
        missing = [row for row in fields if not _documented(row)]
        if len(missing) * 2 <= len(fields):
            continue
        findings.append(
            _object_finding(
                "BPD-004",
                f"{obj} has {len(missing)} of {len(fields)} custom fields with no description or help text",
                obj,
                {"missing": len(missing), "fields": len(fields), "truncated": _truncated(ctx)},
                Severity.LOW,
            )
        )
    return failed(findings)


@rule(
    id="BPD-005",
    title="Account, Contact, or Lead has no active duplicate rule",
    category="Data Model",
    severity=Severity.LOW,
    requires=("duplicate_rules",),
    module=MODULE,
    description=(
        "Account, Contact, or Lead has no DuplicateRule with IsActive true. Salesforce does not require these "
        "three objects to have a rule. Our default flags a missing active rule because standard duplicate "
        "management is built for them. An org may have five active rules per object."
    ),
    risk="Duplicate people and accounts get created and then break matching, campaigns, and support history.",
    remediation=(
        "Open Setup > Data > Duplicate Management > Duplicate Rules. Activate one rule for Account, one for "
        "Contact, and one for Lead."
    ),
    references=(DUPLICATES,),
    tags=("data",),
)
def check_duplicate_rules(ctx: RuleContext) -> RuleOutcome:
    """A missing active rule on Account, Contact, or Lead is low."""
    active: set[str] = set()
    for row in ctx.records("duplicate_rules"):
        obj = row.get("SobjectType")
        if isinstance(obj, str) and as_true(row.get("IsActive")):
            active.add(obj.lower())
    missing = [name for name in _STANDARD if name.lower() not in active]
    if not missing:
        return done()
    return failed(
        [
            build_finding(
                registered("BPD-005"),
                summary="No active duplicate rule for " + ", ".join(missing),
                affected=[
                    AffectedItem(type="DuplicateRule", id=name, name=name, detail="no active rule") for name in missing
                ],
                evidence={"total": len(missing)},
            )
        ]
    )


@rule(
    id="BPD-006",
    title="Many inactive validation rules",
    category="Data Model",
    severity=Severity.LOW,
    requires=("validation_rules",),
    module=MODULE,
    description=(
        "More than max_inactive_validation_rules (default 10) inactive validation rules on one object. Custom "
        "validation rules run on every save, and a long inactive list hides the ones that still do."
    ),
    risk="Inactive rules are still edited by accident and make the object's save behaviour hard to review.",
    remediation=(
        "Open Setup > Object Manager, open the object, open Validation Rules, and delete the inactive rules that "
        "are no longer needed."
    ),
    references=(ORDER, FLOW_TYPE),
    tags=("data",),
)
def check_inactive_validation(ctx: RuleContext) -> RuleOutcome:
    """Group inactive rules by object. More than the threshold fails."""
    if _validation_without_entity(ctx):
        return _entity_skip("EntityDefinition was not collected on validation rules")
    limit = ctx.config.thresholds.max_inactive_validation_rules
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in ctx.records("validation_rules"):
        if not _inactive_rule(row):
            continue
        entity = _entity(row)
        if entity is None:
            continue
        groups[entity].append(row)
    findings: list[Finding] = []
    for obj in sorted(groups):
        rows = groups[obj]
        if len(rows) <= limit:
            continue
        findings.append(
            _object_finding(
                "BPD-006",
                f"{obj} has {len(rows)} inactive validation rules",
                obj,
                {"count": len(rows), "limit": limit},
                Severity.LOW,
            )
        )
    return failed(findings)


def _skew(ctx: RuleContext, rule_id: str, kind: str) -> RuleOutcome:
    rows = [row for row in ctx.records("data_skew") if row.get("kind") == kind and _over_skew(row)]
    if not rows:
        return done()
    cost = cost_record(ctx.records("data_skew"))
    findings: list[Finding] = []
    for row in rows:
        obj = str(row.get("object") or kind)
        parent = row.get("parent_id")
        count = row.get("count")
        identity = parent if isinstance(parent, str) and parent else obj
        findings.append(
            build_finding(
                registered(rule_id),
                summary=f"{obj} {identity} has {count} records (threshold {SKEW_THRESHOLD})",
                affected=[AffectedItem(type="Record", id=identity, name=obj, detail=str(count))],
                evidence={"total": 1, "count": count, "object": obj, "parent_id": parent, **cost},
            )
        )
    return failed(findings)


def _fields(ctx: RuleContext) -> dict[str, list[dict[str, Any]]]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in ctx.records("field_definitions"):
        name = row.get("QualifiedApiName")
        if not isinstance(name, str) or not name.endswith("__c"):
            continue
        entity = _entity(row)
        if entity is not None:
            grouped[entity].append(row)
    return grouped


def _documented(row: dict[str, Any]) -> bool:
    for key in ("Description", "InlineHelpText"):
        value = row.get(key)
        if isinstance(value, str) and value.strip():
            return True
    return False


def _inactive_rule(row: dict[str, Any]) -> bool:
    if "Active" not in row:
        return False
    return as_false(row.get("Active")) or row.get("Active") is False


def _entity(row: dict[str, Any]) -> str | None:
    nested = row.get("EntityDefinition")
    if isinstance(nested, dict):
        name = nested.get("QualifiedApiName")
        if isinstance(name, str) and name:
            return name
    return None


def _missing_entity(ctx: RuleContext) -> bool:
    custom = [
        row
        for row in ctx.records("field_definitions")
        if isinstance(row.get("QualifiedApiName"), str) and str(row.get("QualifiedApiName")).endswith("__c")
    ]
    return bool(custom) and all(_entity(row) is None for row in custom)


def _validation_without_entity(ctx: RuleContext) -> bool:
    rows = ctx.records("validation_rules")
    inactive = [row for row in rows if _inactive_rule(row)]
    return bool(inactive) and all(_entity(row) is None for row in inactive)


def _truncated(ctx: RuleContext) -> bool:
    dataset = ctx.snapshot.datasets.get("field_definitions")
    return bool(dataset is not None and dataset.truncated)


def _over_skew(row: dict[str, Any]) -> bool:
    """True when the group count is above the published 10,000 line."""
    count = row.get("count")
    if isinstance(count, bool) or not isinstance(count, (int, float)):
        return False
    return float(count) > SKEW_THRESHOLD


def _entity_skip(reason: str = "EntityDefinition was not collected") -> RuleOutcome:
    from sfsec.rules.support import skip

    return skip(reason)


def _object_finding(
    rule_id: str,
    summary: str,
    obj: str,
    evidence: dict[str, Any],
    severity: Severity,
) -> Finding:
    payload = dict(evidence)
    payload.setdefault("total", 1)
    return build_finding(
        registered(rule_id),
        summary=summary,
        severity=severity,
        affected=[AffectedItem(type="CustomObject", id=obj, name=obj)],
        evidence=payload,
    )
