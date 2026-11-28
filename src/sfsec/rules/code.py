"""Code seed rules: sharing keywords and hardcoded secrets."""

from __future__ import annotations

from typing import Any

from sfsec.analyzers.apex import issue_index, sharing_kind
from sfsec.analyzers.secrets import find_secrets, mask_line
from sfsec.analyzers.source_cleaner import clean_source, line_of
from sfsec.engine.models import AffectedItem, Severity, Status
from sfsec.engine.rule import RuleContext, RuleOutcome, build_finding, registered, rule

_SHARING_REFERENCE = (
    "https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/apex_classes_keywords_sharing.htm",
)
_SECRET_REFERENCE = (
    "https://developer.salesforce.com/docs/atlas.en-us.secure_coding_guide.meta/secure_coding_guide/secure_coding_guidelines.htm",
)

_KIND_SEVERITY = {
    "without_entry": Severity.HIGH,
    "no_sharing_entry": Severity.MEDIUM,
    "without_plain": Severity.INFO,
}
_KIND_SUMMARY = {
    "without_entry": "without sharing class exposes an entry point",
    "no_sharing_entry": "entry-point class declares no sharing keyword",
    "without_plain": "without sharing class has no entry point",
}

_SOURCE_FIELDS = (
    ("apex_classes", "Body", "ApexClass", "Name"),
    ("apex_triggers", "Body", "ApexTrigger", "Name"),
    ("visualforce_pages", "Markup", "ApexPage", "Name"),
    ("visualforce_components", "Markup", "ApexComponent", "Name"),
    ("aura_sources", "Source", "AuraDefinition", "AuraDefinitionBundle.DeveloperName"),
    ("lwc_sources", "Source", "LightningComponentResource", "FilePath"),
)


@rule(
    id="CODE-001",
    title="Apex sharing keywords on entry points",
    category="Custom Code",
    severity=Severity.HIGH,
    requires=("apex_classes",),
    description=(
        "Classes declared without sharing that also expose an entry point run in "
        "system mode. Entry points with no sharing keyword are reported as medium. "
        "without sharing and no entry point is informational."
    ),
    risk=(
        "Callers of an Aura, REST, or invocable entry point inherit the class sharing "
        "mode. without sharing ignores record-level security for that request."
    ),
    remediation=(
        "Open the class in Setup > Custom Code > Apex Classes (or the DX project). "
        "Declare the class with sharing or inherited sharing, and enforce user mode "
        "on queries and DML. Do not leave without sharing on a class that has "
        "@AuraEnabled, webservice, @RestResource, @RemoteAction, or @InvocableMethod."
    ),
    references=_SHARING_REFERENCE,
    tags=("apex", "sharing"),
)
def check_sharing(ctx: RuleContext) -> RuleOutcome:
    """Evaluate cleaned Apex so comments and strings do not count as sharing keywords."""
    classes = ctx.records("apex_classes")
    if not classes or all(not isinstance(record.get("Body"), str) or not record.get("Body") for record in classes):
        return RuleOutcome(Status.NOT_EVALUATED, reason="apex source was not collected")
    findings = []
    for record in classes:
        body = record.get("Body")
        if not isinstance(body, str) or not body.strip() or not isinstance(record.get("Id"), str):
            continue
        cleaned = clean_source(body)
        kind = sharing_kind(cleaned)
        if kind is None:
            continue
        index = issue_index(cleaned, kind)
        line_number, snippet = line_of(body, index)
        findings.append(
            build_finding(
                registered("CODE-001"),
                summary=f"{record.get('Name') or record['Id']}: {_KIND_SUMMARY[kind]}",
                severity=_KIND_SEVERITY[kind],
                affected=[
                    AffectedItem(
                        type="ApexClass",
                        id=record["Id"],
                        name=str(record.get("Name") or record["Id"]),
                        detail=f"line {line_number}",
                    )
                ],
                evidence={"total": 1, "line": line_number, "snippet": snippet, "kind": kind},
            )
        )
    if not findings:
        return RuleOutcome(Status.PASS)
    return RuleOutcome(Status.FAIL, findings=findings)


@rule(
    id="CODE-004",
    title="Hardcoded secrets in org source",
    category="Custom Code",
    severity=Severity.HIGH,
    requires=(
        "apex_classes",
        "apex_triggers",
        "visualforce_pages",
        "visualforce_components",
        "aura_sources",
        "lwc_sources",
    ),
    description=(
        "Scans raw Apex, Visualforce, Aura, and LWC source for cloud tokens, private "
        "keys, bearer tokens, and assignments to password or secret variables. "
        "Reported values keep only the first four characters."
    ),
    risk=(
        "A secret in source is copied into every sandbox, git history, and debug log. "
        "Anyone who can read the class can use the credential."
    ),
    remediation=(
        "Remove the secret from source and rotate it at the provider. Store the new "
        "value in a Named Credential or an External Credential (Setup > Security > "
        "Named Credentials) and reference that from Apex. Do not commit the replacement."
    ),
    references=_SECRET_REFERENCE,
    tags=("secrets",),
)
def check_secrets(ctx: RuleContext) -> RuleOutcome:
    """Secrets are detected on raw source. The stored snippet is masked."""
    units = list(_source_units(ctx))
    if not units:
        return RuleOutcome(Status.NOT_EVALUATED, reason="source was not collected")
    findings = []
    for unit in units:
        text = unit["text"]
        if not isinstance(text, str):
            continue
        hits = find_secrets(text)
        if not hits:
            continue
        first = hits[0]
        line_number, snippet = line_of(text, first["start"])
        secrets = [hit["secret"] for hit in hits]
        snippet = mask_line(snippet, secrets)
        if len(snippet) > 160:
            snippet = snippet[:157] + "..."
        matches = [
            {
                "line": line_of(text, hit["start"])[0],
                "pattern": hit["pattern"],
                "masked": hit["masked"],
            }
            for hit in hits
        ]
        findings.append(
            build_finding(
                registered("CODE-004"),
                summary=f"{unit['name']} contains {len(hits)} hardcoded secret(s)",
                affected=[
                    AffectedItem(
                        type=unit["type"],
                        id=unit["id"],
                        name=unit["name"],
                        detail=f"line {line_number}",
                    )
                ],
                evidence={"total": len(hits), "line": line_number, "snippet": snippet, "matches": matches},
            )
        )
    if not findings:
        return RuleOutcome(Status.PASS)
    return RuleOutcome(Status.FAIL, findings=findings)


def _source_units(ctx: RuleContext) -> list[dict[str, Any]]:
    units: list[dict[str, Any]] = []
    for dataset, field, type_name, name_field in _SOURCE_FIELDS:
        for record in ctx.records(dataset):
            text = record.get(field)
            record_id = record.get("Id")
            if not isinstance(text, str) or not text.strip() or not isinstance(record_id, str):
                continue
            units.append(
                {
                    "text": text,
                    "type": type_name,
                    "id": record_id,
                    "name": _record_name(record, name_field, record_id),
                }
            )
    return units


def _record_name(record: dict[str, Any], name_field: str, fallback: str) -> str:
    if "." in name_field:
        relation, sub = name_field.split(".", 1)
        nested = record.get(relation)
        if isinstance(nested, dict) and isinstance(nested.get(sub), str):
            return nested[sub]
        return fallback
    value = record.get(name_field)
    return value if isinstance(value, str) and value else fallback
