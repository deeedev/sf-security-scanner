"""Sharing model rules."""

from __future__ import annotations

from typing import Any

from sfsec.coerce import as_true
from sfsec.engine.models import AffectedItem, Severity
from sfsec.engine.rule import RuleContext, RuleOutcome, build_finding, registered, rule
from sfsec.rules.support import as_records, experience_active, failed, sensitive_names

_OWD = ("https://help.salesforce.com/s/articleView?id=sf.security_sharing_owd_about.htm&type=5",)
_RULES = ("https://help.salesforce.com/s/articleView?id=sf.security_about_sharing_rules.htm&type=5",)
_GUEST_SHARE = ("https://help.salesforce.com/s/articleView?id=platform.security_sharing_rules_guest.htm&type=5",)
_GUEST_RECORD = (
    "https://help.salesforce.com/s/articleView?id=platform.networks_guest_user_record_best_practices.htm&type=5",
)
_ORG_DEFAULTS = {
    "DefaultAccountAccess": "Account",
    "DefaultContactAccess": "Contact",
    "DefaultOpportunityAccess": "Opportunity",
    "DefaultLeadAccess": "Lead",
    "DefaultCaseAccess": "Case",
}
_READWRITE = {"readwrite", "readwritetransfer", "fullaccess", "edit", "publicreadwrite", "all"}
_PRIVATE = {"private", "none", "hidden", ""}
_CONTROLLED = {"controlledbyparent", "controlledbycampaign", "controlledbyleadorcontact"}
_EDIT_ACCESS = {"edit", "all", "readwrite", "fullaccess"}
_LISTS = ("sharingCriteriaRules", "sharingOwnerRules", "sharingGuestRules", "sharingTerritoryRules")


@rule(
    id="SHARE-001",
    title="External default access is not Private on a sensitive object",
    category="Sharing",
    severity=Severity.MEDIUM,
    requires=("sharing_models",),
    description=(
        "External organization-wide default is not Private on a sensitive object. "
        "The external model comes from sharing_models, and from Organization Default*Access when that object "
        "is not in sharing_models. "
        "Controlled by Parent is not treated as exposed. Severity is high when a site or network is active."
    ),
    risk=(
        "External users, including site members, can read or edit those records when the external default is not "
        "Private."
    ),
    remediation=(
        "Open Setup > Security > Sharing Settings. Set the external default access for the sensitive object to Private."
    ),
    references=_OWD,
    tags=("sharing",),
)
def check_external_sensitive(ctx: RuleContext) -> RuleOutcome:
    """Organization defaults fill in only objects the sharing model dataset did not return."""
    return failed(_default_findings(ctx, "SHARE-001", external=True, sensitive_only=True, custom_only=False))


@rule(
    id="SHARE-002",
    title="Internal default access is Public Read/Write on a sensitive object",
    category="Sharing",
    severity=Severity.MEDIUM,
    requires=("sharing_models",),
    description=(
        "Internal default access is ReadWrite, ReadWriteTransfer, or FullAccess on a sensitive object. "
        "Public Read Only is not a finding."
    ),
    risk="Every internal user can edit those records, so a single compromised standard user can change the object.",
    remediation=(
        "Open Setup > Security > Sharing Settings. Set the internal default for the sensitive object to Private or "
        "Public Read Only, "
        "and open edit access with sharing rules or a role hierarchy."
    ),
    references=_OWD,
    tags=("sharing",),
)
def check_internal_write(ctx: RuleContext) -> RuleOutcome:
    """Internal default access is Public Read/Write on a sensitive object."""
    return failed(_default_findings(ctx, "SHARE-002", external=False, sensitive_only=True, custom_only=False))


@rule(
    id="SHARE-003",
    title="Custom object external access is not Private",
    category="Sharing",
    severity=Severity.MEDIUM,
    requires=("sharing_models",),
    description=(
        "Custom objects whose ExternalSharingModel is not Private. Controlled by Parent is not a finding. "
        "Severity is high when a site or network is active."
    ),
    risk=(
        "A custom object that holds operational data is readable outside the org when its external default is not "
        "Private."
    ),
    remediation=(
        "Open Setup > Security > Sharing Settings. Set Default External Access on the custom object to Private."
    ),
    references=_OWD,
    tags=("sharing",),
)
def check_custom_external(ctx: RuleContext) -> RuleOutcome:
    """Custom object external access is not Private."""
    return failed(_default_findings(ctx, "SHARE-003", external=True, sensitive_only=False, custom_only=True))


@rule(
    id="SHARE-004",
    title="Sharing rule opens records to guests, portals, or everyone",
    category="Sharing",
    severity=Severity.CRITICAL,
    requires=("sharing_rules",),
    description=(
        "A guest user sharing rule with no criteria shares every record of that object and is critical. "
        "Guest sharing above Read is high. A criteria-based Read rule on a sensitive object is medium. "
        "A criteria-based Read rule on any other object is the supported way to publish records and is not "
        "a finding. allPartnerUsers or allCustomerPortalUsers is medium. allInternalUsers with Edit on a "
        "sensitive object is low. Mandiant's AuraInspector shows the effect of the unbounded case from "
        "outside the org: a guest Aura request lists the records those rules already grant. The repository "
        "is https://github.com/google/aura-inspector and the write-up is "
        "https://cloud.google.com/blog/topics/threat-intelligence/auditing-salesforce-aura-data-exposure/. "
        "This check does not call the endpoint."
    ),
    risk=(
        "A guest user sharing rule grants Read to anyone who can open the site, for every record that matches "
        "its criteria. With no criteria, that is every record. Guest org-wide defaults stay Private, so this "
        "rule is the only supported way to publish a record."
    ),
    remediation=(
        "Open Setup > Security > Sharing Settings and open the guest user sharing rule. "
        "Add criteria that match only the records the site must show, keep access at Read, and do not use "
        "a guest rule for Account, Contact, or another sensitive object unless that exposure is intentional. "
        "Remove all-partner and all-customer targets. Narrow an all-internal edit rule to a group."
    ),
    references=(*_RULES, *_GUEST_SHARE, *_GUEST_RECORD),
    tags=("sharing",),
)
def check_sharing_rules(ctx: RuleContext) -> RuleOutcome:
    """The highest matching audience sets the severity of that rule."""
    sensitive = sensitive_names(ctx)
    findings = []
    for parent in ctx.records("sharing_rules"):
        for rule_row in _rule_rows(parent):
            issue = _rule_issue(parent, rule_row, sensitive)
            if issue is None:
                continue
            severity, detail = issue
            name = str(rule_row.get("fullName") or parent.get("fullName") or "sharing rule")
            findings.append(
                build_finding(
                    registered("SHARE-004"),
                    summary=f"Sharing rule {name} grants {detail}",
                    severity=severity,
                    affected=[AffectedItem(type="SharingRules", id=name, name=name, detail=detail)],
                    evidence={"total": 1, "detail": detail},
                )
            )
    return failed(findings)


def _default_findings(
    ctx: RuleContext,
    rule_id: str,
    *,
    external: bool,
    sensitive_only: bool,
    custom_only: bool,
) -> list[Any]:
    sensitive = sensitive_names(ctx)
    active_site = experience_active(ctx)
    seen: set[str] = set()
    findings = []
    for record in ctx.records("sharing_models"):
        name = str(record.get("QualifiedApiName") or "")
        if not name:
            continue
        if custom_only and not name.endswith("__c"):
            continue
        if sensitive_only and name.lower() not in sensitive:
            continue
        field = "ExternalSharingModel" if external else "InternalSharingModel"
        if field not in record:
            continue
        kind = _access_kind(record.get(field))
        if not _bad_access(kind, external):
            continue
        seen.add(name.lower())
        findings.append(_access_finding(rule_id, name, kind, external, active_site and external))
    if not custom_only:
        org = ctx.records("organization")
        source = org[0] if org else {}
        for field, name in _ORG_DEFAULTS.items():
            if name.lower() in seen or field not in source:
                continue
            if sensitive_only and name.lower() not in sensitive:
                continue
            kind = _access_kind(source.get(field))
            if not _bad_access(kind, external):
                continue
            findings.append(_access_finding(rule_id, name, kind, external, active_site and external))
    return findings


def _bad_access(kind: str, external: bool) -> bool:
    if not kind or kind in _CONTROLLED:
        return False
    if external:
        return kind not in _PRIVATE
    return kind in _READWRITE


def _access_kind(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return "".join(character for character in value.lower() if character.isalnum())


def _access_finding(rule_id: str, name: str, kind: str, external: bool, high: bool) -> Any:
    if rule_id == "SHARE-002":
        severity = Severity.MEDIUM
    elif high:
        severity = Severity.HIGH
    else:
        severity = Severity.MEDIUM
    side = "external" if external else "internal"
    return build_finding(
        registered(rule_id),
        summary=f"{name} {side} default access is {kind}",
        severity=severity,
        affected=[AffectedItem(type="EntityDefinition", id=name, name=name, detail=kind)],
        evidence={"total": 1, "access": kind, "external": external},
    )


def _rule_rows(parent: dict[str, Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    saw_parent = False
    for key in _LISTS:
        for record in as_records(parent.get(key)):
            if record is parent:
                saw_parent = True
            copied = dict(record)
            copied["_source"] = key
            rows.append(copied)
    if "sharedTo" in parent and not saw_parent:
        copied = dict(parent)
        copied["_source"] = "rule"
        rows.append(copied)
    return rows


def _rule_issue(
    parent: dict[str, Any],
    rule_row: dict[str, Any],
    sensitive: set[str],
) -> tuple[Severity, str] | None:
    flags = _shared_flags(rule_row.get("sharedTo"))
    access = _access_kind(str(rule_row.get("accessLevel") or ""))
    sobject = _rule_object(parent, rule_row)
    if rule_row.get("_source") == "sharingGuestRules" or "guestuser" in flags:
        return _guest_share_issue(rule_row, access, sobject, sensitive)
    if "allpartnerusers" in flags or "allcustomerportalusers" in flags:
        audience = "all partner users" if "allpartnerusers" in flags else "all customer portal users"
        return Severity.MEDIUM, audience
    if "allinternalusers" in flags and access in _EDIT_ACCESS and sobject.lower() in sensitive:
        return Severity.LOW, f"edit on {sobject} to all internal users"
    return None


def _guest_share_issue(
    rule_row: dict[str, Any],
    access: str,
    sobject: str,
    sensitive: set[str],
) -> tuple[Severity, str] | None:
    """A criteria-based Read rule is how a site publishes records to guests.

    No criteria means every record. Access above Read is outside the guest sharing
    maximum. A criteria-based Read rule on a sensitive object still needs a review.
    The same rule on any other object is not a finding.
    """
    if not _has_criteria(rule_row):
        return Severity.CRITICAL, "unbounded guest user sharing"
    if access in _EDIT_ACCESS:
        return Severity.HIGH, "guest user sharing above Read"
    if sobject.lower() in sensitive:
        return Severity.MEDIUM, f"guest user sharing on {sobject}"
    return None


def _has_criteria(rule_row: dict[str, Any]) -> bool:
    items = rule_row.get("criteriaItems")
    if isinstance(items, dict):
        return bool(items)
    if isinstance(items, list):
        return any(isinstance(item, dict) and item for item in items)
    return False


def _shared_flags(value: Any) -> set[str]:
    if isinstance(value, str):
        return {_access_kind(value)}
    if not isinstance(value, dict):
        return set()
    flags: set[str] = set()
    for key, item in value.items():
        # The element name is the audience. The text is the specific user or role.
        if isinstance(item, str) and item and not as_true(item):
            flags.add(_access_kind(key))
            flags.add(_access_kind(item))
        elif as_true(item) or item == "" or item is True:
            flags.add(_access_kind(key))
    return flags


def _rule_object(parent: dict[str, Any], rule_row: dict[str, Any]) -> str:
    for source in (rule_row, parent):
        full_name = source.get("fullName")
        if isinstance(full_name, str) and "." in full_name:
            return full_name.split(".", 1)[0]
        for key in ("sobject", "SobjectType", "object"):
            value = source.get(key)
            if isinstance(value, str) and value:
                return value
    full_name = parent.get("fullName")
    if isinstance(full_name, str):
        return full_name.split(".", 1)[0]
    return ""
