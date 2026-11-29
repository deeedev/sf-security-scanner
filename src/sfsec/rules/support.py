"""Shared lookups for the catalogue. Rules stay read-only and do not guess missing keys."""

from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Any

from sfsec.analyzers.secrets import find_secrets, mask_line
from sfsec.analyzers.source_cleaner import line_of
from sfsec.coerce import as_true
from sfsec.engine.context import RuleContext
from sfsec.engine.models import AffectedItem, Finding, Severity, Status
from sfsec.engine.rule import RuleOutcome, build_finding, registered
from sfsec.timeutil import parse_datetime

PRIVILEGED_USER_PERMS = (
    "PermissionsModifyAllData",
    "PermissionsViewAllData",
    "PermissionsAuthorApex",
    "PermissionsManageUsers",
)
POWER_PERMS = (
    "PermissionsModifyAllData",
    "PermissionsViewAllData",
    "PermissionsModifyMetadata",
    "PermissionsAuthorApex",
    "PermissionsManageUsers",
    "PermissionsCustomizeApplication",
    "PermissionsManageProfilesPermissionsets",
    "PermissionsAssignPermissionSets",
    "PermissionsManageSharing",
    "PermissionsManageAuthProviders",
    "PermissionsManageEncryptionKeys",
    "PermissionsViewAllUsers",
    "PermissionsManageInternalUsers",
)
INTEGRATION_RE = re.compile(
    r"integration|api|service|etl|sync|mulesoft|boomi|informatica",
    re.IGNORECASE,
)
PLATFORM_SUFFIXES = (
    "salesforce.com",
    "force.com",
    "salesforce-sites.com",
    "force-user-content.com",
    "visualforce.com",
    "documentforce.com",
    "cloudforce.com",
    "sfdcstatic.com",
)
SOURCE_FIELDS = (
    ("apex_classes", "Body", "ApexClass", "Name", "apex"),
    ("apex_triggers", "Body", "ApexTrigger", "Name", "apex"),
    ("visualforce_pages", "Markup", "ApexPage", "Name", "markup"),
    ("visualforce_components", "Markup", "ApexComponent", "Name", "markup"),
    ("aura_sources", "Source", "AuraDefinition", "AuraDefinitionBundle.DeveloperName", "aura"),
    ("lwc_sources", "Source", "LightningComponentResource", "FilePath", "lwc"),
)


def done() -> RuleOutcome:
    """Return a passing outcome."""
    return RuleOutcome(Status.PASS)


def skip(reason: str) -> RuleOutcome:
    """Return not-evaluated with the reason the caller supplies."""
    return RuleOutcome(Status.NOT_EVALUATED, reason=reason)


def failed(findings: list[Finding]) -> RuleOutcome:
    """Return FAIL, or PASS when the finding list is empty."""
    if not findings:
        return done()
    return RuleOutcome(Status.FAIL, findings=findings)


def one(
    rule_id: str,
    *,
    summary: str,
    affected: list[AffectedItem],
    evidence: dict[str, object] | None = None,
    severity: Severity | None = None,
    title: str | None = None,
) -> RuleOutcome:
    """Return FAIL with a single finding built from the registered rule."""
    return failed(
        [
            build_finding(
                registered(rule_id),
                summary=summary,
                affected=affected,
                evidence=evidence,
                severity=severity,
                title=title,
            )
        ]
    )


def user_label(user: dict[str, Any]) -> str | None:
    """Username when it is set, otherwise the Name field."""
    for key in ("Username", "Name"):
        value = user.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def user_item(user: dict[str, Any], detail: str) -> AffectedItem:
    """Affected item for one user record."""
    return AffectedItem(type="User", id=str(user["Id"]), name=user_label(user), detail=detail)


def active_users(ctx: RuleContext) -> list[dict[str, Any]]:
    """Active users that have an Id."""
    return [user for user in ctx.records("users") if user.get("IsActive") is True and isinstance(user.get("Id"), str)]


def users_with(ctx: RuleContext, permission: str, *, active_only: bool = True) -> list[dict[str, Any]]:
    """Users who hold a permission, active users by default."""
    holders = []
    for user in ctx.users_with_permission(permission):
        if not isinstance(user.get("Id"), str):
            continue
        if active_only and user.get("IsActive") is not True:
            continue
        holders.append(user)
    holders.sort(key=lambda user: str(user["Id"]))
    return holders


def is_privileged(ctx: RuleContext, user_id: str) -> bool:
    """Whether the user holds a privileged user permission."""
    granted = ctx.effective_permissions(user_id)
    return any(permission in granted for permission in PRIVILEGED_USER_PERMS)


def sensitive_names(ctx: RuleContext) -> set[str]:
    """Lowercased object names from the configured sensitive list."""
    return {name.lower() for name in ctx.config.thresholds.sensitive_objects}


def is_sensitive(name: str, sensitive: set[str]) -> bool:
    """Whether the object name, with or without __c, is sensitive."""
    return name.lower() in sensitive or name.lower().removesuffix("__c") in sensitive


def permset_label(permset: dict[str, Any]) -> str:
    """Human name. A profile-owned set stores its id in Label and Name; Profile.Name is the label."""
    profile = permset.get("Profile")
    if isinstance(profile, dict):
        name = profile.get("Name")
        if isinstance(name, str) and name:
            return name
    for key in ("Label", "Name", "Id"):
        value = permset.get(key)
        if isinstance(value, str) and value:
            return value
    return "permission set"


def profile_name(record: dict[str, Any]) -> str:
    """Profile name, then the record label or name."""
    profile = record.get("Profile")
    profile_name_value = profile.get("Name") if isinstance(profile, dict) else None
    if isinstance(profile_name_value, str) and profile_name_value:
        return profile_name_value
    for key in ("Label", "Name"):
        value = record.get(key)
        if isinstance(value, str) and value:
            return value
    return ""


def is_guest_permset(permset: dict[str, Any]) -> bool:
    """Whether the permission set belongs to a guest profile."""
    profile = permset.get("Profile")
    return isinstance(profile, dict) and profile.get("UserType") == "Guest"


def granted_names(permset: dict[str, Any]) -> set[str]:
    """Permission API names set to true on the record."""
    return {key for key, value in permset.items() if key.startswith("Permissions") and as_true(value)}


def has_field(records: list[dict[str, Any]], field: str) -> bool:
    """Whether any record in the list contains the field."""
    return any(field in record for record in records)


def as_records(value: Any) -> list[dict[str, Any]]:
    """Normalise a metadata value that may be one object or a list of objects."""
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    if isinstance(value, dict):
        return [value]
    return []


def security_block(ctx: RuleContext) -> dict[str, Any] | None:
    """The security settings record, when the dataset has one."""
    records = ctx.records("security_settings")
    if not records or not isinstance(records[0], dict):
        return None
    return records[0]


def session_settings(ctx: RuleContext) -> dict[str, Any] | None:
    """The sessionSettings object, when it is present."""
    record = security_block(ctx)
    if record is None:
        return None
    settings = record.get("sessionSettings")
    return settings if isinstance(settings, dict) else None


def password_policies(ctx: RuleContext) -> dict[str, Any] | None:
    """The passwordPolicies object, when it is present."""
    record = security_block(ctx)
    if record is None:
        return None
    policies = record.get("passwordPolicies")
    return policies if isinstance(policies, dict) else None


def ip_ranges(value: Any) -> list[dict[str, Any]]:
    """IP range records from a list or an ipRanges wrapper."""
    if isinstance(value, dict):
        nested = value.get("ipRanges")
        return [item for item in nested if isinstance(item, dict)] if isinstance(nested, list) else []
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    return []


def range_endpoints(record: dict[str, Any]) -> tuple[str, str] | None:
    """Start and end addresses, or None when either is missing."""
    start = record.get("start") or record.get("startAddress") or record.get("StartAddress")
    end = record.get("end") or record.get("endAddress") or record.get("EndAddress")
    if isinstance(start, str) and isinstance(end, str) and start and end:
        return start, end
    return None


def experience_active(ctx: RuleContext) -> bool:
    """A site or network the guest rules treat as live. See RuleContext.experience_active."""
    return ctx.experience_active()


def recent_enough(value: Any, now: datetime, days: int) -> bool:
    """True when the timestamp is present and not strictly older than the cutoff."""
    parsed = parse_datetime(value)
    if parsed is None:
        return False
    return parsed >= now - timedelta(days=days)


def within_window(value: Any, now: datetime, days: int) -> bool:
    """True when a timestamp is missing (already windowed by collection) or inside the window."""
    parsed = parse_datetime(value)
    if parsed is None:
        return True
    return parsed >= now - timedelta(days=days)


def integration_text(*values: Any) -> bool:
    """Whether any value matches the integration-user pattern."""
    return any(isinstance(value, str) and INTEGRATION_RE.search(value) for value in values)


def normalize_name(value: str) -> str:
    """Lowercase letters and digits only."""
    return re.sub(r"[^a-z0-9]", "", value.lower())


def corporate_host(host: str) -> bool:
    """Whether the host is a Salesforce platform domain."""
    name = host.lower().lstrip("*.")
    return any(name == suffix or name.endswith("." + suffix) for suffix in PLATFORM_SUFFIXES)


def host_of(url: str) -> str:
    """Hostname from a URL, without userinfo or port."""
    text = url.strip()
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0]
    return text.split("@")[-1].split(":")[0]


def setting_item(type_name: str, item_id: str, name: str, detail: str) -> AffectedItem:
    """Affected item for one setup setting."""
    return AffectedItem(type=type_name, id=item_id, name=name, detail=detail)


def source_units(ctx: RuleContext, datasets: tuple[str, ...] | None = None) -> list[dict[str, Any]]:
    """Source bodies the code rules analyse."""
    wanted = set(datasets) if datasets is not None else None
    units: list[dict[str, Any]] = []
    for dataset, field, type_name, name_field, kind in SOURCE_FIELDS:
        if wanted is not None and dataset not in wanted:
            continue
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
                    "name": record_name(record, name_field, record_id),
                    "dataset": dataset,
                    "language": _language(dataset, record, kind),
                    "record": record,
                }
            )
    return units


def record_name(record: dict[str, Any], name_field: str, fallback: str) -> str:
    """A record name, including a dotted relationship field."""
    if "." in name_field:
        relation, sub = name_field.split(".", 1)
        nested = record.get(relation)
        nested_name = nested.get(sub) if isinstance(nested, dict) else None
        if isinstance(nested_name, str) and nested_name:
            return nested_name
        return fallback
    value = record.get(name_field)
    return value if isinstance(value, str) and value else fallback


def code_finding(
    rule_id: str,
    *,
    summary: str,
    type_name: str,
    record_id: str,
    name: str,
    source: str,
    start: int,
    severity: Severity,
    kind: str,
) -> Any:
    """A finding that points at one line of source."""
    line_number, snippet = line_of(source, start)
    secrets = [hit["secret"] for hit in find_secrets(snippet)]
    if secrets:
        snippet = mask_line(snippet, secrets)
    if len(snippet) > 160:
        snippet = snippet[:157] + "..."
    return build_finding(
        registered(rule_id),
        summary=summary,
        severity=severity,
        affected=[
            AffectedItem(type=type_name, id=record_id, name=name, detail=f"line {line_number}"),
        ],
        evidence={"total": 1, "line": line_number, "snippet": snippet, "kind": kind},
    )


def _language(dataset: str, record: dict[str, Any], kind: str) -> str:
    if kind == "lwc":
        path = str(record.get("FilePath") or "")
        return "javascript" if path.endswith(".js") else "markup"
    if kind == "aura":
        def_type = str(record.get("DefType") or "").upper()
        if def_type in {"CONTROLLER", "HELPER", "RENDERER", "LIBRARY"}:
            return "javascript"
        return "markup"
    if dataset in {"visualforce_pages", "visualforce_components"}:
        return "markup"
    return "apex"
