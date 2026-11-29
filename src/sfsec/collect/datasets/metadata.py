"""Metadata API datasets. Records are projected down to the fields rules need."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from sfsec.client.http import MetadataReadResult, SalesforceClient
from sfsec.collect.datasets.base import from_api_error, make_dataset, unavailable
from sfsec.errors import SalesforceApiError

Project = Callable[[dict[str, Any]], dict[str, Any]]
_CERT_KEY = re.compile(r"cert|privatekey|certificate", re.IGNORECASE)
_NAMESPACE_PREFIX = re.compile(r"^[A-Za-z][A-Za-z0-9]*__")
_INSTALLED_STATES = frozenset({"installed", "installedmanaged"})
_TYPE_ABSENT = frozenset(
    {
        "INVALID_TYPE",
        "NOT_FOUND",
        "FUNCTIONALITY_NOT_ENABLED",
        "API_DISABLED_FOR_ORG",
        "API_CURRENTLY_DISABLED",
    }
)
_ECA_TYPES = (
    "ExternalClientApplication",
    "ExtlClntAppOauthSettings",
    "ExtlClntAppGlobalOauthSettings",
    "ExtlClntAppOauthConfigurablePolicies",
    "ExtlClntAppConfigurablePolicies",
)
_ECA_SECRET_KEYS = frozenset(
    {
        "consumersecret",
        "consumerkey",
        "certificate",
        "oauthlink",
        "orgscopedexternalapp",
        "clientassertioncertificate",
        "assettokensigningcertificate",
        "contactemail",
        "contactphone",
    }
)
_PROFILE_KEYS = ("fullName", "loginIpRanges", "loginHours", "userLicense", "custom")
_RULE_KEYS = (
    "fullName",
    "label",
    "accessLevel",
    "sharedTo",
    "booleanFilter",
    "description",
    "criteriaItems",
)


def project_security(record: dict[str, Any]) -> dict[str, Any]:
    """Keep the SecuritySettings tree. ipRanges is always a list."""
    item = dict(record)
    network = item.get("networkAccess")
    if isinstance(network, dict):
        ranges = network.get("ipRanges")
        if isinstance(ranges, dict):
            network = dict(network)
            network["ipRanges"] = [ranges]
            item["networkAccess"] = network
    return item


def project_profile(record: dict[str, Any]) -> dict[str, Any]:
    """Profiles are large. Keep login restrictions and the license only."""
    kept: dict[str, Any] = {}
    for key in _PROFILE_KEYS:
        if key in record:
            kept[key] = record[key]
    ranges = kept.get("loginIpRanges")
    if isinstance(ranges, dict):
        kept["loginIpRanges"] = [ranges]
    elif ranges is None:
        kept["loginIpRanges"] = []
    return kept


def project_sharing_rules(record: dict[str, Any]) -> dict[str, Any]:
    """Keep criteria, owner, and guest rules with sharedTo and accessLevel."""
    return {
        "fullName": record.get("fullName"),
        "sharingCriteriaRules": [_project_rule(rule) for rule in _as_dicts(record.get("sharingCriteriaRules"))],
        "sharingOwnerRules": [_project_rule(rule) for rule in _as_dicts(record.get("sharingOwnerRules"))],
        "sharingGuestRules": [_project_rule(rule) for rule in _as_dicts(record.get("sharingGuestRules"))],
    }


def project_connected_app(record: dict[str, Any]) -> dict[str, Any]:
    """Keep OAuth policy fields. consumerSecret is never stored."""
    cleaned = _strip_consumer_secret(record)
    oauth = cleaned.get("oauthConfig") if isinstance(cleaned.get("oauthConfig"), dict) else {}
    policy = cleaned.get("oauthPolicy") if isinstance(cleaned.get("oauthPolicy"), dict) else {}
    scopes = oauth.get("scopes")
    if isinstance(scopes, str):
        scope_list: list[Any] = [scopes]
    elif isinstance(scopes, list):
        scope_list = scopes
    else:
        scope_list = []
    return {
        "fullName": cleaned.get("fullName"),
        "oauthConfig": {
            "scopes": scope_list,
            "isAdminApproved": oauth.get("isAdminApproved"),
            "callbackUrl": oauth.get("callbackUrl"),
            "isSecretRequiredForRefreshToken": oauth.get("isSecretRequiredForRefreshToken"),
            "isPkceRequired": oauth.get("isPkceRequired"),
        },
        "oauthPolicy": {
            "ipRelaxation": policy.get("ipRelaxation"),
            "refreshTokenPolicy": policy.get("refreshTokenPolicy"),
        },
    }


def project_cors(record: dict[str, Any]) -> dict[str, Any]:
    """Keep the CORS full name and URL pattern."""
    return {"fullName": record.get("fullName"), "urlPattern": record.get("urlPattern")}


def project_saml(record: dict[str, Any]) -> dict[str, Any]:
    """Drop certificate and private-key bodies. Short cert identifiers are kept."""
    walked = _drop_cert_bodies(record)
    return walked if isinstance(walked, dict) else {"fullName": record.get("fullName")}


class MetadataDataset:
    """listMetadata + readMetadata, or a fixed fullName when one is known."""

    source = "metadata"
    sobject = None

    def __init__(
        self,
        name: str,
        metadata_type: str,
        requires_permission: str,
        *,
        full_names: tuple[str, ...] | None = None,
        project: Project | None = None,
    ) -> None:
        self.name = name
        self.metadata_type = metadata_type
        self.requires_permission = requires_permission
        self.full_names = full_names
        self.project = project
        self.depends_on: tuple[str, ...] = ()

    def collect(self, client: SalesforceClient, ctx: Any) -> Any:
        """Read this dataset. A failure is stored on the snapshot and is not raised."""
        try:
            names = list(self.full_names) if self.full_names else _listed_names(client, self.metadata_type)
        except SalesforceApiError as exc:
            return from_api_error("metadata", exc)
        return _collect_named(client, ctx, self.metadata_type, names, self.project, skipped=[])


class ConnectedAppsMetadataDataset(MetadataDataset):
    """ConnectedApp metadata. Managed-package names are not read.

    Their OAuth policy is not available from readMetadata. The ConnectedApplication
    SOQL dataset still carries the fields that object exposes. A chunk that fails
    is retried one full name at a time by the client. Names that still fail are
    ``fullName:ERROR_CODE`` on ``failed_names``. The dataset is ``ok`` when at
    least one name was read.
    """

    def collect(self, client: SalesforceClient, ctx: Any) -> Any:
        """List ConnectedApp, skip managed packages, then read the rest."""
        try:
            listed = client.metadata_list([{"type": self.metadata_type}])
        except SalesforceApiError as exc:
            return from_api_error("metadata", exc)
        names: list[str] = []
        skipped: list[str] = []
        for item in listed:
            full_name = item.get("fullName")
            if not isinstance(full_name, str) or not full_name:
                continue
            if _managed_package(item):
                skipped.append(full_name)
                continue
            names.append(full_name)
        return _collect_named(client, ctx, self.metadata_type, names, self.project, skipped=skipped)


class ExternalClientAppsDataset:
    """External Client App header, OAuth settings, and policies, merged per app.

    Consumer keys, consumer secrets, certificates, and org-scoped links are
    dropped before the record is stored. A type the org does not expose is
    skipped. A read that fails is recorded on ``failed_names`` and does not
    discard apps that were read.
    """

    name = "external_client_apps"
    source = "metadata"
    sobject = None
    metadata_type = "ExternalClientApplication"
    requires_permission = "View Setup and Configuration"
    depends_on: tuple[str, ...] = ()

    def collect(self, client: SalesforceClient, ctx: Any) -> Any:
        """Read the five External Client App metadata types and merge them."""
        merged: dict[str, dict[str, Any]] = {}
        bare: list[str] = []
        coded: list[str] = []
        absent = 0
        last_error: SalesforceApiError | None = None
        for metadata_type in _ECA_TYPES:
            try:
                listed = client.metadata_list([{"type": metadata_type}])
            except SalesforceApiError as exc:
                if exc.error_code in _TYPE_ABSENT or exc.status in {403, 404}:
                    absent += 1
                    continue
                last_error = exc
                bare.append(metadata_type)
                coded.append(f"{metadata_type}:{exc.error_code or 'UNKNOWN'}")
                continue
            names = _names_from_list(listed)
            if not names:
                continue
            try:
                detailed = client.metadata_read_detailed(metadata_type, names)
            except SalesforceApiError as exc:
                last_error = exc
                bare.extend(names)
                coded.extend(f"{name}:{exc.error_code or 'UNKNOWN'}" for name in names)
                continue
            if detailed.error is not None:
                last_error = detailed.error
            bare.extend(detailed.failed_names)
            coded.extend(_coded_failures(detailed))
            for item in detailed.records:
                if isinstance(item, dict):
                    _merge_eca(merged, metadata_type, _strip_named(item, _ECA_SECRET_KEYS))
        if absent == len(_ECA_TYPES) and not merged and not coded:
            return unavailable("metadata", "External Client Apps are not enabled in this org")
        records = [_public_eca(item) for item in merged.values()]
        records = [item for item in records if item.get("fullName")]
        if not records and coded:
            mapped = from_api_error(
                "metadata",
                last_error or SalesforceApiError(500, "UNKNOWN", "external client app metadata failed"),
            )
            shown = ", ".join(coded[:20])
            if mapped.reason:
                mapped.reason = f"{mapped.reason}; failed names: {shown}"[:500]
            mapped.failures = bare
            mapped.failed_names = coded
            return mapped
        reason = None
        if coded:
            reason = ("readMetadata failed for " + ", ".join(coded[:20]))[:500]
        return make_dataset(
            status="ok",
            source="metadata",
            records=records[: ctx.max_records],
            query=None,
            truncated=len(records) > ctx.max_records,
            reason=reason,
            failures=bare,
            failed_names=coded,
        )


def metadata_datasets() -> list[Any]:
    """Metadata datasets from plan section 5."""
    return [
        MetadataDataset(
            "security_settings",
            "SecuritySettings",
            "View Setup and Configuration",
            full_names=("Security",),
            project=project_security,
        ),
        MetadataDataset(
            "profiles_metadata",
            "Profile",
            "View Setup and Configuration",
            project=project_profile,
        ),
        MetadataDataset(
            "sharing_rules",
            "SharingRules",
            "View Setup and Configuration",
            project=project_sharing_rules,
        ),
        ConnectedAppsMetadataDataset(
            "connected_apps_metadata",
            "ConnectedApp",
            "View Setup and Configuration",
            project=project_connected_app,
        ),
        ExternalClientAppsDataset(),
        MetadataDataset(
            "cors_origins",
            "CorsWhitelistOrigin",
            "View Setup and Configuration",
            project=project_cors,
        ),
        MetadataDataset(
            "saml_sso",
            "SamlSsoConfig",
            "View Setup and Configuration",
            project=project_saml,
        ),
    ]


def _listed_names(client: SalesforceClient, metadata_type: str) -> list[str]:
    return _names_from_list(client.metadata_list([{"type": metadata_type}]))


def _names_from_list(listed: list[dict[str, Any]]) -> list[str]:
    names: list[str] = []
    for item in listed:
        full_name = item.get("fullName")
        if isinstance(full_name, str) and full_name:
            names.append(full_name)
    return names


def _managed_package(item: dict[str, Any]) -> bool:
    """True when readMetadata will not return this component's OAuth policy."""
    full_name = str(item.get("fullName") or "")
    if _NAMESPACE_PREFIX.match(full_name):
        return True
    state = str(item.get("manageableState") or "").replace(" ", "").lower()
    return state in _INSTALLED_STATES


def _collect_named(
    client: SalesforceClient,
    ctx: Any,
    metadata_type: str,
    names: list[str],
    project: Project | None,
    *,
    skipped: list[str],
) -> Any:
    """readMetadata for ``names``. Status is ok when at least one record comes back."""
    if not names:
        reason = _skipped_reason(skipped)
        return make_dataset(status="ok", source="metadata", records=[], query=None, reason=reason)
    try:
        detailed = client.metadata_read_detailed(metadata_type, names)
    except SalesforceApiError as exc:
        return from_api_error("metadata", exc)
    coded = _coded_failures(detailed)
    if detailed.error is not None and not detailed.records:
        shown = ", ".join(coded[:20])
        mapped = from_api_error("metadata", detailed.error)
        if shown and mapped.reason:
            mapped.reason = f"{mapped.reason}; failed names: {shown}"[:500]
        mapped.failures = list(detailed.failed_names)
        mapped.failed_names = coded
        return mapped
    records: list[dict[str, Any]] = []
    for item in detailed.records:
        projected = project(item) if project else item
        if projected:
            records.append(projected)
    reason_parts: list[str] = []
    skipped_text = _skipped_reason(skipped)
    if skipped_text:
        reason_parts.append(skipped_text)
    if coded:
        reason_parts.append("readMetadata failed for " + ", ".join(coded[:20]))
    reason = "; ".join(reason_parts)[:500] if reason_parts else None
    return make_dataset(
        status="ok",
        source="metadata",
        records=records[: ctx.max_records],
        query=None,
        truncated=len(records) > ctx.max_records,
        reason=reason,
        failures=list(detailed.failed_names),
        failed_names=coded,
    )


def _coded_failures(detailed: MetadataReadResult) -> list[str]:
    fallback = detailed.error.error_code if detailed.error is not None and detailed.error.error_code else "UNKNOWN"
    coded: list[str] = []
    for name in detailed.failed_names:
        code = detailed.failure_codes.get(name) or fallback
        coded.append(f"{name}:{code}")
    return coded


def _skipped_reason(skipped: list[str]) -> str | None:
    if not skipped:
        return None
    shown = ", ".join(skipped[:20])
    return f"skipped managed package names: {shown}"


def _strip_named(value: Any, blocked: frozenset[str]) -> Any:
    if isinstance(value, dict):
        return {key: _strip_named(item, blocked) for key, item in value.items() if key.lower() not in blocked}
    if isinstance(value, list):
        return [_strip_named(item, blocked) for item in value]
    return value


def _merge_eca(merged: dict[str, dict[str, Any]], metadata_type: str, record: dict[str, Any]) -> None:
    if metadata_type == "ExternalClientApplication":
        key = str(record.get("fullName") or "")
    else:
        key = str(record.get("externalClientApplication") or "")
    if not key:
        return
    slot = merged.setdefault(key, {"fullName": key})
    if metadata_type == "ExternalClientApplication":
        slot["fullName"] = key
        for field in ("label", "distributionState"):
            if field in record:
                slot[field] = record[field]
        return
    if metadata_type == "ExtlClntAppOauthSettings":
        if "commaSeparatedOauthScopes" in record:
            slot["commaSeparatedOauthScopes"] = record["commaSeparatedOauthScopes"]
        if "label" in record and "label" not in slot:
            slot["label"] = record["label"]
        return
    if metadata_type == "ExtlClntAppGlobalOauthSettings":
        for field in (
            "callbackUrl",
            "isPkceRequired",
            "isSecretRequiredForRefreshToken",
            "isConsumerSecretOptional",
        ):
            if field in record:
                slot[field] = record[field]
        return
    if metadata_type == "ExtlClntAppOauthConfigurablePolicies":
        for field in (
            "permittedUsersPolicyType",
            "refreshTokenPolicyType",
            "refreshTokenValidityPeriod",
            "refreshTokenValidityUnit",
            "ipRelaxationPolicyType",
        ):
            if field in record:
                slot[field] = record[field]
        return
    if metadata_type == "ExtlClntAppConfigurablePolicies":
        for field in ("isEnabled", "isOauthPluginEnabled"):
            if field in record:
                slot[field] = record[field]


def _public_eca(raw: dict[str, Any]) -> dict[str, Any]:
    """Shape one merged external client app. Secrets are already stripped."""
    kept: dict[str, Any] = {}
    for key in (
        "fullName",
        "label",
        "distributionState",
        "callbackUrl",
        "isPkceRequired",
        "isSecretRequiredForRefreshToken",
        "isConsumerSecretOptional",
        "permittedUsersPolicyType",
        "refreshTokenPolicyType",
        "refreshTokenValidityPeriod",
        "refreshTokenValidityUnit",
        "ipRelaxationPolicyType",
        "isOauthPluginEnabled",
        "isEnabled",
    ):
        if key in raw:
            kept[key] = raw[key]
    if "commaSeparatedOauthScopes" in raw:
        kept["scopes"] = _scope_list(raw.get("commaSeparatedOauthScopes"))
    return kept


def _scope_list(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    if isinstance(value, str):
        return [part.strip() for part in value.split(",") if part.strip()]
    return []


def _as_dicts(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    return []


def _project_rule(rule: dict[str, Any]) -> dict[str, Any]:
    return {key: rule[key] for key in _RULE_KEYS if key in rule}


def _strip_consumer_secret(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _strip_consumer_secret(item) for key, item in value.items() if key.lower() != "consumersecret"}
    if isinstance(value, list):
        return [_strip_consumer_secret(item) for item in value]
    return value


def _drop_cert_bodies(value: Any) -> Any:
    if isinstance(value, dict):
        kept: dict[str, Any] = {}
        for key, item in value.items():
            if _CERT_KEY.search(key) and isinstance(item, str) and (len(item) > 80 or "BEGIN" in item):
                continue
            kept[key] = _drop_cert_bodies(item)
        return kept
    if isinstance(value, list):
        return [_drop_cert_bodies(item) for item in value]
    return value
