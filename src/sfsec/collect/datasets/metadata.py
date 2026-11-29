"""Metadata API datasets. Records are projected down to the fields rules need."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from sfsec.client.http import SalesforceClient
from sfsec.collect.datasets.base import from_api_error, make_dataset
from sfsec.errors import SalesforceApiError

Project = Callable[[dict[str, Any]], dict[str, Any]]
_CERT_KEY = re.compile(r"cert|privatekey|certificate", re.IGNORECASE)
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
            if not names:
                return make_dataset(status="ok", source="metadata", records=[], query=None)
            detailed = client.metadata_read_detailed(self.metadata_type, names)
        except SalesforceApiError as exc:
            return from_api_error("metadata", exc)
        if detailed.error is not None and not detailed.records:
            failed = ", ".join(detailed.failed_names[:20])
            mapped = from_api_error("metadata", detailed.error)
            if failed and mapped.reason:
                mapped.reason = f"{mapped.reason}; failed names: {failed}"[:500]
            mapped.failures = list(detailed.failed_names)
            return mapped
        records: list[dict[str, Any]] = []
        for item in detailed.records:
            projected = self.project(item) if self.project else item
            if projected:
                records.append(projected)
        truncated = len(records) > ctx.max_records
        reason = None
        if detailed.failed_names:
            shown = ", ".join(detailed.failed_names[:20])
            reason = f"readMetadata failed for {shown}"
        return make_dataset(
            status="ok",
            source="metadata",
            records=records[: ctx.max_records],
            query=None,
            truncated=truncated,
            reason=reason,
            failures=detailed.failed_names,
        )


def metadata_datasets() -> list[MetadataDataset]:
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
        MetadataDataset(
            "connected_apps_metadata",
            "ConnectedApp",
            "View Setup and Configuration",
            project=project_connected_app,
        ),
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
    listed = client.metadata_list([{"type": metadata_type}])
    names: list[str] = []
    for item in listed:
        full_name = item.get("fullName")
        if isinstance(full_name, str) and full_name:
            names.append(full_name)
    return names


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
