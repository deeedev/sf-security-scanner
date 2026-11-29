"""Doctor: connectivity, limits, scanning-user capabilities, describe-only availability."""

from __future__ import annotations

from dataclasses import dataclass

from sfsec.auth import Credentials
from sfsec.client.http import SalesforceClient
from sfsec.client.limits import daily_remaining
from sfsec.client.metadata_soap import metadata_type_names
from sfsec.collect.collector import CollectContext
from sfsec.collect.datasets import load_datasets
from sfsec.collect.datasets.special import ScanningUserDataset
from sfsec.collect.registry import Dataset, all_datasets
from sfsec.errors import SalesforceApiError


@dataclass
class DatasetProbe:
    """One dataset's describe result. No rows are queried here."""

    name: str
    status: str
    detail: str | None
    requires_permission: str


@dataclass
class DoctorReport:
    """Text-friendly doctor result. Exit status is decided by the CLI."""

    instance_url: str
    api_version: str
    username: str | None
    daily_remaining: int | None
    daily_max: int | None
    scanning_user: dict[str, object]
    probes: list[DatasetProbe]

    def render(self) -> str:
        """Plain-text doctor report."""
        lines = [
            f"Connected: {self.instance_url}",
            f"API version: {self.api_version}",
            f"Scanning user: {self.username or '(unknown)'}",
            _limits_line(self.daily_remaining, self.daily_max),
            (
                "Capabilities: "
                f"Modify All Data={_yes(self.scanning_user.get('has_modify_all_data'))} "
                f"View Setup={_yes(self.scanning_user.get('has_view_setup'))} "
                f"Manage MFA in API={_yes(self.scanning_user.get('has_manage_mfa_api'))}"
            ),
            "Datasets (describe only):",
        ]
        for probe in self.probes:
            if probe.status == "available":
                lines.append(f"  {probe.name}: available ({probe.requires_permission})")
            else:
                detail = probe.detail or probe.status
                lines.append(f"  {probe.name}: {probe.status}: {detail} (needs {probe.requires_permission})")
        return "\n".join(lines) + "\n"


def run_doctor(client: SalesforceClient, credentials: Credentials) -> DoctorReport:
    """Check the connection. Per-dataset work is describe only, plus one user query."""
    load_datasets()
    limits = client.limits()
    block = limits.get("DailyApiRequests")
    maximum = block.get("Max") if isinstance(block, dict) else None
    ctx = CollectContext(
        max_records=20,
        include_source=False,
        redact_pii=False,
        user_id=credentials.user_id,
        username=credentials.username,
        concurrency=1,
    )
    user_dataset = ScanningUserDataset().collect(client, ctx)
    flags: dict[str, object] = {}
    if user_dataset.status == "ok" and user_dataset.records:
        record = user_dataset.records[0]
        flags = {
            "id": record.get("Id"),
            "username": record.get("Username"),
            "has_modify_all_data": bool(record.get("has_modify_all_data")),
            "has_view_setup": bool(record.get("has_view_setup")),
            "has_manage_mfa_api": bool(record.get("has_manage_mfa_api")),
        }
    else:
        flags = {"error": user_dataset.reason}
    metadata_names, metadata_error = _metadata_names(client)
    probes: list[DatasetProbe] = []
    for dataset in all_datasets():
        probes.append(_probe(client, dataset, metadata_names, metadata_error))
    return DoctorReport(
        instance_url=credentials.instance_url,
        api_version=client.api_version,
        username=credentials.username or _text(flags.get("username")),
        daily_remaining=daily_remaining(limits),
        daily_max=maximum if isinstance(maximum, int) else None,
        scanning_user=flags,
        probes=probes,
    )


_PERMSET_FIX = (
    "Fix: deploy and assign the SFSEC_Scanner permission set with "
    "`sf project deploy start -d scanner-permset --target-org X` and "
    "`sf org assign permset -n SFSEC_Scanner --target-org X`."
)

# Exact permission or feature, plus the deploy hint, for every dataset doctor can mark unavailable.
_DATASET_FIX = {
    "mfa_methods": (
        "Missing permission Manage Multi-Factor Authentication in API "
        "(object field PermissionsManageTwoFactor, metadata name ManageTwoFactor). "
        "TwoFactorApi is Multi-Factor Authentication for API Logins and does not reveal TwoFactorMethodsInfo. "
        + _PERMSET_FIX
    ),
    "encryption_secrets": (
        "Shield Platform Encryption not licensed, or TenantSecret is hidden. "
        "When Shield is licensed the scanning user also needs Manage Encryption Keys (ManageEncryptionKeys). "
        + _PERMSET_FIX
    ),
    "networks": (
        "Experience Cloud is not enabled, so Network is not available. "
        "Fix: enable Digital Experiences, or create the scratch org with features Communities and Sites and "
        "settings.communitiesSettings.enableNetworksEnabled true. " + _PERMSET_FIX
    ),
    "sites": (
        "Salesforce Sites is not enabled, so Site is not available. "
        "Fix: enable Sites, or add the Sites scratch-org feature. " + _PERMSET_FIX
    ),
    "event_log_files": (
        "Event Monitoring is not licensed, so EventLogFile is not available. "
        "The scratch feature EventLogFile is often refused on Developer edition. " + _PERMSET_FIX
    ),
    "transaction_security_policies": (
        "Transaction Security is not licensed, so TransactionSecurityPolicy is not available. " + _PERMSET_FIX
    ),
    "health_check": (
        "Missing permission Modify All Data (ModifyAllData). Salesforce requires it to read Health Check. "
        + _PERMSET_FIX
    ),
    "health_check_risks": (
        "Missing permission Modify All Data (ModifyAllData). Salesforce requires it to read Health Check. "
        + _PERMSET_FIX
    ),
    "external_client_apps": (
        "External Client Apps are not enabled, or ExternalClientApplication is not in describeMetadata. "
        "Opt in to External Client Apps under Setup. " + _PERMSET_FIX
    ),
    "security_settings": (
        "SecuritySettings is often omitted from describeMetadata even when readMetadata returns it. "
        "A scan still reads fullName Security. " + _PERMSET_FIX
    ),
    "users": ("Missing permission View All Users (ViewAllUsers). " + _PERMSET_FIX),
    "login_history": ("Missing permission Manage Users (ManageUsers). " + _PERMSET_FIX),
    "user_logins": ("Missing permission Manage Users (ManageUsers). " + _PERMSET_FIX),
    "apex_classes": ("Missing permission Author Apex (AuthorApex). " + _PERMSET_FIX),
    "apex_triggers": ("Missing permission Author Apex (AuthorApex). " + _PERMSET_FIX),
    "content_distributions": ("Missing permission View All Data (ViewAllData). " + _PERMSET_FIX),
    "public_documents": ("Missing permission View All Data (ViewAllData). " + _PERMSET_FIX),
    "aura_sources": ("Missing permission Customize Application (CustomizeApplication). " + _PERMSET_FIX),
    "lwc_sources": ("Missing permission Customize Application (CustomizeApplication). " + _PERMSET_FIX),
    "visualforce_pages": ("Missing permission Customize Application (CustomizeApplication). " + _PERMSET_FIX),
    "visualforce_components": ("Missing permission Customize Application (CustomizeApplication). " + _PERMSET_FIX),
}


def unavailable_fix(name: str, permission: str, detail: str | None) -> str:
    """The sentence doctor prints for one unavailable dataset."""
    reported = detail or "not available"
    specific = _DATASET_FIX.get(name)
    if specific:
        return f"{reported}. {specific}"
    return f"{reported}. Missing permission: {permission}. {_PERMSET_FIX}"


def _probe(
    client: SalesforceClient,
    dataset: Dataset,
    metadata_names: set[str] | None,
    metadata_error: str | None,
) -> DatasetProbe:
    if dataset.name == "org_limits":
        return DatasetProbe(dataset.name, "available", None, dataset.requires_permission)
    if dataset.source == "metadata":
        if metadata_error:
            return _unavailable(dataset, metadata_error)
        names = metadata_names or set()
        if dataset.metadata_type in names:
            return DatasetProbe(dataset.name, "available", None, dataset.requires_permission)
        return _unavailable(
            dataset,
            f"{dataset.metadata_type} is not in describeMetadata",
        )
    if not dataset.sobject:
        return _unavailable(dataset, "no sobject to describe")
    body, reason = client.describe_with_reason(dataset.sobject, tooling=dataset.source == "tooling")
    if body is None:
        return _unavailable(dataset, reason or f"{dataset.sobject} is not available")
    return DatasetProbe(dataset.name, "available", None, dataset.requires_permission)


def _unavailable(dataset: Dataset, detail: str) -> DatasetProbe:
    return DatasetProbe(
        dataset.name,
        "unavailable",
        unavailable_fix(dataset.name, dataset.requires_permission, detail),
        dataset.requires_permission,
    )


def _metadata_names(client: SalesforceClient) -> tuple[set[str] | None, str | None]:
    try:
        payload = client.describe_metadata()
    except SalesforceApiError as exc:
        return None, f"{exc.error_code}: {exc.message}"
    return metadata_type_names(payload), None


def _limits_line(remaining: int | None, maximum: int | None) -> str:
    if remaining is None and maximum is None:
        return "Daily API requests: not reported"
    left = remaining if remaining is not None else "?"
    right = maximum if maximum is not None else "?"
    return f"Daily API requests: remaining={left} max={right}"


def _yes(value: object) -> str:
    return "yes" if value is True else "no"


def _text(value: object) -> str | None:
    return value if isinstance(value, str) else None
