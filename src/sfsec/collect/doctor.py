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


def _probe(
    client: SalesforceClient,
    dataset: Dataset,
    metadata_names: set[str] | None,
    metadata_error: str | None,
) -> DatasetProbe:
    if dataset.source == "metadata":
        if metadata_error:
            return DatasetProbe(dataset.name, "unavailable", metadata_error, dataset.requires_permission)
        names = metadata_names or set()
        if dataset.metadata_type in names:
            return DatasetProbe(dataset.name, "available", None, dataset.requires_permission)
        return DatasetProbe(
            dataset.name,
            "unavailable",
            f"{dataset.metadata_type} is not in describeMetadata",
            dataset.requires_permission,
        )
    if not dataset.sobject:
        return DatasetProbe(dataset.name, "unavailable", "no sobject to describe", dataset.requires_permission)
    body, reason = client.describe_with_reason(dataset.sobject, tooling=dataset.source == "tooling")
    if body is None:
        return DatasetProbe(
            dataset.name,
            "unavailable",
            reason or f"{dataset.sobject} is not available",
            dataset.requires_permission,
        )
    return DatasetProbe(dataset.name, "available", None, dataset.requires_permission)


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
