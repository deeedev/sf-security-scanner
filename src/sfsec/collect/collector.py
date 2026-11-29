"""Collect every dataset into a schema v1 snapshot.

Organization runs first so code queries can include the org namespace. Later waves
run in a thread pool. A dependency that is not ok makes the dependent dataset
unavailable without calling the API. A daily API limit marks everything not yet
finished as error/api_limit.
"""

from __future__ import annotations

from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
from threading import Event
from typing import Any

from sfsec.auth import Credentials
from sfsec.client.http import SalesforceClient
from sfsec.client.limits import assert_api_budget
from sfsec.collect.datasets import load_datasets
from sfsec.collect.datasets.base import (
    SOURCE_DATASETS,
    api_limit,
    errored,
    from_api_error,
    skipped_source,
    unavailable,
)
from sfsec.collect.mask_source import mask_source_secrets
from sfsec.collect.redact import redact_datasets
from sfsec.collect.registry import Dataset, all_datasets
from sfsec.errors import DailyApiLimitExceeded, SalesforceApiError
from sfsec.logging import get_logger
from sfsec.scrub import scrub_text
from sfsec.snapshot import (
    DatasetSnapshot,
    OrgInfo,
    ScanningUserInfo,
    Snapshot,
    SnapshotMeta,
    SnapshotOptions,
)
from sfsec.timeutil import format_z
from sfsec.version import __version__

logger = get_logger("sfsec.collect")


@dataclass
class CollectContext:
    """Per-run collection state. Rules never see this object."""

    max_records: int
    include_source: bool
    redact_pii: bool
    user_id: str | None
    username: str | None
    concurrency: int = 4
    deep: bool = False
    org_namespace: str | None = None
    org_id: str | None = None
    limit_exhausted: Event = field(default_factory=Event)
    results: dict[str, DatasetSnapshot] = field(default_factory=dict)


def collect_snapshot(
    client: SalesforceClient,
    credentials: Credentials,
    *,
    max_records: int = 50_000,
    include_source: bool = True,
    redact_pii: bool = False,
    concurrency: int = 4,
    force: bool = False,
    collected_at: datetime | None = None,
    deep: bool = False,
) -> Snapshot:
    """Read the org and return a snapshot. Does not write the file."""
    load_datasets()
    if max_records < 1:
        raise ValueError("max_records must be at least 1")
    limits = client.limits()
    assert_api_budget(limits, force=force)
    ctx = CollectContext(
        max_records=max_records,
        include_source=include_source,
        redact_pii=redact_pii,
        user_id=credentials.user_id,
        username=credentials.username,
        concurrency=max(1, concurrency),
        deep=deep,
    )
    datasets = all_datasets()
    by_name = {dataset.name: dataset for dataset in datasets}
    organization = by_name["organization"]
    org_result = _safe_collect(organization, client, ctx)
    ctx.results["organization"] = org_result
    _absorb_org(ctx, org_result)
    rest = [dataset for dataset in datasets if dataset.name != "organization"]
    for wave in dependency_waves(rest):
        _run_wave(wave, client, ctx)
    mask_source_secrets(ctx.results)
    if redact_pii:
        redact_datasets(ctx.results, ctx.org_id)
    ordered = {dataset.name: ctx.results[dataset.name] for dataset in datasets}
    return Snapshot(
        schema_version=1,
        meta=_meta(client, ctx, ordered, collected_at),
        datasets=ordered,
    )


def dependency_waves(datasets: Sequence[Dataset]) -> list[list[Dataset]]:
    """Group datasets so a dataset never starts before its dependencies finish."""
    pending = {dataset.name: dataset for dataset in datasets}
    emitted: set[str] = set()
    order = [dataset.name for dataset in datasets]
    waves: list[list[Dataset]] = []
    while pending:
        ready = [
            name
            for name in order
            if name in pending and all(dep in emitted or dep not in pending for dep in pending[name].depends_on)
        ]
        if not ready:
            raise RuntimeError("dataset dependency cycle: " + ", ".join(sorted(pending)))
        waves.append([pending[name] for name in ready])
        for name in ready:
            emitted.add(name)
            del pending[name]
    return waves


def _run_wave(wave: list[Dataset], client: SalesforceClient, ctx: CollectContext) -> None:
    if not wave:
        return
    workers = min(ctx.concurrency, len(wave))
    if workers == 1:
        for dataset in wave:
            ctx.results[dataset.name] = _safe_collect(dataset, client, ctx)
        return
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_safe_collect, dataset, client, ctx): dataset for dataset in wave}
        for future in as_completed(futures):
            dataset = futures[future]
            ctx.results[dataset.name] = future.result()


def _safe_collect(dataset: Dataset, client: SalesforceClient, ctx: CollectContext) -> DatasetSnapshot:
    source = dataset.source
    if client.daily_limit_exhausted or ctx.limit_exhausted.is_set():
        ctx.limit_exhausted.set()
        return api_limit(source)
    blocked = _blocked_reason(dataset, ctx.results)
    if blocked == "api_limit":
        ctx.limit_exhausted.set()
        return api_limit(source)
    if blocked:
        return unavailable(source, blocked)
    if not ctx.include_source and dataset.name in SOURCE_DATASETS:
        return skipped_source(source)
    try:
        result = dataset.collect(client, ctx)
    except DailyApiLimitExceeded:
        ctx.limit_exhausted.set()
        return api_limit(source)
    except SalesforceApiError as exc:
        result = from_api_error(source, exc)
    except Exception as exc:
        logger.debug("dataset %s failed", dataset.name, exc_info=True)
        result = errored(source, f"{type(exc).__name__}: {scrub_text(str(exc))}")
    if result.reason == "api_limit":
        ctx.limit_exhausted.set()
    return result


def _blocked_reason(dataset: Dataset, results: dict[str, DatasetSnapshot]) -> str | None:
    for dependency in dataset.depends_on:
        previous = results.get(dependency)
        if previous is None:
            return f"dependency {dependency} did not run"
        if previous.reason == "api_limit":
            return "api_limit"
        if previous.status != "ok":
            why = previous.reason or previous.status
            return f"dependency {dependency} is {previous.status}: {why}"
    return None


def _absorb_org(ctx: CollectContext, dataset: DatasetSnapshot) -> None:
    if dataset.status != "ok" or not dataset.records:
        return
    record = dataset.records[0]
    namespace = record.get("NamespacePrefix")
    ctx.org_namespace = namespace if isinstance(namespace, str) and namespace else None
    org_id = record.get("Id")
    ctx.org_id = org_id if isinstance(org_id, str) else None


def _meta(
    client: SalesforceClient,
    ctx: CollectContext,
    datasets: dict[str, DatasetSnapshot],
    collected_at: datetime | None,
) -> SnapshotMeta:
    return SnapshotMeta(
        tool_version=__version__,
        api_version=client.api_version,
        collected_at=format_z(collected_at),
        org=_org_info(datasets.get("organization")),
        scanning_user=_scanning_user(datasets.get("scanning_user")),
        api_calls=client.api_calls,
        options=SnapshotOptions(include_source=ctx.include_source, redact_pii=ctx.redact_pii, deep=ctx.deep),
    )


def _org_info(dataset: DatasetSnapshot | None) -> OrgInfo:
    if dataset is None or dataset.status != "ok" or not dataset.records:
        return OrgInfo()
    record = dataset.records[0]
    sandbox = record.get("IsSandbox")
    return OrgInfo(
        id=_text(record.get("Id")),
        name=_text(record.get("Name")),
        edition=_text(record.get("OrganizationType")),
        is_sandbox=sandbox if isinstance(sandbox, bool) else None,
        instance=_text(record.get("InstanceName")),
        namespace=_text(record.get("NamespacePrefix")),
    )


def _scanning_user(dataset: DatasetSnapshot | None) -> ScanningUserInfo:
    if dataset is None or dataset.status != "ok" or not dataset.records:
        return ScanningUserInfo()
    record = dataset.records[0]
    raw_profile = record.get("Profile")
    profile = raw_profile if isinstance(raw_profile, dict) else {}
    return ScanningUserInfo(
        id=_text(record.get("Id")),
        username=_text(record.get("Username")),
        profile=_text(profile.get("Name")),
        has_modify_all_data=bool(record.get("has_modify_all_data")),
        has_view_setup=bool(record.get("has_view_setup")),
        has_manage_mfa_api=bool(record.get("has_manage_mfa_api")),
    )


def _text(value: Any) -> str | None:
    if isinstance(value, str) and value:
        return value
    return None
