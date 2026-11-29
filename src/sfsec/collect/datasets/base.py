"""Dataset result helpers and the shared SOQL collector."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any

from sfsec.client.http import SalesforceClient
from sfsec.collect.soql import plan_soql, project_records
from sfsec.errors import DailyApiLimitExceeded, SalesforceApiError
from sfsec.snapshot import DatasetSnapshot

RecordTransform = Callable[[list[dict[str, Any]]], list[dict[str, Any]]]

SOURCE_DATASETS = frozenset(
    {
        "apex_classes",
        "apex_triggers",
        "visualforce_pages",
        "visualforce_components",
        "aura_sources",
        "lwc_sources",
    }
)

UNAVAILABLE_CODES = frozenset(
    {
        "INVALID_FIELD",
        "INVALID_TYPE",
        "NOT_FOUND",
        "INVALID_QUERY_FILTER_OPERATOR",
        "INSUFFICIENT_ACCESS",
        "INSUFFICIENT_ACCESS_OR_READONLY",
        "API_DISABLED_FOR_ORG",
        "API_CURRENTLY_DISABLED",
        "FUNCTIONALITY_NOT_ENABLED",
        "EXTERNAL_OBJECT_EXCEPTION",
    }
)


def make_dataset(
    *,
    status: str,
    source: str,
    records: list[dict[str, Any]] | None = None,
    reason: str | None = None,
    query: str | None = None,
    missing_fields: list[str] | None = None,
    truncated: bool = False,
    failures: list[str] | None = None,
    failed_names: list[str] | None = None,
) -> DatasetSnapshot:
    """Build a dataset snapshot. status is validated by the pydantic model later."""
    return DatasetSnapshot(
        status=status,  # type: ignore[arg-type]
        reason=reason,
        source=source,  # type: ignore[arg-type]
        query=query,
        missing_fields=list(missing_fields or []),
        truncated=truncated,
        records=list(records or []),
        failures=list(failures or []),
        failed_names=list(failed_names or []),
    )


def unavailable(source: str, reason: str, *, query: str | None = None) -> DatasetSnapshot:
    """A dataset the org or the user cannot provide."""
    return make_dataset(status="unavailable", source=source, reason=reason[:500], query=query)


def errored(source: str, reason: str, *, query: str | None = None) -> DatasetSnapshot:
    """A dataset that failed for a reason other than the daily API limit."""
    return make_dataset(status="error", source=source, reason=reason[:500], query=query)


def api_limit(source: str) -> DatasetSnapshot:
    """A dataset skipped because the daily API limit was hit."""
    return make_dataset(status="error", source=source, reason="api_limit")


def skipped_source(source: str) -> DatasetSnapshot:
    """A source dataset skipped because --no-source was set."""
    return make_dataset(
        status="skipped",
        source=source,
        reason="source collection disabled (--no-source)",
    )


def from_api_error(source: str, exc: SalesforceApiError, *, query: str | None = None) -> DatasetSnapshot:
    """Map an API error onto unavailable, error, or api_limit. The scan keeps going."""
    if isinstance(exc, DailyApiLimitExceeded):
        return api_limit(source)
    if exc.error_code == "REQUEST_LIMIT_EXCEEDED":
        return errored(source, f"{exc.error_code}: {exc.message}", query=query)
    reason = f"{exc.error_code}: {exc.message}"
    if exc.error_code in UNAVAILABLE_CODES or exc.status in {403, 404}:
        return unavailable(source, reason, query=query)
    return errored(source, reason, query=query)


@dataclass
class SoqlDataset:
    """Declarative REST or tooling query. describe decides which fields are selected."""

    name: str
    source: str
    sobject: str
    requires_permission: str
    desired_fields: tuple[str, ...]
    required_fields: tuple[str, ...] = ()
    relationship_fields: tuple[str, ...] = ()
    where: str | None = None
    where_fields: tuple[str, ...] = ()
    where_fn: Callable[[Any], str | None] | None = None
    order_by: str | None = None
    depends_on: tuple[str, ...] = ()
    metadata_type: str | None = None
    include_permission_fields: bool = False
    field_check: Callable[[set[str]], str | None] | None = None
    transform: RecordTransform | None = None

    def collect(self, client: SalesforceClient, ctx: Any) -> DatasetSnapshot:
        """Read this dataset. A failure is stored on the snapshot and is not raised."""
        describe, describe_reason = client.describe_with_reason(self.sobject, tooling=self.source == "tooling")
        field_reason = None
        if describe is not None and self.field_check is not None:
            names = {
                field["name"]
                for field in describe.get("fields") or []
                if isinstance(field, dict) and isinstance(field.get("name"), str)
            }
            field_reason = self.field_check(names)
        where = self.where_fn(ctx) if self.where_fn is not None else self.where
        plan = plan_soql(
            sobject=self.sobject,
            describe=describe,
            describe_reason=describe_reason,
            desired_fields=self.desired_fields,
            required_fields=self.required_fields,
            relationship_fields=self.relationship_fields,
            where=where,
            where_fields=self.where_fields,
            order_by=self.order_by,
            include_permission_fields=self.include_permission_fields,
            field_check_reason=field_reason,
        )
        if plan.unavailable_reason:
            return unavailable(self.source, plan.unavailable_reason)
        try:
            result = client.execute_query(plan.soql, tooling=self.source == "tooling", cap=ctx.max_records)
        except SalesforceApiError as exc:
            if exc.error_code == "INVALID_FIELD" and self.relationship_fields:
                retried = self._retry_without_relationships(client, ctx, describe, describe_reason)
                if retried is not None:
                    return retried
            if _order_by_rejected(exc) and " ORDER BY " in plan.soql:
                retried = self._retry_without_order(client, ctx, plan)
                if retried is not None:
                    return retried
            return from_api_error(self.source, exc, query=plan.soql)
        records = project_records(result.records, plan.selected)
        if self.transform is not None:
            records = self.transform(records)
        return make_dataset(
            status="ok",
            source=self.source,
            records=records,
            query=plan.soql,
            missing_fields=plan.missing_fields,
            truncated=result.truncated,
        )

    def _retry_without_relationships(
        self,
        client: SalesforceClient,
        ctx: Any,
        describe: dict[str, Any] | None,
        describe_reason: str | None,
    ) -> DatasetSnapshot | None:
        plan = plan_soql(
            sobject=self.sobject,
            describe=describe,
            describe_reason=describe_reason,
            desired_fields=self.desired_fields,
            required_fields=self.required_fields,
            relationship_fields=(),
            where=self.where_fn(ctx) if self.where_fn is not None else self.where,
            where_fields=self.where_fields,
            order_by=self.order_by,
            include_permission_fields=self.include_permission_fields,
        )
        if plan.unavailable_reason:
            return None
        try:
            result = client.execute_query(plan.soql, tooling=self.source == "tooling", cap=ctx.max_records)
        except SalesforceApiError:
            return None
        missing = _unique_list([*plan.missing_fields, *self.relationship_fields])
        records = project_records(result.records, plan.selected)
        if self.transform is not None:
            records = self.transform(records)
        return make_dataset(
            status="ok",
            source=self.source,
            records=records,
            query=plan.soql,
            missing_fields=missing,
            truncated=result.truncated,
        )

    def _retry_without_order(
        self,
        client: SalesforceClient,
        ctx: Any,
        plan: Any,
    ) -> DatasetSnapshot | None:
        """Some tooling objects describe Id as sortable and then reject ORDER BY Id."""
        soql = plan.soql.split(" ORDER BY ", 1)[0]
        try:
            result = client.execute_query(soql, tooling=self.source == "tooling", cap=ctx.max_records)
        except SalesforceApiError:
            return None
        records = project_records(result.records, plan.selected)
        if self.transform is not None:
            records = self.transform(records)
        return make_dataset(
            status="ok",
            source=self.source,
            records=records,
            query=soql,
            missing_fields=plan.missing_fields,
            truncated=result.truncated,
        )


def _order_by_rejected(exc: SalesforceApiError) -> bool:
    return exc.error_code == "MALFORMED_QUERY" and "order by" in exc.message.lower()


def _unique_list(values: Sequence[str]) -> list[str]:
    return sorted(set(values))
