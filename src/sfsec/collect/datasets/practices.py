"""Platform-health datasets. Queries are describe-driven or fixed aggregate literals."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from sfsec.analyzers.flow_graph import summarize_flow
from sfsec.client.http import SalesforceClient
from sfsec.collect.datasets.base import SoqlDataset, from_api_error, make_dataset, unavailable
from sfsec.collect.soql import ID_RE, soql_id
from sfsec.errors import SalesforceApiError
from sfsec.snapshot import DatasetSnapshot

_SAFE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
_FLOW_CAP = 25
_WORKFLOW_CAP = 100
_SKEW_CAP = 20
_FIELD_OBJECT_CAP = 40
_ENTITY_LIST_CAP = 5000
_FIELD_OBJECTS = ("Account", "Contact", "Lead", "Case", "Opportunity")
_OBJECT_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")

# Object names and the whole statement are literals. HAVING stays above the published 10,000 line.
_SKEW_QUERIES = (
    (
        "ownership",
        "Account",
        "SELECT OwnerId, COUNT(Id) cnt FROM Account GROUP BY OwnerId HAVING COUNT(Id) > 10000 LIMIT 20",
    ),
    (
        "ownership",
        "Contact",
        "SELECT OwnerId, COUNT(Id) cnt FROM Contact GROUP BY OwnerId HAVING COUNT(Id) > 10000 LIMIT 20",
    ),
    ("ownership", "Lead", "SELECT OwnerId, COUNT(Id) cnt FROM Lead GROUP BY OwnerId HAVING COUNT(Id) > 10000 LIMIT 20"),
    ("ownership", "Case", "SELECT OwnerId, COUNT(Id) cnt FROM Case GROUP BY OwnerId HAVING COUNT(Id) > 10000 LIMIT 20"),
    (
        "ownership",
        "Opportunity",
        "SELECT OwnerId, COUNT(Id) cnt FROM Opportunity GROUP BY OwnerId HAVING COUNT(Id) > 10000 LIMIT 20",
    ),
    (
        "account",
        "Contact",
        "SELECT AccountId, COUNT(Id) cnt FROM Contact GROUP BY AccountId HAVING COUNT(Id) > 10000 LIMIT 20",
    ),
    (
        "account",
        "Opportunity",
        "SELECT AccountId, COUNT(Id) cnt FROM Opportunity GROUP BY AccountId HAVING COUNT(Id) > 10000 LIMIT 20",
    ),
    (
        "account",
        "Case",
        "SELECT AccountId, COUNT(Id) cnt FROM Case GROUP BY AccountId HAVING COUNT(Id) > 10000 LIMIT 20",
    ),
)
_RUN_FIELDS = ("Id", "Status", "StartTime", "EndTime", "MethodsFailed", "MethodsCompleted", "AsyncApexJobId")
_RESULT_FIELDS = (
    "Id",
    "Outcome",
    "MethodName",
    "Message",
    "ApexClassId",
    "ApexTestRunResultId",
    "AsyncApexJobId",
)
_JOB_FIELDS = (
    "Id",
    "Status",
    "JobType",
    "NumberOfErrors",
    "ApexClassId",
    "CreatedDate",
    "CompletedDate",
    "ExtendedStatus",
)


def practices_datasets() -> list[Any]:
    """Collectors registered after the security catalogue."""
    return [
        OrgLimitsDataset(),
        SoqlDataset(
            name="apex_org_wide_coverage",
            source="tooling",
            sobject="ApexOrgWideCoverage",
            requires_permission="View Setup and Configuration",
            desired_fields=("Id", "PercentCovered"),
            required_fields=("PercentCovered",),
        ),
        SoqlDataset(
            name="apex_code_coverage",
            source="tooling",
            sobject="ApexCodeCoverageAggregate",
            requires_permission="View Setup and Configuration",
            desired_fields=("ApexClassOrTriggerId", "NumLinesCovered", "NumLinesUncovered"),
            required_fields=("ApexClassOrTriggerId", "NumLinesCovered", "NumLinesUncovered"),
        ),
        ApexTestResultDataset(),
        SoqlDataset(
            name="flows",
            source="tooling",
            sobject="Flow",
            requires_permission="View Setup and Configuration",
            desired_fields=(
                "Id",
                "MasterLabel",
                "DefinitionId",
                "Status",
                "ProcessType",
                "ApiVersion",
                "ManageableState",
                "VersionNumber",
                "TriggerOrder",
                "TriggerType",
            ),
            relationship_fields=("TriggerObjectOrEvent.QualifiedApiName",),
            required_fields=("Id",),
            transform=_normalize_flows,
        ),
        FlowMetadataDataset(),
        WorkflowRuleDataset(),
        SoqlDataset(
            name="validation_rules",
            source="tooling",
            sobject="ValidationRule",
            requires_permission="View Setup and Configuration",
            desired_fields=("Id", "ValidationName", "Active"),
            relationship_fields=("EntityDefinition.QualifiedApiName",),
            required_fields=("Id", "Active"),
        ),
        SoqlDataset(
            name="duplicate_rules",
            source="rest",
            sobject="DuplicateRule",
            requires_permission="View Setup and Configuration",
            desired_fields=("Id", "DeveloperName", "MasterLabel", "IsActive", "SobjectType"),
            required_fields=("Id", "IsActive", "SobjectType"),
        ),
        FieldDefinitionDataset(),
        SoqlDataset(
            name="user_roles",
            source="rest",
            sobject="UserRole",
            requires_permission="View Setup and Configuration",
            desired_fields=("Id", "Name", "ParentRoleId", "DeveloperName"),
            required_fields=("Id",),
        ),
        SoqlDataset(
            name="cron_triggers",
            source="rest",
            sobject="CronTrigger",
            requires_permission="View Setup and Configuration",
            desired_fields=("Id", "State", "OwnerId"),
            relationship_fields=("CronJobDetail.Name",),
            required_fields=("Id", "State", "OwnerId"),
        ),
        AsyncApexJobDataset(),
        SoqlDataset(
            name="domains",
            source="rest",
            sobject="Domain",
            requires_permission="View Setup and Configuration",
            desired_fields=("Id", "Domain", "DomainType"),
            required_fields=("Id", "Domain"),
        ),
        DataSkewDataset(),
        SoqlDataset(
            name="permission_set_group_components",
            source="rest",
            sobject="PermissionSetGroupComponent",
            requires_permission="View Setup and Configuration",
            desired_fields=("Id", "PermissionSetGroupId", "PermissionSetId"),
            required_fields=("Id", "PermissionSetId"),
        ),
    ]


@dataclass
class OrgLimitsDataset:
    """GET /limits, stored as Name, Max, and Remaining only."""

    name: str = "org_limits"
    source: str = "rest"
    sobject: str | None = None
    metadata_type: str | None = None
    requires_permission: str = "View Setup and Configuration"
    depends_on: tuple[str, ...] = ()

    def collect(self, client: SalesforceClient, ctx: Any) -> DatasetSnapshot:
        """Read the limits resource. A failure is stored on the snapshot."""
        del ctx
        try:
            payload = client.limits()
        except SalesforceApiError as exc:
            return from_api_error(self.source, exc, query="/limits")
        records: list[dict[str, Any]] = []
        for name in sorted(payload):
            block = payload[name]
            if not isinstance(block, dict):
                continue
            maximum = block.get("Max")
            remaining = block.get("Remaining")
            if isinstance(maximum, bool) or isinstance(remaining, bool):
                continue
            if isinstance(maximum, int) and isinstance(remaining, int):
                records.append({"Name": name, "Max": maximum, "Remaining": remaining})
        return make_dataset(status="ok", source=self.source, records=records, query="/limits")


@dataclass
class ApexTestResultDataset:
    """The latest ApexTestRunResult and the method results that point at it."""

    name: str = "apex_test_results"
    source: str = "tooling"
    sobject: str | None = "ApexTestRunResult"
    metadata_type: str | None = None
    requires_permission: str = "View Setup and Configuration"
    desired_fields: tuple[str, ...] = _RUN_FIELDS
    depends_on: tuple[str, ...] = ()

    def collect(self, client: SalesforceClient, ctx: Any) -> DatasetSnapshot:
        """One run, then its method rows when the link field exists."""
        del ctx
        describe, reason = client.describe_with_reason("ApexTestRunResult", tooling=True)
        if describe is None:
            return unavailable(self.source, reason or "ApexTestRunResult is not available")
        fields = _field_names(describe)
        selected = _pick(fields, _RUN_FIELDS)
        if "Id" not in selected:
            return unavailable(self.source, "required field Id is not available on ApexTestRunResult")
        order = " ORDER BY StartTime DESC" if "StartTime" in selected else ""
        soql = f"SELECT {', '.join(selected)} FROM ApexTestRunResult{order} LIMIT 1"  # nosec B608
        try:
            runs = client.tooling_query(soql, cap=1)
        except SalesforceApiError as exc:
            return from_api_error(self.source, exc, query=soql)
        records: list[dict[str, Any]] = []
        run_id = None
        job_id = None
        for run in runs:
            item = {key: run.get(key) for key in selected}
            item["kind"] = "run"
            records.append(item)
            if isinstance(run.get("Id"), str):
                run_id = run["Id"]
            if isinstance(run.get("AsyncApexJobId"), str):
                job_id = run["AsyncApexJobId"]
        records.extend(_method_results(client, run_id, job_id))
        return make_dataset(status="ok", source=self.source, records=records, query=soql)


@dataclass
class AsyncApexJobDataset:
    """Async jobs in the last seven days, using CreatedDate when describe has it."""

    name: str = "async_apex_jobs"
    source: str = "rest"
    sobject: str | None = "AsyncApexJob"
    metadata_type: str | None = None
    requires_permission: str = "View Setup and Configuration"
    desired_fields: tuple[str, ...] = _JOB_FIELDS
    relationship_fields: tuple[str, ...] = ("ApexClass.Name",)
    depends_on: tuple[str, ...] = ()

    def collect(self, client: SalesforceClient, ctx: Any) -> DatasetSnapshot:
        """Describe picks the date field. The query is still a single SELECT."""
        describe, reason = client.describe_with_reason("AsyncApexJob", tooling=False)
        if describe is None:
            return unavailable(self.source, reason or "AsyncApexJob is not available")
        fields = _field_names(describe)
        if "CreatedDate" in fields:
            date_field = "CreatedDate"
        elif "CompletedDate" in fields:
            date_field = "CompletedDate"
        else:
            return unavailable(self.source, "required filter field CreatedDate is not available on AsyncApexJob")
        selected = _pick(fields, _JOB_FIELDS)
        if "Id" not in selected:
            return unavailable(self.source, "required field Id is not available on AsyncApexJob")
        if "ApexClass" in _rel_names(describe):
            selected.append("ApexClass.Name")
        soql = f"SELECT {', '.join(selected)} FROM AsyncApexJob WHERE {date_field} = LAST_N_DAYS:7"  # nosec B608
        try:
            result = client.execute_query(soql, tooling=False, cap=ctx.max_records)
        except SalesforceApiError as exc:
            return from_api_error(self.source, exc, query=soql)
        records = [{key: row.get(key) for key in selected} for row in result.records]
        return make_dataset(
            status="ok",
            source=self.source,
            records=records,
            query=soql,
            truncated=result.truncated,
        )


@dataclass
class DataSkewDataset:
    """Ownership and account-parent aggregates. Skipped unless --deep."""

    name: str = "data_skew"
    source: str = "rest"
    sobject: str | None = "Account"
    metadata_type: str | None = None
    requires_permission: str = "View All Data"
    depends_on: tuple[str, ...] = ()

    def collect(self, client: SalesforceClient, ctx: Any) -> DatasetSnapshot:
        """Run the fixed GROUP BY queries. Cost is stored even when no group qualifies."""
        if not getattr(ctx, "deep", False):
            return make_dataset(
                status="skipped",
                source=self.source,
                reason="deep queries disabled; pass --deep",
            )
        records: list[dict[str, Any]] = []
        errors: list[str] = []
        for kind, obj, soql in _SKEW_QUERIES:
            try:
                rows = client.query(soql, cap=_SKEW_CAP)
            except SalesforceApiError as exc:
                errors.append(f"{obj}: {exc.error_code}")
                continue
            parent_field = "OwnerId" if kind == "ownership" else "AccountId"
            for row in rows:
                count = _count(row)
                if count is None or count <= 10000:
                    continue
                parent = row.get(parent_field)
                records.append(
                    {
                        "kind": kind,
                        "object": obj,
                        "parent_id": parent if isinstance(parent, str) else None,
                        "count": count,
                    }
                )
        records.append(
            {
                "kind": "cost",
                "queries": len(_SKEW_QUERIES),
                "cap": _SKEW_CAP,
                "threshold": 10000,
                "errors": errors[:20],
            }
        )
        if len(errors) == len(_SKEW_QUERIES):
            return unavailable(self.source, "; ".join(errors)[:500])
        return make_dataset(status="ok", source=self.source, records=records, query="GROUP BY HAVING COUNT(Id) > 10000")


@dataclass
class FlowMetadataDataset:
    """Up to 25 Flow reads, stored as the graph projection plus a cost row."""

    name: str = "flow_metadata"
    source: str = "metadata"
    sobject: str | None = None
    metadata_type: str | None = "Flow"
    requires_permission: str = "View Setup and Configuration"
    depends_on: tuple[str, ...] = ()

    def collect(self, client: SalesforceClient, ctx: Any) -> DatasetSnapshot:
        """List flows, read the first 25, and drop the raw connector graph."""
        return _read_capped(client, ctx, "Flow", _FLOW_CAP, summarize_flow)


@dataclass
class WorkflowRuleDataset:
    """Up to 100 workflow rules, stored as fullName and active."""

    name: str = "workflow_rules"
    source: str = "metadata"
    sobject: str | None = None
    metadata_type: str | None = "WorkflowRule"
    requires_permission: str = "View Setup and Configuration"
    depends_on: tuple[str, ...] = ()

    def collect(self, client: SalesforceClient, ctx: Any) -> DatasetSnapshot:
        """List workflow rules and keep the active flag."""
        return _read_capped(client, ctx, "WorkflowRule", _WORKFLOW_CAP, _project_workflow)


def _method_results(client: SalesforceClient, run_id: str | None, job_id: str | None) -> list[dict[str, Any]]:
    describe, reason = client.describe_with_reason("ApexTestResult", tooling=True)
    if describe is None:
        return [{"kind": "result_unavailable", "reason": reason or "ApexTestResult is not available"}]
    fields = _field_names(describe)
    selected = _pick(fields, _RESULT_FIELDS)
    if "Id" not in selected:
        return []
    clause = _result_clause(fields, run_id, job_id)
    if clause is None:
        return []
    soql = f"SELECT {', '.join(selected)} FROM ApexTestResult WHERE {clause}"  # nosec B608
    try:
        rows = client.tooling_query(soql, cap=200)
    except SalesforceApiError as exc:
        return [{"kind": "result_unavailable", "reason": f"{exc.error_code}: {exc.message}"[:500]}]
    records: list[dict[str, Any]] = []
    for row in rows:
        item = {key: row.get(key) for key in selected}
        item["kind"] = "result"
        records.append(item)
    return records


def _result_clause(fields: set[str], run_id: str | None, job_id: str | None) -> str | None:
    if run_id and "ApexTestRunResultId" in fields and ID_RE.fullmatch(run_id):
        return f"ApexTestRunResultId = {soql_id(run_id)}"
    if job_id and "AsyncApexJobId" in fields and ID_RE.fullmatch(job_id):
        return f"AsyncApexJobId = {soql_id(job_id)}"
    return None


def _read_capped(
    client: SalesforceClient,
    ctx: Any,
    metadata_type: str,
    cap: int,
    project: Any,
) -> DatasetSnapshot:
    try:
        listed = client.metadata_list([{"type": metadata_type}])
    except SalesforceApiError as exc:
        return from_api_error("metadata", exc)
    names = [item["fullName"] for item in listed if isinstance(item.get("fullName"), str) and item.get("fullName")]
    chosen = names[:cap]
    cost = {"kind": "cost", "listed": len(names), "read": len(chosen), "cap": cap}
    if not chosen:
        return make_dataset(status="ok", source="metadata", records=[cost])
    try:
        detailed = client.metadata_read_detailed(metadata_type, chosen)
    except SalesforceApiError as exc:
        return from_api_error("metadata", exc)
    if detailed.error is not None and not detailed.records:
        mapped = from_api_error("metadata", detailed.error)
        mapped.failures = list(detailed.failed_names)
        return mapped
    records: list[dict[str, Any]] = []
    for item in detailed.records:
        projected = project(item)
        if projected:
            records.append(projected)
    records.append(cost)
    reason = f"read {cap} of {len(names)} {metadata_type} components" if len(names) > cap else None
    return make_dataset(
        status="ok",
        source="metadata",
        records=records[: ctx.max_records],
        truncated=len(names) > cap or len(records) > ctx.max_records,
        reason=reason,
        failures=list(detailed.failed_names),
    )


@dataclass
class FieldDefinitionDataset:
    """Custom fields for a capped object list. FieldDefinition requires an object filter."""

    name: str = "field_definitions"
    source: str = "rest"
    sobject: str | None = "FieldDefinition"
    metadata_type: str | None = None
    requires_permission: str = "View Setup and Configuration"
    desired_fields: tuple[str, ...] = ("DurableId", "QualifiedApiName", "Description", "InlineHelpText")
    relationship_fields: tuple[str, ...] = ("EntityDefinition.QualifiedApiName",)
    depends_on: tuple[str, ...] = ()

    def collect(self, client: SalesforceClient, ctx: Any) -> DatasetSnapshot:
        """One filtered query per object. An unfiltered query is rejected by the API."""
        names = _field_objects(client)
        columns = _field_columns(client)
        records: list[dict[str, Any]] = []
        errors: list[str] = []
        selected = ", ".join((*columns, "EntityDefinition.QualifiedApiName"))
        for name in names:
            soql = (
                f"SELECT {selected} FROM FieldDefinition "
                f"WHERE EntityDefinition.QualifiedApiName = '{name}'"  # nosec B608
            )
            try:
                rows = client.query(soql, cap=ctx.max_records)  # nosec B608
            except SalesforceApiError as exc:
                errors.append(f"{name}: {exc.error_code}")
                continue
            for row in rows:
                api = row.get("QualifiedApiName")
                if not isinstance(api, str) or not api.endswith("__c"):
                    continue
                entity = _nested(row, "EntityDefinition", "QualifiedApiName") or name
                projected = {column: row.get(column) for column in columns}
                projected["QualifiedApiName"] = api
                projected["EntityDefinition"] = {"QualifiedApiName": entity}
                records.append(projected)
        records.append(
            {
                "kind": "cost",
                "objects": len(names),
                "cap": _FIELD_OBJECT_CAP,
                "columns": columns,
                "errors": errors[:20],
            }
        )
        if len(errors) == len(names):
            return unavailable(self.source, "; ".join(errors)[:500])
        return make_dataset(
            status="ok",
            source=self.source,
            records=records[: ctx.max_records],
            query="FieldDefinition WHERE EntityDefinition.QualifiedApiName = <object>",
            truncated=len(records) > ctx.max_records,
        )


def _field_objects(client: SalesforceClient) -> list[str]:
    """Standard objects plus custom objects, capped. A failed list still queries the standard set.

    `_` is a single-character wildcard in SOQL LIKE, and a backslash escape did not
    match literal underscores on EntityDefinition. Filter `endswith('__c')` instead.
    """
    names = [name for name in _FIELD_OBJECTS if _OBJECT_NAME.fullmatch(name)]
    try:
        rows = client.query(
            "SELECT QualifiedApiName FROM EntityDefinition WHERE IsCustomizable = true AND IsCustomSetting = false",
            cap=_ENTITY_LIST_CAP,
        )
    except SalesforceApiError:
        return names
    for row in rows:
        value = row.get("QualifiedApiName")
        if isinstance(value, str) and value.endswith("__c") and _OBJECT_NAME.fullmatch(value) and value not in names:
            names.append(value)
    return names[:_FIELD_OBJECT_CAP]


def _field_columns(client: SalesforceClient) -> list[str]:
    """Keep FieldDefinition columns the describe actually lists. Help text is not on every API."""
    fallback = ["DurableId", "QualifiedApiName", "Description"]
    described = client.describe("FieldDefinition")
    if not isinstance(described, dict):
        return fallback
    present = {
        field.get("name")
        for field in described.get("fields") or []
        if isinstance(field, dict) and isinstance(field.get("name"), str)
    }
    chosen = [name for name in ("DurableId", "QualifiedApiName", "Description", "InlineHelpText") if name in present]
    if "QualifiedApiName" not in chosen:
        chosen.insert(0, "QualifiedApiName")
    return chosen or fallback


def _project_workflow(record: dict[str, Any]) -> dict[str, Any]:
    return {"fullName": record.get("fullName"), "active": record.get("active")}


def _normalize_flows(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    normalized: list[dict[str, Any]] = []
    for record in records:
        item = dict(record)
        if not item.get("object"):
            item["object"] = _nested(record, "TriggerObjectOrEvent", "QualifiedApiName")
        trigger = record.get("TriggerType")
        if isinstance(trigger, str) and trigger:
            item["triggerType"] = trigger
        normalized.append(item)
    return normalized


def _nested(record: dict[str, Any], relation: str, field: str) -> str | None:
    value = record.get(relation)
    if isinstance(value, dict):
        name = value.get(field)
        if isinstance(name, str) and name:
            return name
    return None


def _count(row: dict[str, Any]) -> int | None:
    for key in ("cnt", "expr0"):
        value = row.get(key)
        if isinstance(value, bool) or not isinstance(value, int):
            continue
        return value
    return None


def _field_names(describe: dict[str, Any]) -> set[str]:
    names: set[str] = set()
    for field in describe.get("fields") or []:
        if isinstance(field, dict) and isinstance(field.get("name"), str):
            names.add(field["name"])
    return names


def _rel_names(describe: dict[str, Any]) -> set[str]:
    names: set[str] = set()
    for field in describe.get("fields") or []:
        if isinstance(field, dict) and isinstance(field.get("relationshipName"), str):
            names.add(field["relationshipName"])
    return names


def _pick(fields: set[str], wanted: tuple[str, ...]) -> list[str]:
    return [name for name in wanted if name in fields and _SAFE.fullmatch(name)]
