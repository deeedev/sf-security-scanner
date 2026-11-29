"""Branches of the practices collectors. The client is a stub; nothing is on the network."""

from __future__ import annotations

import re

from sfsec.client.http import MetadataReadResult, QueryResult
from sfsec.collect.collector import CollectContext
from sfsec.collect.datasets.practices import (
    ApexTestResultDataset,
    AsyncApexJobDataset,
    DataSkewDataset,
    FieldDefinitionDataset,
    FlowMetadataDataset,
    OrgLimitsDataset,
    WorkflowRuleDataset,
    _count,
    _field_columns,
    _field_objects,
    _normalize_flows,
    _result_clause,
)
from sfsec.errors import SalesforceApiError

_RUN = "07M000000000001"
_JOB = "707000000000001"


def _ctx(*, deep: bool = False, max_records: int = 50) -> CollectContext:
    return CollectContext(
        max_records=max_records,
        include_source=True,
        redact_pii=False,
        user_id=None,
        username=None,
        deep=deep,
    )


class Stub:
    """Just the client methods the practices collectors call."""

    def __init__(self) -> None:
        self.limits_payload: dict[str, object] = {}
        self.limits_error: SalesforceApiError | None = None
        self.describes: dict[tuple[str, bool], tuple[dict[str, object] | None, str | None]] = {}
        self.describe_plain: dict[str, object] | None = None
        self.tooling_rows: list[dict[str, object]] = []
        self.tooling_error: SalesforceApiError | None = None
        self.query_rows: list[dict[str, object]] = []
        self.query_error: SalesforceApiError | None = None
        self.query_by_from: dict[str, list[dict[str, object]] | SalesforceApiError] = {}
        self.exec = QueryResult([], None, False)
        self.exec_error: SalesforceApiError | None = None
        self.listed: list[dict[str, object]] = []
        self.list_error: SalesforceApiError | None = None
        self.read = MetadataReadResult([], [])
        self.read_error: SalesforceApiError | None = None

    def limits(self) -> dict[str, object]:
        if self.limits_error is not None:
            raise self.limits_error
        return self.limits_payload

    def describe_with_reason(self, name: str, tooling: bool = False) -> tuple[dict[str, object] | None, str | None]:
        return self.describes.get((name, tooling), (None, f"{name} missing"))

    def describe(self, sobject: str, tooling: bool = False) -> dict[str, object] | None:
        del sobject, tooling
        return self.describe_plain

    def tooling_query(self, soql: str, cap: int | None = None) -> list[dict[str, object]]:
        del soql, cap
        if self.tooling_error is not None:
            raise self.tooling_error
        return self.tooling_rows

    def query(self, soql: str, cap: int | None = None) -> list[dict[str, object]]:
        del cap
        if self.query_error is not None:
            raise self.query_error
        match = re.search(r"\bFROM\s+([A-Za-z0-9_]+)", soql)
        name = match.group(1) if match else ""
        found = self.query_by_from.get(name, self.query_rows)
        if isinstance(found, SalesforceApiError):
            raise found
        return found

    def execute_query(self, soql: str, tooling: bool = False, cap: int | None = None) -> QueryResult:
        del soql, tooling, cap
        if self.exec_error is not None:
            raise self.exec_error
        return self.exec

    def metadata_list(self, types: list[dict[str, str]]) -> list[dict[str, object]]:
        del types
        if self.list_error is not None:
            raise self.list_error
        return self.listed

    def metadata_read_detailed(self, metadata_type: str, full_names: list[str]) -> MetadataReadResult:
        del metadata_type, full_names
        if self.read_error is not None:
            raise self.read_error
        return self.read


def _fields(*names: str) -> dict[str, object]:
    return {"fields": [{"name": name} for name in names]}


def test_org_limits_keeps_integers_and_drops_the_rest() -> None:
    client = Stub()
    client.limits_payload = {
        "DailyApiRequests": {"Max": 100, "Remaining": 40},
        "Weird": "nope",
        "Flag": {"Max": True, "Remaining": 1},
    }
    dataset = OrgLimitsDataset().collect(client, _ctx())  # type: ignore[arg-type]
    assert dataset.status == "ok"
    assert dataset.records == [{"Name": "DailyApiRequests", "Max": 100, "Remaining": 40}]
    client.limits_error = SalesforceApiError(500, "SERVER_ERROR", "down")
    failed = OrgLimitsDataset().collect(client, _ctx())  # type: ignore[arg-type]
    assert failed.status == "error"


def test_apex_test_results_cover_describe_query_and_job_link() -> None:
    client = Stub()
    missing = ApexTestResultDataset().collect(client, _ctx())  # type: ignore[arg-type]
    assert missing.status == "unavailable"
    client.describes[("ApexTestRunResult", True)] = (_fields("Status"), None)
    no_id = ApexTestResultDataset().collect(client, _ctx())  # type: ignore[arg-type]
    assert no_id.status == "unavailable"
    assert no_id.reason == "required field Id is not available on ApexTestRunResult"
    client.describes[("ApexTestRunResult", True)] = (_fields("Id", "StartTime", "AsyncApexJobId"), None)
    client.tooling_error = SalesforceApiError(400, "INVALID_FIELD", "bad field")
    errored = ApexTestResultDataset().collect(client, _ctx())  # type: ignore[arg-type]
    assert errored.status == "unavailable"
    client.tooling_error = None
    client.tooling_rows = [{"Id": "not-an-id", "AsyncApexJobId": _JOB, "StartTime": "2026-11-28T00:00:00Z"}]
    client.describes[("ApexTestResult", True)] = (_fields("Id", "Outcome", "AsyncApexJobId"), None)
    linked = ApexTestResultDataset().collect(client, _ctx())  # type: ignore[arg-type]
    assert linked.status == "ok"
    assert linked.records[0]["kind"] == "run"
    assert any(row.get("kind") == "result_unavailable" for row in linked.records) is False
    client.tooling_rows = []
    client.describes[("ApexTestResult", True)] = (None, "ApexTestResult is not available")
    client.describes[("ApexTestRunResult", True)] = (_fields("Id"), None)
    empty = ApexTestResultDataset().collect(client, _ctx())  # type: ignore[arg-type]
    assert empty.records == [{"kind": "result_unavailable", "reason": "ApexTestResult is not available"}]


def test_method_result_clause_uses_the_job_when_the_run_id_is_rejected() -> None:
    assert _result_clause({"ApexTestRunResultId"}, _RUN, None) == f"ApexTestRunResultId = '{_RUN}'"
    assert _result_clause({"AsyncApexJobId"}, "short", _JOB) == f"AsyncApexJobId = '{_JOB}'"
    assert _result_clause(set(), None, None) is None
    from sfsec.collect.datasets.practices import _method_results

    client = Stub()
    client.describes[("ApexTestResult", True)] = (_fields("Outcome"), None)

    assert _method_results(client, _RUN, _JOB) == []  # type: ignore[arg-type]
    client.describes[("ApexTestResult", True)] = (_fields("Id", "AsyncApexJobId"), None)
    client.tooling_error = SalesforceApiError(400, "INVALID_QUERY", "no")
    failed = _method_results(client, None, _JOB)  # type: ignore[arg-type]
    assert failed[0]["kind"] == "result_unavailable"
    client.tooling_error = None
    client.tooling_rows = [{"Id": "07R000000000001", "Outcome": "Pass"}]
    rows = _method_results(client, None, _JOB)  # type: ignore[arg-type]
    assert rows[0]["kind"] == "result"


def test_async_jobs_pick_a_date_field_and_store_query_errors() -> None:
    client = Stub()
    missing = AsyncApexJobDataset().collect(client, _ctx())  # type: ignore[arg-type]
    assert missing.status == "unavailable"
    client.describes[("AsyncApexJob", False)] = (_fields("CompletedDate", "Status"), None)
    no_id = AsyncApexJobDataset().collect(client, _ctx())  # type: ignore[arg-type]
    assert no_id.reason == "required field Id is not available on AsyncApexJob"
    client.describes[("AsyncApexJob", False)] = (_fields("Status"), None)
    no_date = AsyncApexJobDataset().collect(client, _ctx())  # type: ignore[arg-type]
    assert "CreatedDate" in (no_date.reason or "")
    client.describes[("AsyncApexJob", False)] = (
        {"fields": [{"name": "Id"}, {"name": "CreatedDate"}, {"name": "Status", "relationshipName": "ApexClass"}]},
        None,
    )
    client.exec_error = SalesforceApiError(400, "INVALID_FIELD", "no")
    errored = AsyncApexJobDataset().collect(client, _ctx())  # type: ignore[arg-type]
    assert errored.status == "unavailable"
    client.exec_error = None
    client.exec = QueryResult([{"Id": _JOB, "Status": "Completed", "CreatedDate": "2026-11-28T00:00:00Z"}], 1, True)
    ok = AsyncApexJobDataset().collect(client, _ctx())  # type: ignore[arg-type]
    assert ok.status == "ok"
    assert ok.truncated is True
    assert "ApexClass.Name" in (ok.query or "")


def test_skew_skips_without_deep_and_records_partial_errors() -> None:
    client = Stub()
    skipped = DataSkewDataset().collect(client, _ctx(deep=False))  # type: ignore[arg-type]
    assert skipped.status == "skipped"
    client.query_error = SalesforceApiError(400, "INVALID_TYPE", "no")
    failed = DataSkewDataset().collect(client, _ctx(deep=True))  # type: ignore[arg-type]
    assert failed.status == "unavailable"
    client.query_error = None
    client.query_by_from["Contact"] = [
        {"OwnerId": "005OWNER0000001", "cnt": 10_000},
        {"OwnerId": 12, "cnt": 10_001},
        {"AccountId": "001ACCOUNT00001", "expr0": 10_001},
    ]
    partial = DataSkewDataset().collect(client, _ctx(deep=True))  # type: ignore[arg-type]
    assert partial.status == "ok"
    groups = [row for row in partial.records if row.get("kind") != "cost"]
    assert {"kind": "account", "object": "Contact", "parent_id": "001ACCOUNT00001", "count": 10_001} in groups
    assert {"kind": "ownership", "object": "Contact", "parent_id": None, "count": 10_001} in groups
    assert all(row.get("count") != 10_000 for row in groups)
    assert _count({"cnt": True}) is None
    assert _count({"expr0": 4}) == 4


def test_flow_and_workflow_reads_cap_and_fail_closed() -> None:
    client = Stub()
    client.list_error = SalesforceApiError(500, "UNKNOWN", "down")
    listed = FlowMetadataDataset().collect(client, _ctx())  # type: ignore[arg-type]
    assert listed.status == "error"
    client.list_error = None
    client.listed = [{"fullName": ""}, {"fileName": "nope"}]
    empty = WorkflowRuleDataset().collect(client, _ctx())  # type: ignore[arg-type]
    assert empty.status == "ok"
    assert empty.records[0]["kind"] == "cost"
    client.listed = [{"fullName": f"Flow_{index}"} for index in range(26)]
    client.read_error = SalesforceApiError(500, "UNKNOWN", "down")
    read_failed = FlowMetadataDataset().collect(client, _ctx())  # type: ignore[arg-type]
    assert read_failed.status == "error"
    client.read_error = None
    client.read = MetadataReadResult([], ["Flow_0"], error=SalesforceApiError(500, "UNKNOWN", "chunk"))
    chunk = FlowMetadataDataset().collect(client, _ctx())  # type: ignore[arg-type]
    assert chunk.status == "error"
    assert chunk.failures == ["Flow_0"]
    client.read = MetadataReadResult(
        [{"fullName": "Account_Loop", "label": "Loop", "status": "Active", "apiVersion": 50}],
        [],
    )
    capped = FlowMetadataDataset().collect(client, _ctx(max_records=1))  # type: ignore[arg-type]
    assert capped.truncated is True
    assert capped.reason is not None
    assert _normalize_flows(
        [{"TriggerType": "RecordAfterSave", "TriggerObjectOrEvent": {"QualifiedApiName": "Account"}}]
    ) == [
        {
            "TriggerType": "RecordAfterSave",
            "TriggerObjectOrEvent": {"QualifiedApiName": "Account"},
            "object": "Account",
            "triggerType": "RecordAfterSave",
        }
    ]


def test_field_definitions_filter_objects_and_columns() -> None:
    client = Stub()
    client.query_error = SalesforceApiError(400, "INVALID_TYPE", "no")
    assert _field_objects(client) == ["Account", "Contact", "Lead", "Case", "Opportunity"]  # type: ignore[arg-type]
    client.query_error = None
    client.query_by_from["EntityDefinition"] = [
        {"QualifiedApiName": "Account"},
        {"QualifiedApiName": "bad name"},
        {"QualifiedApiName": "Secret__c"},
        {"QualifiedApiName": "Secret__c"},
    ]
    assert _field_objects(client)[:6] == [  # type: ignore[arg-type]
        "Account",
        "Contact",
        "Lead",
        "Case",
        "Opportunity",
        "Secret__c",
    ]
    assert _field_columns(client) == ["DurableId", "QualifiedApiName", "Description"]  # type: ignore[arg-type]
    client.describe_plain = {"fields": [{"name": "DurableId"}, {"name": "InlineHelpText"}]}
    assert _field_columns(client)[0] == "QualifiedApiName"  # type: ignore[arg-type]
    client.describe_plain = {
        "fields": [
            {"name": "QualifiedApiName"},
            {"name": "Description"},
            {"name": "InlineHelpText"},
        ]
    }
    client.query_by_from["FieldDefinition"] = SalesforceApiError(400, "INVALID_FIELD", "no")
    failed = FieldDefinitionDataset().collect(client, _ctx())  # type: ignore[arg-type]
    assert failed.status == "unavailable"
    client.query_by_from["FieldDefinition"] = [
        {"QualifiedApiName": "Name"},
        {"QualifiedApiName": "Secret__c", "Description": "kept"},
    ]
    ok = FieldDefinitionDataset().collect(client, _ctx(max_records=2))  # type: ignore[arg-type]
    assert ok.status == "ok"
    custom = [row for row in ok.records if row.get("QualifiedApiName") == "Secret__c"]
    assert custom
    assert custom[0]["EntityDefinition"] == {"QualifiedApiName": "Account"}
