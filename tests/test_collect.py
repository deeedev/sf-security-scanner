"""Collector against a mocked org, plus describe-driven SOQL edges."""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone

import httpx
import pytest
import respx

from sfsec.collect.collector import collect_snapshot
from sfsec.collect.datasets import load_datasets
from sfsec.collect.datasets.base import SoqlDataset
from sfsec.collect.registry import all_datasets
from sfsec.errors import CollectionError
from sfsec.snapshot import write_snapshot
from tests.conftest import make_credentials, session_token
from tests.fake_org import INSTANCE, FakeOrg


def _collect(org: FakeOrg, **kwargs: object):
    creds = make_credentials(token=session_token())
    with respx.mock(assert_all_called=False) as router:
        router.route(url__startswith=INSTANCE).mock(side_effect=org.handle)
        from sfsec.client.http import SalesforceClient

        client = SalesforceClient(creds, sleeper=lambda _seconds: None)
        try:
            snapshot = collect_snapshot(client, creds, collected_at=_WHEN, **kwargs)  # type: ignore[arg-type]
        finally:
            client.close()
    return snapshot, org


_WHEN = datetime(2026, 11, 28, 10, 0, tzinfo=timezone.utc)


def test_deep_collect_runs_skew_queries_and_records_cost() -> None:
    snapshot, _org = _collect(FakeOrg(), deep=True)
    dataset = snapshot.datasets["data_skew"]
    assert dataset.status == "ok"
    assert dataset.records[-1]["kind"] == "cost"
    assert dataset.records[-1]["threshold"] == 10000
    assert snapshot.meta.options.deep is True


def test_collect_full_org_projects_and_orders_dependencies(tmp_path) -> None:
    snapshot, org = _collect(FakeOrg())
    load_datasets()
    assert set(snapshot.datasets) == {dataset.name for dataset in all_datasets()}
    assert "EntityDefinition.QualifiedApiName" in (snapshot.datasets["field_definitions"].query or "")
    assert snapshot.datasets["data_skew"].status == "skipped"
    assert all(dataset.status == "ok" for name, dataset in snapshot.datasets.items() if name != "data_skew")
    blob = json.dumps(snapshot.model_dump(mode="json"))
    assert "attributes" not in blob
    assert session_token() not in blob
    assert "placeholder-secret" not in blob
    assert "consumerSecret" not in blob
    assert "eca-consumer-secret-value" not in blob
    assert "3MVGexampleConsumerKey" not in blob
    assert "00DFAKEORG001:consumer" not in blob
    assert "00DFAKEORG001:Example_Eca" not in blob
    eca = snapshot.datasets["external_client_apps"].records
    assert eca and eca[0]["fullName"] == "Example_Eca"
    assert eca[0]["scopes"] == ["Api", "Web"]
    assert eca[0]["ipRelaxationPolicyType"] == "Enforce"
    assert "contactEmail" not in eca[0]
    assert "BEGIN CERTIFICATE" not in blob
    security = snapshot.datasets["security_settings"].records[0]
    assert isinstance(security["networkAccess"]["ipRanges"], list)
    url = snapshot.datasets["content_distributions"].records[0]["DistributionPublicUrl"]
    assert url == "https://files.example.test"
    assert snapshot.datasets["health_check_risks"].records[0]["risk"] == "HIGH_RISK"
    assert snapshot.datasets["event_log_files"].records == [{"count": 1}]
    assert "QualifiedApiName >" not in (snapshot.datasets["sharing_models"].query or "")
    guest = snapshot.datasets["field_permissions_guest"].records
    assert guest and guest[0]["ParentId"] == "0PSGUEST0000001"
    assert "Acme" in (snapshot.datasets["apex_classes"].query or "")
    assert "Acme" in (snapshot.datasets["aura_sources"].query or "")
    assert "Acme" in (snapshot.datasets["lwc_sources"].query or "")
    assert snapshot.datasets["scanning_user"].records[0]["has_modify_all_data"] is True
    assert snapshot.datasets["login_history"].records[0]["SourceIp"] == "203.0.113.0/24"
    assert "203.0.113.10" in json.dumps(security)
    path = tmp_path / "org.json"
    write_snapshot(path, snapshot)
    assert os.stat(path).st_mode & 0o777 == 0o600
    assert org.queries


def test_dependency_skip_does_not_query_field_permissions() -> None:
    snapshot, org = _collect(FakeOrg(hide_permission_set=True))
    assert snapshot.datasets["permission_sets"].status == "unavailable"
    assert snapshot.datasets["field_permissions_guest"].status == "unavailable"
    assert not any("FieldPermissions" in query for query in org.queries)


def test_truncation_sets_the_flag() -> None:
    snapshot, _org = _collect(FakeOrg(), max_records=1)
    assert snapshot.datasets["users"].truncated is True
    assert len(snapshot.datasets["users"].records) == 1


def test_redact_pii_rewrites_names_and_ips() -> None:
    snapshot, _org = _collect(FakeOrg(), redact_pii=True)
    user = snapshot.datasets["users"].records[0]
    assert user["Username"].startswith("user-")
    assert "ada@example.test" not in json.dumps(snapshot.model_dump(mode="json"))
    assert snapshot.datasets["login_history"].records[0]["SourceIp"] == "203.0.113.0/24"
    ip_range = snapshot.datasets["security_settings"].records[0]["networkAccess"]["ipRanges"][0]
    assert ip_range["start"] == "203.0.113.0/24"


def test_no_source_skips_code_datasets() -> None:
    snapshot, org = _collect(FakeOrg(), include_source=False)
    for name in ("apex_classes", "lwc_sources"):
        dataset = snapshot.datasets[name]
        assert dataset.status == "skipped"
        assert dataset.reason == "source collection disabled (--no-source)"
    assert not any("FROM ApexClass" in query for query in org.queries)


def test_preflight_budget() -> None:
    creds = make_credentials()
    with respx.mock(assert_all_called=False) as router:
        org = FakeOrg(remaining=499)
        router.route(url__startswith=INSTANCE).mock(side_effect=org.handle)
        from sfsec.client.http import SalesforceClient

        client = SalesforceClient(creds, sleeper=lambda _seconds: None)
        with pytest.raises(CollectionError):
            collect_snapshot(client, creds)
        client.close()
    with respx.mock(assert_all_called=False) as router:
        org = FakeOrg(remaining=500)
        router.route(url__startswith=INSTANCE).mock(side_effect=org.handle)
        client = SalesforceClient(creds, sleeper=lambda _seconds: None)
        snapshot = collect_snapshot(client, creds, collected_at=_WHEN)
        client.close()
    assert snapshot.datasets["organization"].status == "ok"
    with respx.mock(assert_all_called=False) as router:
        org = FakeOrg(remaining=499)
        router.route(url__startswith=INSTANCE).mock(side_effect=org.handle)
        client = SalesforceClient(creds, sleeper=lambda _seconds: None)
        forced = collect_snapshot(client, creds, force=True, collected_at=_WHEN)
        client.close()
    assert forced.datasets["organization"].status == "ok"
    with respx.mock(assert_all_called=False) as router:
        org = FakeOrg(omit_daily_limit=True)
        router.route(url__startswith=INSTANCE).mock(side_effect=org.handle)
        client = SalesforceClient(creds, sleeper=lambda _seconds: None)
        missing = collect_snapshot(client, creds, collected_at=_WHEN)
        client.close()
    assert missing.datasets["organization"].status == "ok"


def test_daily_limit_stops_later_datasets() -> None:
    snapshot, _org = _collect(FakeOrg(daily_limit_after_org=True))
    assert snapshot.datasets["organization"].status == "ok"
    later = [name for name, dataset in snapshot.datasets.items() if name != "organization"]
    assert later
    assert all(snapshot.datasets[name].reason == "api_limit" for name in later)


def test_optional_field_is_recorded_and_relationship_retries() -> None:
    dataset = SoqlDataset(
        name="remote_sites",
        source="tooling",
        sobject="RemoteProxy",
        requires_permission="View Setup",
        desired_fields=("Id", "EndpointUrl", "Description"),
        required_fields=("Id", "EndpointUrl"),
        relationship_fields=("Profile.Name",),
    )
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/describe"):
            return httpx.Response(
                200,
                json={
                    "fields": [
                        {"name": "Id"},
                        {"name": "EndpointUrl"},
                        {"name": "ProfileId", "relationshipName": "Profile"},
                    ]
                },
            )
        calls["n"] += 1
        soql = request.url.params.get("q", "")
        if "Profile.Name" in soql:
            return httpx.Response(400, json=[{"message": "no such field", "errorCode": "INVALID_FIELD"}])
        return httpx.Response(
            200,
            json={
                "totalSize": 1,
                "done": True,
                "records": [
                    {
                        "attributes": {"type": "RemoteProxy"},
                        "Id": "0rp000000000001",
                        "EndpointUrl": "https://ok.example.test",
                    }
                ],
            },
        )

    creds = make_credentials()
    with respx.mock(assert_all_called=False) as router:
        router.route(url__startswith=INSTANCE).mock(side_effect=handler)
        from sfsec.client.http import SalesforceClient
        from sfsec.collect.collector import CollectContext

        client = SalesforceClient(creds, sleeper=lambda _seconds: None)
        ctx = CollectContext(max_records=10, include_source=True, redact_pii=False, user_id=None, username=None)
        result = dataset.collect(client, ctx)
        client.close()
    assert result.status == "ok"
    assert "Description" in result.missing_fields
    assert "Profile.Name" in result.missing_fields
    assert "attributes" not in result.records[0]
    assert calls["n"] == 2


def test_order_by_rejection_retries_without_the_clause() -> None:
    """SecurityHealthCheck describes Id as sortable and then rejects ORDER BY Id."""
    dataset = SoqlDataset(
        name="health_check",
        source="tooling",
        sobject="SecurityHealthCheck",
        requires_permission="Modify All Data",
        desired_fields=("Id", "Score"),
        required_fields=("Id", "Score"),
    )
    queries: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/describe"):
            return httpx.Response(200, json={"fields": [{"name": "Id"}, {"name": "Score"}]})
        soql = request.url.params.get("q", "")
        queries.append(soql)
        if "ORDER BY" in soql:
            return httpx.Response(
                400,
                json=[
                    {
                        "message": "SecurityHealthCheck: column Id is not supported in ORDER BY clause",
                        "errorCode": "MALFORMED_QUERY",
                    }
                ],
            )
        return httpx.Response(
            200,
            json={
                "totalSize": 1,
                "done": True,
                "records": [
                    {
                        "attributes": {"type": "SecurityHealthCheck"},
                        "Id": "0HC000000000001",
                        "Score": 40,
                    }
                ],
            },
        )

    creds = make_credentials()
    with respx.mock(assert_all_called=False) as router:
        router.route(url__startswith=INSTANCE).mock(side_effect=handler)
        from sfsec.client.http import SalesforceClient
        from sfsec.collect.collector import CollectContext

        client = SalesforceClient(creds, sleeper=lambda _seconds: None)
        ctx = CollectContext(max_records=10, include_source=True, redact_pii=False, user_id=None, username=None)
        result = dataset.collect(client, ctx)
        client.close()
    assert result.status == "ok"
    assert result.records == [{"Id": "0HC000000000001", "Score": 40}]
    assert result.query == "SELECT Id, Score FROM SecurityHealthCheck"
    assert len(queries) == 2
    assert "ORDER BY Id" in queries[0]


def test_protocol_mismatch_fills_disable_protocol_security() -> None:
    from sfsec.collect.datasets.standard import normalize_remote_sites

    dataset = SoqlDataset(
        name="remote_sites",
        source="tooling",
        sobject="RemoteProxy",
        requires_permission="View Setup",
        desired_fields=("Id", "EndpointUrl", "DisableProtocolSecurity", "ProtocolMismatch"),
        required_fields=("Id", "EndpointUrl"),
        transform=normalize_remote_sites,
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/describe"):
            return httpx.Response(
                200,
                json={"fields": [{"name": "Id"}, {"name": "EndpointUrl"}, {"name": "ProtocolMismatch"}]},
            )
        return httpx.Response(
            200,
            json={
                "totalSize": 1,
                "done": True,
                "records": [
                    {
                        "attributes": {"type": "RemoteProxy"},
                        "Id": "0rp000000000001",
                        "EndpointUrl": "http://example.com",
                        "ProtocolMismatch": True,
                    }
                ],
            },
        )

    creds = make_credentials()
    with respx.mock(assert_all_called=False) as router:
        router.route(url__startswith=INSTANCE).mock(side_effect=handler)
        from sfsec.client.http import SalesforceClient
        from sfsec.collect.collector import CollectContext

        client = SalesforceClient(creds, sleeper=lambda _seconds: None)
        ctx = CollectContext(max_records=10, include_source=True, redact_pii=False, user_id=None, username=None)
        result = dataset.collect(client, ctx)
        client.close()
    assert result.status == "ok"
    assert "DisableProtocolSecurity" in result.missing_fields
    assert result.records[0]["DisableProtocolSecurity"] is True
    assert result.records[0]["EndpointUrl"] == "http://example.com"


def test_forbidden_query_is_unavailable() -> None:
    dataset = SoqlDataset(
        name="users",
        source="rest",
        sobject="User",
        requires_permission="Manage Users",
        desired_fields=("Id",),
        required_fields=("Id",),
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url).endswith("/describe"):
            return httpx.Response(200, json={"fields": [{"name": "Id"}]})
        return httpx.Response(403, json=[{"message": "no", "errorCode": "INSUFFICIENT_ACCESS"}])

    creds = make_credentials()
    with respx.mock(assert_all_called=False) as router:
        router.route(url__startswith=INSTANCE).mock(side_effect=handler)
        from sfsec.client.http import SalesforceClient
        from sfsec.collect.collector import CollectContext

        client = SalesforceClient(creds, sleeper=lambda _seconds: None)
        ctx = CollectContext(max_records=10, include_source=True, redact_pii=False, user_id=None, username=None)
        result = dataset.collect(client, ctx)
        client.close()
    assert result.status == "unavailable"


def test_sharing_keyset_falls_back_when_the_cursor_is_rejected() -> None:
    from sfsec.client.http import SalesforceClient
    from sfsec.collect.collector import CollectContext
    from sfsec.collect.datasets.special import SharingModelsDataset

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/describe"):
            return httpx.Response(
                200,
                json={
                    "fields": [
                        {"name": "QualifiedApiName"},
                        {"name": "InternalSharingModel"},
                        {"name": "ExternalSharingModel"},
                        {"name": "IsCustomizable"},
                        {"name": "IsCustomSetting"},
                    ]
                },
            )
        soql = request.url.params.get("q", "")
        if "LIMIT" in soql:
            return httpx.Response(400, json=[{"message": "no filter", "errorCode": "INVALID_FIELD"}])
        return httpx.Response(
            200,
            json={
                "totalSize": 1,
                "done": True,
                "records": [{"QualifiedApiName": "Account", "InternalSharingModel": "Private"}],
            },
        )

    creds = make_credentials()
    with respx.mock(assert_all_called=False) as router:
        router.route(url__startswith=INSTANCE).mock(side_effect=handler)
        client = SalesforceClient(creds, sleeper=lambda _seconds: None)
        ctx = CollectContext(max_records=10, include_source=True, redact_pii=False, user_id=None, username=None)
        result = SharingModelsDataset().collect(client, ctx)
        client.close()
    assert result.status == "ok"
    assert result.records[0]["QualifiedApiName"] == "Account"
    assert "LIMIT" not in (result.query or "")


def test_mfa_offset_falls_back_to_user_ids() -> None:
    from sfsec.client.http import SalesforceClient
    from sfsec.collect.collector import CollectContext
    from sfsec.collect.datasets.special import MfaMethodsDataset
    from sfsec.snapshot import DatasetSnapshot

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/describe"):
            return httpx.Response(200, json={"fields": [{"name": "UserId"}, {"name": "HasTotp"}]})
        soql = request.url.params.get("q", "")
        if "COUNT()" in soql:
            return httpx.Response(200, json={"totalSize": 1, "done": True, "records": []})
        if "OFFSET" in soql:
            return httpx.Response(400, json=[{"message": "OFFSET is not allowed", "errorCode": "MALFORMED_QUERY"}])
        return httpx.Response(
            200,
            json={"totalSize": 1, "done": True, "records": [{"UserId": "005USER00000001", "HasTotp": True}]},
        )

    creds = make_credentials()
    with respx.mock(assert_all_called=False) as router:
        router.route(url__startswith=INSTANCE).mock(side_effect=handler)
        client = SalesforceClient(creds, sleeper=lambda _seconds: None)
        ctx = CollectContext(max_records=10, include_source=True, redact_pii=False, user_id=None, username=None)
        ctx.results["users"] = DatasetSnapshot(
            status="ok",
            source="rest",
            records=[{"Id": "005USER00000001"}],
        )
        result = MfaMethodsDataset().collect(client, ctx)
        client.close()
    assert result.status == "ok"
    assert result.records[0]["HasTotp"] is True
    assert "UserId IN" in (result.query or "")
