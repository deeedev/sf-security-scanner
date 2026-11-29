"""Connected-app retries, managed-package skips, and external client apps."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import httpx
import respx

from sfsec.client.http import MetadataReadResult
from sfsec.client.metadata_soap import list_records, parse_soap_response, read_records
from sfsec.collect.datasets.metadata import (
    ConnectedAppsMetadataDataset,
    ExternalClientAppsDataset,
    project_connected_app,
)
from sfsec.engine.models import Severity, Status
from sfsec.engine.runner import analyze
from sfsec.errors import SalesforceApiError
from tests.conftest import make_credentials
from tests.org_factory import build_snapshot
from tests.rules.harness import GENERATED, WHEN
from tests.test_client import _client

FIXTURES = Path(__file__).parent / "fixtures" / "http"
_ECA_FILES = {
    "ExternalClientApplication": "eca_header_read.xml",
    "ExtlClntAppOauthSettings": "eca_oauth_settings_read.xml",
    "ExtlClntAppGlobalOauthSettings": "eca_global_oauth_read.xml",
    "ExtlClntAppOauthConfigurablePolicies": "eca_oauth_policies_read.xml",
    "ExtlClntAppConfigurablePolicies": "eca_plugins_read.xml",
}


def test_connected_app_fixture_drops_the_consumer_secret() -> None:
    parsed = parse_soap_response((FIXTURES / "connected_app_read.xml").read_bytes())
    projected = project_connected_app(read_records(parsed)[0])
    blob = json.dumps(projected)
    assert "secret-must-not-be-stored" not in blob
    assert "3MVGexampleConsumerKey" not in blob
    assert projected["oauthConfig"]["scopes"] == ["Full", "Api", "RefreshToken"]
    assert projected["oauthConfig"]["isPkceRequired"] is False
    assert projected["oauthPolicy"]["ipRelaxation"] == "BYPASS"
    assert projected["oauthPolicy"]["refreshTokenPolicy"] == "infinite"
    listed = list_records(parse_soap_response((FIXTURES / "connected_app_list.xml").read_bytes()))
    assert [item["manageableState"] for item in listed] == ["unmanaged", "installed", "installedManaged"]


def test_managed_package_names_are_not_read() -> None:
    seen: list[str] = []

    class Stub:
        def metadata_list(self, types: list[dict[str, str]]) -> list[dict[str, object]]:
            assert types == [{"type": "ConnectedApp"}]
            return [
                {"fullName": "pkg__Installed", "manageableState": "unmanaged"},
                {"fullName": "CPQIntegration", "manageableState": "installed"},
                {"fullName": "Packaged", "manageableState": "installedManaged"},
                {"fullName": "Editable", "manageableState": "installedEditable"},
                {"fullName": "Local_App", "manageableState": "unmanaged"},
            ]

        def metadata_read_detailed(self, metadata_type: str, names: list[str]) -> MetadataReadResult:
            assert metadata_type == "ConnectedApp"
            seen.extend(names)
            return MetadataReadResult(
                records=[
                    {
                        "fullName": name,
                        "oauthConfig": {"scopes": ["Api"], "isAdminApproved": True},
                        "oauthPolicy": {"ipRelaxation": "ENFORCE", "refreshTokenPolicy": "specific_lifetime"},
                    }
                    for name in names
                ],
                failed_names=[],
            )

    dataset = ConnectedAppsMetadataDataset(
        "connected_apps_metadata",
        "ConnectedApp",
        "View Setup and Configuration",
        project=project_connected_app,
    )
    result = dataset.collect(Stub(), SimpleNamespace(max_records=50))  # type: ignore[arg-type]
    assert seen == ["Editable", "Local_App"]
    assert result.status == "ok"
    assert result.reason is not None
    assert "pkg__Installed" in result.reason
    assert "CPQIntegration" in result.reason
    assert "Packaged" in result.reason


def test_one_failed_connected_app_keeps_the_dataset_ok() -> None:
    class Stub:
        def metadata_list(self, types: list[dict[str, str]]) -> list[dict[str, object]]:
            del types
            return [
                {"fullName": "Local_App", "manageableState": "unmanaged"},
                {"fullName": "Broken", "manageableState": "unmanaged"},
            ]

        def metadata_read_detailed(self, metadata_type: str, names: list[str]) -> MetadataReadResult:
            del metadata_type, names
            return MetadataReadResult(
                records=[
                    {
                        "fullName": "Local_App",
                        "oauthConfig": {"scopes": ["Api"], "isPkceRequired": True},
                        "oauthPolicy": {},
                    }
                ],
                failed_names=["Broken"],
                error=SalesforceApiError(500, "UNKNOWN_EXCEPTION", "one name failed"),
                failure_codes={"Broken": "UNKNOWN_EXCEPTION"},
            )

    dataset = ConnectedAppsMetadataDataset(
        "connected_apps_metadata",
        "ConnectedApp",
        "View Setup and Configuration",
        project=project_connected_app,
    )
    result = dataset.collect(Stub(), SimpleNamespace(max_records=50))  # type: ignore[arg-type]
    assert result.status == "ok"
    assert [row["fullName"] for row in result.records] == ["Local_App"]
    assert result.failed_names == ["Broken:UNKNOWN_EXCEPTION"]


def test_failed_metadata_chunk_is_retried_one_name_at_a_time() -> None:
    fault = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">'
        "<soapenv:Body><soapenv:Fault>"
        "<faultcode>sf:UNKNOWN_EXCEPTION</faultcode>"
        "<faultstring>UNKNOWN_EXCEPTION: chunk failed</faultstring>"
        "</soapenv:Fault></soapenv:Body></soapenv:Envelope>"
    )
    bad = fault.replace("chunk failed", "name failed")
    posts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        text = request.content.decode("utf-8")
        posts.append(text)
        if text.count("<met:fullNames>") > 1:
            return httpx.Response(500, content=fault.encode())
        if ">Bad<" in text:
            return httpx.Response(500, content=bad.encode())
        return httpx.Response(
            200,
            content=(
                b'<?xml version="1.0"?><soapenv:Envelope xmlns:soapenv='
                b'"http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body>'
                b"<readMetadataResponse><result><records><fullName>Good</fullName></records>"
                b"</result></readMetadataResponse></soapenv:Body></soapenv:Envelope>"
            ),
        )

    with respx.mock(assert_all_called=False) as router:
        router.route(url__regex=r"https://example\.test/.*").mock(side_effect=handler)
        client = _client(make_credentials())
        detailed = client.metadata_read_detailed("ConnectedApp", ["Good", "Bad"])
        client.close()
    assert len(posts) == 3
    assert [row["fullName"] for row in detailed.records] == ["Good"]
    assert detailed.failed_names == ["Bad"]
    assert detailed.failure_codes["Bad"] == "UNKNOWN_EXCEPTION"


def test_eca_fixture_merge_drops_secrets_and_keeps_policies() -> None:
    class Stub:
        def metadata_list(self, types: list[dict[str, str]]) -> list[dict[str, str]]:
            return [{"fullName": "SFSEC_Vuln_Eca", "manageableState": "unmanaged"}]

        def metadata_read_detailed(self, metadata_type: str, names: list[str]) -> MetadataReadResult:
            del names
            parsed = parse_soap_response((FIXTURES / _ECA_FILES[metadata_type]).read_bytes())
            return MetadataReadResult(records=read_records(parsed), failed_names=[])

    result = ExternalClientAppsDataset().collect(Stub(), SimpleNamespace(max_records=20))  # type: ignore[arg-type]
    assert result.status == "ok"
    assert len(result.records) == 1
    record = result.records[0]
    blob = json.dumps(record)
    assert "secret-must-not-be-stored" not in blob
    assert "3MVGexampleConsumerKey" not in blob
    assert "00DFAKEORG001" not in blob
    assert "sfsec-vuln@example.invalid" not in blob
    assert "555-0100" not in blob
    assert record["fullName"] == "SFSEC_Vuln_Eca"
    assert record["distributionState"] == "Local"
    assert record["scopes"] == ["Api", "Full", "RefreshToken"]
    assert record["permittedUsersPolicyType"] == "AllSelfAuthorized"
    assert record["refreshTokenPolicyType"] == "Infinite"
    assert record["ipRelaxationPolicyType"] == "Bypass"
    assert record["isPkceRequired"] is False
    assert record["isSecretRequiredForRefreshToken"] is False


def test_missing_eca_types_are_unavailable() -> None:
    class Stub:
        def metadata_list(self, types: list[dict[str, str]]) -> list[dict[str, str]]:
            del types
            raise SalesforceApiError(404, "INVALID_TYPE", "External Client Apps are not enabled")

    result = ExternalClientAppsDataset().collect(Stub(), SimpleNamespace(max_records=20))  # type: ignore[arg-type]
    assert result.status == "unavailable"
    assert result.reason == "External Client Apps are not enabled in this org"


def test_failed_names_are_not_a_pass() -> None:
    snapshot = build_snapshot("hardened_org")
    current = snapshot.datasets["connected_apps_metadata"]
    snapshot.datasets["connected_apps_metadata"] = current.model_copy(
        update={"failed_names": ["CPQIntegration:UNKNOWN_EXCEPTION"], "failures": ["CPQIntegration"]}
    )
    report = analyze(
        snapshot,
        only=("INTEG-001", "INTEG-003", "INTEG-004", "INTEG-005"),
        now=WHEN,
        generated_at=GENERATED,
    )
    for result in report.results:
        assert result.status == Status.NOT_EVALUATED, result.rule_id
        assert result.reason is not None
        assert result.reason.startswith("partial data:")
        assert "CPQIntegration:UNKNOWN_EXCEPTION" in result.reason


def test_weak_external_client_app_fails_the_same_rules() -> None:
    snapshot = build_snapshot("hardened_org")
    snapshot.datasets["external_client_apps"].records = [
        {
            "fullName": "Loose_Eca",
            "label": "Loose ECA",
            "distributionState": "Local",
            "scopes": ["Full", "Api", "RefreshToken"],
            "isPkceRequired": False,
            "isSecretRequiredForRefreshToken": False,
            "permittedUsersPolicyType": "AllSelfAuthorized",
            "refreshTokenPolicyType": "Infinite",
            "ipRelaxationPolicyType": "Bypass_2factor",
            "isOauthPluginEnabled": True,
            "isEnabled": True,
        }
    ]
    snapshot.datasets["oauth_tokens"].records.append(
        {
            "Id": "0Oa000000000099",
            "AppName": "Loose ECA",
            "UserId": "005USER00000001",
            "CreatedDate": "2026-01-01T00:00:00Z",
            "LastUsedDate": "2026-11-20T00:00:00Z",
            "UseCount": 1,
        }
    )
    report = analyze(
        snapshot,
        only=("INTEG-001", "INTEG-003", "INTEG-004", "INTEG-005"),
        now=WHEN,
        generated_at=GENERATED,
    )
    by_id = {item.rule_id: item for item in report.results}
    assert by_id["INTEG-001"].status == Status.FAIL
    assert by_id["INTEG-001"].findings[0].affected[0].type == "ExternalClientApplication"
    assert by_id["INTEG-003"].status == Status.FAIL
    assert by_id["INTEG-004"].status == Status.FAIL
    assert by_id["INTEG-004"].findings[0].severity == Severity.HIGH
    assert by_id["INTEG-004"].findings[0].evidence["distribution_state"] == "Local"
    assert by_id["INTEG-005"].status == Status.FAIL


def test_disabled_external_client_app_plugin_is_not_a_finding() -> None:
    snapshot = build_snapshot("hardened_org")
    snapshot.datasets["external_client_apps"].records = [
        {
            "fullName": "Off_Eca",
            "label": "Off ECA",
            "distributionState": "Local",
            "scopes": ["Full"],
            "isPkceRequired": False,
            "permittedUsersPolicyType": "AllSelfAuthorized",
            "refreshTokenPolicyType": "Infinite",
            "ipRelaxationPolicyType": "Bypass",
            "isOauthPluginEnabled": False,
            "isEnabled": True,
        }
    ]
    report = analyze(snapshot, only=("INTEG-003", "INTEG-004"), now=WHEN, generated_at=GENERATED)
    assert all(item.status == Status.PASS for item in report.results)


def test_unreadable_connected_app_does_not_hide_a_weak_external_client_app() -> None:
    snapshot = build_snapshot("insecure_org")
    current = snapshot.datasets["connected_apps_metadata"]
    snapshot.datasets["connected_apps_metadata"] = current.model_copy(
        update={
            "status": "error",
            "reason": "UNKNOWN_EXCEPTION: An unexpected error occurred",
            "records": [],
            "failures": ["CPQIntegrationUserApp"],
            "failed_names": ["CPQIntegrationUserApp:UNKNOWN_EXCEPTION"],
        }
    )
    report = analyze(snapshot, only=("INTEG-004", "INTEG-005"), now=WHEN, generated_at=GENERATED)
    by_id = {item.rule_id: item for item in report.results}
    assert by_id["INTEG-004"].status == Status.FAIL
    assert by_id["INTEG-004"].findings[0].evidence["partial_data"].startswith("partial data:")
    assert by_id["INTEG-005"].status == Status.FAIL


def test_unreadable_connected_app_is_not_a_pass_when_nothing_else_is_weak() -> None:
    snapshot = build_snapshot("hardened_org")
    current = snapshot.datasets["connected_apps_metadata"]
    snapshot.datasets["connected_apps_metadata"] = current.model_copy(
        update={
            "status": "error",
            "reason": "UNKNOWN_EXCEPTION: An unexpected error occurred",
            "records": [],
            "failures": ["CPQIntegrationUserApp"],
            "failed_names": ["CPQIntegrationUserApp:UNKNOWN_EXCEPTION"],
        }
    )
    report = analyze(snapshot, only=("INTEG-004", "INTEG-005"), now=WHEN, generated_at=GENERATED)
    for result in report.results:
        assert result.status == Status.NOT_EVALUATED
        assert result.reason is not None
        assert result.reason.startswith("partial data:")


def test_both_oauth_metadata_datasets_missing_is_not_evaluated() -> None:
    snapshot = build_snapshot("insecure_org")
    for name in ("connected_apps_metadata", "external_client_apps"):
        current = snapshot.datasets[name]
        snapshot.datasets[name] = current.model_copy(
            update={"status": "unavailable", "reason": "NOT_FOUND", "records": [], "failed_names": []}
        )
    report = analyze(snapshot, only=("INTEG-004", "INTEG-005"), now=WHEN, generated_at=GENERATED)
    for result in report.results:
        assert result.status == Status.NOT_EVALUATED
        assert result.reason is not None
        assert result.reason.startswith("not evaluated; missing dataset")
        assert "connected_apps_metadata" in result.reason
        assert "external_client_apps" in result.reason
