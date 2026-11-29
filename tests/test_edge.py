"""Large-org queries, partial data, dates, config, and user classification."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
import respx

from sfsec.cli import cli
from sfsec.collect.datasets.special import MfaMethodsDataset, SharingModelsDataset
from sfsec.collect.soql import chunk_ids, namespace_clause
from sfsec.config import Config, Suppression, load_config
from sfsec.engine.models import Status
from sfsec.engine.runner import analyze
from sfsec.errors import ConfigError
from sfsec.rules.hc import _risk_name
from sfsec.rules.share import _access_kind, _bad_access
from sfsec.snapshot import (
    DatasetSnapshot,
    OrgInfo,
    ScanningUserInfo,
    Snapshot,
    SnapshotMeta,
    SnapshotOptions,
    load_snapshot,
)
from sfsec.timeutil import parse_datetime
from tests.conftest import INSTANCE, session_token
from tests.fake_org import FakeOrg

WHEN = datetime(2026, 11, 28, 10, 0, tzinfo=timezone.utc)
ROOT = Path(__file__).parent / "fixtures" / "snapshots"


def test_in_clauses_stay_under_the_url_budget() -> None:
    ids = [f"005{'A' * 12}{index:03d}"[:18] for index in range(800)]
    prefix = "SELECT Id FROM TwoFactorMethodsInfo WHERE UserId IN ("
    chunks = chunk_ids(ids, prefix=prefix, budget=12_000)
    assert len(chunks) > 1
    for chunk in chunks:
        query = prefix + ", ".join(f"'{value}'" for value in chunk) + ")"
        assert len(query) <= 12_000


def test_mfa_above_2000_rows_uses_user_id_chunks_not_offset() -> None:
    seen: list[str] = []

    class Client:
        def describe_with_reason(self, name: str, tooling: bool = False) -> tuple[dict[str, object], None]:
            del name, tooling
            return {"fields": [{"name": "UserId"}, {"name": "HasTotp"}]}, None

        def query_count(self, soql: str) -> int:
            del soql
            return 2500

        def query(self, soql: str, cap: int | None = None) -> list[dict[str, object]]:
            del cap
            seen.append(soql)
            return [{"UserId": "005USER00000001", "HasTotp": False}]

    ctx = type("Ctx", (), {})()
    ctx.max_records = 50_000
    ctx.results = {
        "users": DatasetSnapshot(
            status="ok",
            source="rest",
            records=[{"Id": "005USER00000001"}],
        )
    }
    dataset = MfaMethodsDataset().collect(Client(), ctx)  # type: ignore[arg-type]
    assert dataset.status == "ok"
    assert dataset.truncated is True
    assert seen
    assert all("OFFSET" not in query for query in seen)
    assert any(" IN (" in query for query in seen)


def test_entity_definition_reads_a_second_page() -> None:
    queries: list[str] = []

    class Client:
        def describe_with_reason(self, name: str, tooling: bool = False) -> tuple[dict[str, object], None]:
            del name, tooling
            names = [
                "QualifiedApiName",
                "InternalSharingModel",
                "ExternalSharingModel",
                "IsCustomizable",
                "IsCustomSetting",
            ]
            return {"fields": [{"name": item} for item in names]}, None

        def tooling_query(self, soql: str) -> list[dict[str, object]]:
            queries.append(soql)
            if "QualifiedApiName >" not in soql:
                return [
                    {
                        "QualifiedApiName": f"Obj{index:03d}",
                        "InternalSharingModel": "Private",
                        "ExternalSharingModel": "Private",
                        "IsCustomizable": True,
                    }
                    for index in range(200)
                ]
            return [
                {
                    "QualifiedApiName": "Obj200",
                    "InternalSharingModel": "Read",
                    "ExternalSharingModel": "Private",
                    "IsCustomizable": True,
                }
            ]

    ctx = type("Ctx", (), {"max_records": 50_000})()
    dataset = SharingModelsDataset().collect(Client(), ctx)  # type: ignore[arg-type]
    assert dataset.status == "ok"
    assert len(queries) == 2
    assert "QualifiedApiName >" in queries[1]
    assert len(dataset.records) == 201


def test_truncated_dataset_is_named_in_finding_evidence() -> None:
    snapshot = load_snapshot(ROOT / "insecure_org.json")
    snapshot.datasets["users"].truncated = True
    report = analyze(snapshot, only=("PRIV-001",), now=WHEN, generated_at=WHEN)
    result = next(item for item in report.results if item.rule_id == "PRIV-001")
    assert result.status == Status.FAIL
    assert result.findings[0].evidence["partial_data"] == "partial data: users"


def test_unlicensed_features_are_not_evaluated(tmp_path: Path) -> None:
    del tmp_path
    snapshot = load_snapshot(ROOT / "insecure_org.json")
    for name in (
        "networks",
        "sites",
        "encryption_secrets",
        "event_log_files",
        "health_check",
        "health_check_risks",
        "mfa_methods",
    ):
        snapshot.datasets[name] = DatasetSnapshot(
            status="unavailable",
            source="rest",
            reason="NOT_FOUND",
            records=[],
        )
    report = analyze(snapshot, now=WHEN, generated_at=WHEN)
    by_id = {item.rule_id: item for item in report.results}
    assert by_id["GUEST-001"].status == Status.NOT_EVALUATED
    assert "Experience Cloud" in (by_id["GUEST-001"].reason or "")
    assert by_id["AUTH-001"].status == Status.NOT_EVALUATED
    assert "TwoFactorMethodsInfo" in (by_id["AUTH-001"].reason or "")
    assert by_id["HC-001"].status == Status.NOT_EVALUATED
    assert "Modify All Data" in (by_id["HC-001"].reason or "")
    assert by_id["DATA-003"].status == Status.NOT_EVALUATED
    assert "Shield Platform Encryption not licensed" in (by_id["DATA-003"].reason or "")
    assert "NOT_FOUND" not in (by_id["DATA-003"].reason or "")
    assert all(item.status != Status.ERROR for item in report.results)


def test_salesforce_datetimes_and_no_wall_clock_in_rules() -> None:
    expected = datetime(2026, 11, 28, 10, 0, tzinfo=timezone.utc)
    assert parse_datetime("2026-11-28T10:00:00.000+0000") == expected
    assert parse_datetime("2026-11-28T10:00:00Z") == expected
    assert parse_datetime("2026-11-28") == datetime(2026, 11, 28, tzinfo=timezone.utc)
    rules = Path("src/sfsec/rules")
    for path in rules.glob("*.py"):
        assert "datetime.now" not in path.read_text(encoding="utf-8")


def test_namespace_clause_includes_the_org_namespace() -> None:
    assert namespace_clause("NamespacePrefix", "Acme") == "(NamespacePrefix = null OR NamespacePrefix = 'Acme')"
    assert namespace_clause("NamespacePrefix", "bad-name") == "NamespacePrefix = null"
    assert namespace_clause("NamespacePrefix", None) == "NamespacePrefix = null"


def test_config_rejects_unsafe_yaml_unknown_keys_and_bad_severities(tmp_path: Path) -> None:
    tagged = tmp_path / "tagged.yaml"
    tagged.write_text("!!python/object/apply:os.system ['echo']\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(tagged)
    unknown = tmp_path / "unknown.yaml"
    unknown.write_text("not_a_real_key: 1\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(unknown)
    severity = tmp_path / "severity.yaml"
    severity.write_text("rules:\n  severity_overrides:\n    HC-001: banana\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(severity)


def test_unknown_suppression_and_foreign_baseline_warn_without_stopping() -> None:
    snapshot = load_snapshot(ROOT / "hardened_org.json")
    config = Config(suppressions=[Suppression(rule="NO-SUCH", reason="stale")])
    report = analyze(snapshot, config, now=WHEN, generated_at=WHEN)
    assert any("unknown rule NO-SUCH" in warning for warning in report.warnings)
    previous = report.model_copy(deep=True)
    previous.meta.org_id = "00DOTHERORG0001"
    previous.meta.tool_version = "1.2.3"
    compared = analyze(snapshot, baseline=previous, now=WHEN, generated_at=WHEN)
    assert compared.diff is not None
    assert any("different org" in warning for warning in compared.warnings)
    assert any("1.x" in warning and "0.x" in warning for warning in compared.warnings)
    assert "00DOTHERORG0001" not in " ".join(compared.warnings)
    assert snapshot.meta.org.id not in " ".join(compared.warnings)


def test_owd_and_health_check_values() -> None:
    assert _access_kind("ControlledByLeadOrContact") == "controlledbyleadorcontact"
    assert _bad_access("controlledbyleadorcontact", True) is False
    assert _bad_access("readwritetransfer", False) is True
    assert _bad_access("private", False) is False
    assert _bad_access("fullaccess", True) is True
    assert _risk_name({"RiskType": "High Risk"}) == "HIGH_RISK"
    assert _risk_name({"SettingRiskCategory": "MEDIUM-RISK"}) == "MEDIUM_RISK"
    assert _risk_name({"risk": "Meets Standard"}) == "MEETS_STANDARD"


def test_user_classification_skips_inactive_external_and_integration_users() -> None:
    snapshot = _users_snapshot()
    report = analyze(snapshot, only=("AUTH-001", "AUTH-002"), now=WHEN, generated_at=WHEN)
    by_id = {item.rule_id: item for item in report.results}
    auth = by_id["AUTH-001"]
    assert auth.status == Status.FAIL
    names = [item.name for finding in auth.findings for item in finding.affected]
    assert "Ada Standard" in names
    assert "雪" * 40 in names
    assert "Frozen Admin" in names
    assert "Chatter Only" not in names
    assert "Guest User" not in names
    assert "SSO User" not in names
    assert "API Only" not in names
    assert "Integration Licence" not in names
    assert "Inactive Standard" not in names
    admins = [item.name for finding in by_id["AUTH-002"].findings for item in finding.affected]
    assert admins == ["Frozen Admin"]


def test_scan_strict_exits_3_and_still_writes_a_report(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from click.testing import CliRunner

    monkeypatch.setenv("SFSEC_ACCESS_TOKEN", session_token())
    destination = tmp_path / "limited"
    org = FakeOrg(daily_limit_after_org=True)
    with respx.mock(assert_all_called=False) as router:
        router.route(url__startswith=INSTANCE).mock(side_effect=org.handle)
        result = CliRunner().invoke(
            cli,
            [
                "scan",
                "--instance-url",
                INSTANCE,
                "--allow-custom-host",
                "--strict",
                "--format",
                "json",
                "--out",
                str(destination),
                "--no-source",
            ],
        )
    assert result.exit_code == 3, result.output
    report = json.loads((destination / "report.json").read_text(encoding="utf-8"))
    assert "score" in report


def _users_snapshot() -> Snapshot:
    users = [
        _user("005USER00000001", "Ada Standard", "Standard", "00eSTD000000001"),
        _user("005USER00000002", "Inactive Standard", "Standard", "00eADMIN0000001", active=False),
        _user("005USER00000003", "Chatter Only", "CsnOnly", "00eCHAT00000001"),
        _user("005USER00000004", "Guest User", "Guest", "00eGUEST0000001"),
        _user("005USER00000005", "SSO User", "Standard", "00eSTD000000001", federation="sso-user"),
        _user("005USER00000006", "API Only", "Standard", "00eAPI000000001"),
        _user("005USER00000007", "Integration Licence", "Standard", "00eINT000000001", integration=True),
        _user("005USER00000008", "Frozen Admin", "Standard", "00eADMIN0000001"),
        _user("005USER00000009", "雪" * 40, "Standard", "00eSTD000000001"),
    ]
    permsets = [
        {
            "Id": "0PSSTD000000001",
            "IsOwnedByProfile": True,
            "ProfileId": "00eSTD000000001",
            "Name": "Standard",
        },
        {
            "Id": "0PSAPI000000001",
            "IsOwnedByProfile": True,
            "ProfileId": "00eAPI000000001",
            "PermissionsApiUserOnly": True,
            "Name": "API",
        },
        {
            "Id": "0PSADMIN0000001",
            "IsOwnedByProfile": True,
            "ProfileId": "00eADMIN0000001",
            "PermissionsModifyAllData": True,
            "Name": "Admin",
        },
        {
            "Id": "0PSEMPTY0000001",
            "IsOwnedByProfile": False,
            "PermissionsModifyAllData": True,
            "Name": "Unused",
        },
    ]
    datasets = {
        "users": DatasetSnapshot(status="ok", source="rest", records=users),
        "permission_sets": DatasetSnapshot(status="ok", source="rest", records=permsets),
        "permission_set_assignments": DatasetSnapshot(status="ok", source="rest", records=[]),
        "mfa_methods": DatasetSnapshot(status="ok", source="rest", records=[]),
        "user_logins": DatasetSnapshot(
            status="ok",
            source="rest",
            records=[{"UserId": "005USER00000008", "IsFrozen": True}],
        ),
    }
    return Snapshot(
        schema_version=1,
        meta=SnapshotMeta(
            tool_version="0.1.0",
            api_version="62.0",
            collected_at="2026-11-28T10:00:00Z",
            org=OrgInfo(id="00DFAKEORG001", name="Example", is_sandbox=True),
            scanning_user=ScanningUserInfo(id="005USER00000001"),
            options=SnapshotOptions(),
        ),
        datasets=datasets,
    )


def _user(
    user_id: str,
    name: str,
    user_type: str,
    profile_id: str,
    *,
    active: bool = True,
    federation: str | None = None,
    integration: bool = False,
) -> dict[str, object]:
    profile: dict[str, object] = {"Name": name}
    if integration:
        profile["UserLicense"] = {"Name": "Salesforce Integration"}
    return {
        "Id": user_id,
        "Username": name,
        "Name": name,
        "IsActive": active,
        "UserType": user_type,
        "ProfileId": profile_id,
        "Profile": profile,
        "FederationIdentifier": federation,
    }
