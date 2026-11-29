"""Doctor names the missing permission or feature, and the MFA flag is exact."""

from __future__ import annotations

from pathlib import Path

import defusedxml.ElementTree as ET

from sfsec.collect.datasets import load_datasets
from sfsec.collect.datasets.special import _capability_flags
from sfsec.collect.doctor import DoctorReport, _probe, unavailable_fix
from sfsec.collect.registry import all_datasets, get_dataset

PERMSET = (
    Path(__file__).resolve().parents[1]
    / "scanner-permset"
    / "force-app"
    / "main"
    / "default"
    / "permissionsets"
    / "SFSEC_Scanner.permissionset-meta.xml"
)
_EXPECTED = {
    "ApiEnabled",
    "AssignPermissionSets",
    "AssignTopics",
    "AuthorApex",
    "ConnectOrgToEnvironmentHub",
    "ConvertLeads",
    "CreateCustomizeDashboards",
    "CreateCustomizeFilters",
    "CreateCustomizeReports",
    "CreateDashboardFolders",
    "CreateReportFolders",
    "CreateTopics",
    "CustomizeApplication",
    "DelegatedTwoFactor",
    "DeleteTopics",
    "EditEvent",
    "EditMyDashboards",
    "EditMyReports",
    "EditPublicDocuments",
    "EditPublicFilters",
    "EditPublicTemplates",
    "EditTask",
    "EditTopics",
    "FreezeUsers",
    "ImportLeads",
    "ManageCategories",
    "ManageCustomPermissions",
    "ManageDashbdsInPubFolders",
    "ManageEncryptionKeys",
    "ManageInternalUsers",
    "ManageIpAddresses",
    "ManageLoginAccessPolicies",
    "ManageNetworks",
    "ManagePasswordPolicies",
    "ManageProfilesPermissionsets",
    "ManageReportsInPubFolders",
    "ManageRoles",
    "ManageSharing",
    "ManageTwoFactor",
    "ManageUsers",
    "ModifyAllData",
    "ModifyMetadata",
    "MonitorLoginHistory",
    "ResetPasswords",
    "RunReports",
    "SolutionImport",
    "TransferAnyEntity",
    "TransferAnyLead",
    "UseTeamReassignWizards",
    "ViewAllData",
    "ViewAllUsers",
    "ViewDataLeakageEvents",
    "ViewEventLogFiles",
    "ViewPlatformEvents",
    "ViewPublicDashboards",
    "ViewPublicReports",
    "ViewRoles",
    "ViewSetup",
}


class _Hidden:
    def describe_with_reason(self, sobject: str, tooling: bool = False) -> tuple[None, str]:
        del tooling
        return None, f"NOT_FOUND: {sobject} is not supported"


def test_every_unavailable_dataset_names_a_fix() -> None:
    load_datasets()
    client = _Hidden()
    for dataset in all_datasets():
        if dataset.source == "metadata":
            probe = _probe(client, dataset, set(), None)  # type: ignore[arg-type]
        else:
            probe = _probe(client, dataset, None, None)  # type: ignore[arg-type]
        if dataset.name == "org_limits":
            assert probe.status == "available"
            continue
        assert probe.status == "unavailable"
        assert probe.detail is not None
        assert "SFSEC_Scanner" in probe.detail
        assert "sf project deploy start -d scanner-permset" in probe.detail
        assert "sf org assign permset -n SFSEC_Scanner" in probe.detail
    mfa = _probe(client, get_dataset("mfa_methods"), None, None)  # type: ignore[arg-type]
    assert "PermissionsManageTwoFactor" in (mfa.detail or "")
    assert "ManageTwoFactor" in (mfa.detail or "")
    encryption = unavailable_fix("encryption_secrets", "Manage Encryption Keys", "NOT_FOUND")
    assert "Shield Platform Encryption not licensed" in encryption
    networks = unavailable_fix("networks", "View Setup and Configuration", "NOT_FOUND")
    assert "Experience Cloud" in networks
    rendered = DoctorReport(
        instance_url="https://example.test",
        api_version="62.0",
        username="ada@example.test",
        daily_remaining=1000,
        daily_max=15000,
        scanning_user={"has_modify_all_data": True, "has_view_setup": True, "has_manage_mfa_api": False},
        probes=[mfa],
    ).render()
    assert "PermissionsManageTwoFactor" in rendered
    assert "Manage MFA in API=no" in rendered


def test_scanner_permset_is_the_documented_list() -> None:
    root = ET.parse(PERMSET).getroot()
    names = {element.text for element in root.iter() if element.tag.endswith("name") and element.text}
    assert names == _EXPECTED
    assert "TwoFactorApi" not in names
    label = next(element.text for element in root.iter() if element.tag.endswith("label"))
    assert label == "SFSEC Scanner"


def test_force_two_factor_does_not_count_as_manage_mfa() -> None:
    fields = [
        {"name": "Id"},
        {"name": "IsOwnedByProfile"},
        {"name": "ProfileId"},
        {"name": "PermissionsModifyAllData"},
        {"name": "PermissionsViewSetup"},
        {"name": "PermissionsForceTwoFactor", "label": "Multi-Factor Authentication for User Interface Logins"},
        {"name": "PermissionsTwoFactorApi", "label": "Multi-Factor Authentication for API Logins"},
        {"name": "PermissionsManageTwoFactor", "label": "Manage Multi-Factor Authentication in API"},
    ]

    class Stub:
        def __init__(self, granted: bool) -> None:
            self.granted = granted

        def describe_with_reason(self, sobject: str, tooling: bool = False) -> tuple[dict[str, object], None]:
            del sobject, tooling
            return {"fields": fields}, None

        def query(self, soql: str) -> list[dict[str, object]]:
            if "PermissionSetAssignment" in soql:
                return [{"PermissionSetId": "0PS000000000001"}]
            return [
                {
                    "Id": "0PS000000000001",
                    "PermissionsForceTwoFactor": True,
                    "PermissionsTwoFactorApi": True,
                    "PermissionsManageTwoFactor": self.granted,
                    "PermissionsModifyAllData": False,
                    "PermissionsViewSetup": True,
                }
            ]

    user = {"Id": "005USER00000001", "ProfileId": "00eADMIN0000001"}
    denied, _ids, missing = _capability_flags(Stub(False), user)  # type: ignore[arg-type]
    assert denied["has_manage_mfa_api"] is False
    assert denied["has_view_setup"] is True
    assert "PermissionsManageTwoFactor" not in missing
    granted, _ids, _missing = _capability_flags(Stub(True), user)  # type: ignore[arg-type]
    assert granted["has_manage_mfa_api"] is True
