"""Rows that make every practices rule fail on the insecure fixture and pass on the hardened one."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

TRIGGER_LOGIC = "01q000000000002"
TRIGGER_OTHER = "01q000000000003"
APEX_HUGE = "01pHUGE00000001"
APEX_BULK = "01pBULK00000001"
APEX_FUTURE = "01pFUTURE000001"
APEX_CATCH = "01pCATCH0000001"
APEX_TEST = "01pTEST00000001"
APEX_DEBUG = "01pDEBUG0000001"
PAGE_OLD = "066000000000002"
PS_UNUSED = "0PSUNUSED000001"

_LIMITS = (
    "DataStorageMB",
    "FileStorageMB",
    "DailyApiRequests",
    "DailyAsyncApexExecutions",
    "DailyBulkApiBatches",
    "SingleEmail",
    "MassEmail",
    "HourlyPublishedPlatformEvents",
    "DailyDeliveredPlatformEvents",
)


def practice_datasets(insecure: bool, inactive_user: str) -> dict[str, list[dict[str, Any]]]:
    """New dataset keys. The factory merges this into the snapshot records."""
    return {
        "org_limits": _limits(insecure),
        "apex_org_wide_coverage": [{"Id": "000COV000000001", "PercentCovered": 40 if insecure else 90}],
        "apex_code_coverage": _coverage(insecure),
        "apex_test_results": _tests(insecure),
        "flows": _flows(insecure),
        "flow_metadata": _flow_metadata(insecure),
        "workflow_rules": _workflows(insecure),
        "validation_rules": _validation(insecure),
        "duplicate_rules": _duplicates(insecure),
        "field_definitions": _fields(insecure),
        "user_roles": _roles(11 if insecure else 1),
        "cron_triggers": _cron(insecure, inactive_user),
        "async_apex_jobs": _jobs(insecure),
        "domains": _domains(insecure),
        "data_skew": _skew(insecure),
        "permission_set_group_components": [],
    }


def extra_classes(insecure: bool, src: Callable[[str], str]) -> list[dict[str, Any]]:
    """Classes added to the insecure org. The hardened org keeps its one safe class."""
    if not insecure:
        return []
    return [
        _class(APEX_BULK, "SFSEC_Bulk", src("practices/soql_dml_loop.cls"), "62.0"),
        _class(APEX_FUTURE, "SFSEC_Future", src("practices/future_loop.cls"), "62.0"),
        _class(APEX_CATCH, "SFSEC_Catch", src("practices/empty_catch.cls"), "62.0"),
        _class(APEX_TEST, "SFSEC_Tests", src("practices/seealldata.cls"), "62.0"),
        _class(APEX_DEBUG, "SFSEC_Debug", src("practices/debug.cls"), "62.0"),
        {
            "Id": APEX_HUGE,
            "Name": "SFSEC_Huge",
            "Body": "public class SFSEC_Huge { }",
            "ApiVersion": "20.0",
            "Status": "Active",
            "LengthWithoutComments": 5_500_000,
        },
    ]


def extra_triggers(insecure: bool, src: Callable[[str], str]) -> list[dict[str, Any]]:
    """Two Account triggers on the insecure org. The hardened org keeps one empty trigger."""
    if not insecure:
        return []
    return [
        {
            "Id": TRIGGER_LOGIC,
            "Name": "SFSEC_Account_Logic",
            "Body": src("practices/trigger_logic.trigger"),
            "TableEnumOrId": "Account",
            "ApiVersion": "58.0",
            "Status": "Active",
        },
        {
            "Id": TRIGGER_OTHER,
            "Name": "SFSEC_Account_Other",
            "Body": "trigger SFSEC_Account_Other on Account (before update) { SFSEC_Handler.run(Trigger.new); }",
            "TableEnumOrId": "Account",
            "ApiVersion": "62.0",
            "Status": "Active",
        },
    ]


def extra_page(insecure: bool) -> list[dict[str, Any]]:
    """An old Visualforce page. The existing page stays on a current API version."""
    if not insecure:
        return []
    return [{"Id": PAGE_OLD, "Name": "SFSEC_Old", "Markup": "<apex:page>old</apex:page>", "ApiVersion": "20.0"}]


def extra_profiles() -> list[dict[str, Any]]:
    """Nineteen custom profiles with a tight login range. Cloned Admin makes twenty."""
    tight = [{"startAddress": "198.51.100.8", "endAddress": "198.51.100.20"}]
    return [
        {
            "fullName": f"SFSEC Custom {index:02d}",
            "userLicense": "Salesforce",
            "custom": True,
            "loginHours": {},
            "loginIpRanges": tight,
        }
        for index in range(1, 20)
    ]


def extra_objects() -> list[dict[str, Any]]:
    """179 private custom objects. Secret__c makes 180, which is 90 percent of the Enterprise cap."""
    return [
        {
            "QualifiedApiName": f"SFSEC_Obj_{index:03d}__c",
            "InternalSharingModel": "Private",
            "ExternalSharingModel": "Private",
            "IsCustomizable": True,
        }
        for index in range(179)
    ]


def unused_permset() -> dict[str, Any]:
    """A permission set nobody holds and that no group contains."""
    return {
        "Id": PS_UNUSED,
        "Name": "SFSEC_Unused",
        "Label": "SFSEC Unused",
        "Type": "Regular",
        "IsOwnedByProfile": False,
        "ProfileId": None,
        "Profile": None,
        "NamespacePrefix": None,
        "PermissionSetGroupId": None,
        "PermissionsModifyAllData": False,
        "PermissionsViewAllData": False,
        "PermissionsAuthorApex": False,
        "PermissionsManageUsers": False,
        "PermissionsPasswordNeverExpires": False,
        "PermissionsExportReport": False,
        "PermissionsApiEnabled": False,
        "PermissionsApiUserOnly": False,
        "PermissionsBypassMFAForUiLogins": False,
        "PermissionsViewAllUsers": False,
        "PermissionsAssignPermissionSets": False,
        "PermissionsManageProfilesPermissionsets": False,
        "PermissionsCustomizeApplication": False,
        "PermissionsViewSetup": False,
        "PermissionsViewAllForeignKeyNames": False,
    }


def _class(record_id: str, name: str, body: str, version: str) -> dict[str, Any]:
    return {
        "Id": record_id,
        "Name": name,
        "Body": body,
        "ApiVersion": version,
        "Status": "Active",
        "LengthWithoutComments": len(body),
    }


def _limits(insecure: bool) -> list[dict[str, Any]]:
    remaining = 5 if insecure else 90
    return [{"Name": name, "Max": 100, "Remaining": remaining} for name in _LIMITS]


def _coverage(insecure: bool) -> list[dict[str, Any]]:
    if insecure:
        return [
            {"ApexClassOrTriggerId": TRIGGER_LOGIC, "NumLinesCovered": 0, "NumLinesUncovered": 12},
            {"ApexClassOrTriggerId": APEX_BULK, "NumLinesCovered": 10, "NumLinesUncovered": 90},
        ]
    return [
        {"ApexClassOrTriggerId": "01pSAFE00000001", "NumLinesCovered": 80, "NumLinesUncovered": 20},
        {"ApexClassOrTriggerId": "01q000000000001", "NumLinesCovered": 4, "NumLinesUncovered": 1},
    ]


def _tests(insecure: bool) -> list[dict[str, Any]]:
    if insecure:
        return [
            {
                "kind": "run",
                "Id": "07M000000000001",
                "Status": "Completed",
                "MethodsFailed": 1,
                "MethodsCompleted": 2,
                "StartTime": "2026-11-28T09:00:00Z",
            },
            {
                "kind": "result",
                "Id": "07M000000000002",
                "Outcome": "Fail",
                "MethodName": "readsOrg",
                "Message": "assertion failed",
                "ApexClassId": APEX_TEST,
                "ApexTestRunResultId": "07M000000000001",
            },
        ]
    return [
        {
            "kind": "run",
            "Id": "07M000000000001",
            "Status": "Completed",
            "MethodsFailed": 0,
            "MethodsCompleted": 4,
            "StartTime": "2026-11-28T09:00:00Z",
        },
        {
            "kind": "result",
            "Id": "07M000000000002",
            "Outcome": "Pass",
            "MethodName": "checks",
            "ApexClassId": "01pSAFE00000001",
            "ApexTestRunResultId": "07M000000000001",
        },
    ]


def _flows(insecure: bool) -> list[dict[str, Any]]:
    if not insecure:
        return []
    rows: list[dict[str, Any]] = [
        _flow(
            "301000000000001",
            "Account After 1",
            "300def000000001",
            "AutoLaunchedFlow",
            62,
            "Account",
            "RecordAfterSave",
        ),
        _flow(
            "301000000000002",
            "Account After 2",
            "300def000000002",
            "AutoLaunchedFlow",
            62,
            "Account",
            "RecordAfterSave",
        ),
        _flow("301000000000003", "Account Process", "300def000000003", "Workflow", 49, None, None),
        _flow("301000000000004", "Old Flow", "300def000000004", "AutoLaunchedFlow", 30, None, None),
    ]
    for index in range(1, 12):
        rows.append(
            {
                "Id": f"3010000000001{index:02d}",
                "MasterLabel": "Clutter",
                "DefinitionId": "300def000000099",
                "Status": "Obsolete",
                "ProcessType": "AutoLaunchedFlow",
                "ApiVersion": 62,
                "ManageableState": "unmanaged",
                "VersionNumber": index,
            }
        )
    return rows


def _flow(
    record_id: str,
    label: str,
    definition: str,
    process: str,
    version: int,
    obj: str | None,
    trigger: str | None,
) -> dict[str, Any]:
    row: dict[str, Any] = {
        "Id": record_id,
        "MasterLabel": label,
        "DefinitionId": definition,
        "Status": "Active",
        "ProcessType": process,
        "ApiVersion": version,
        "ManageableState": "unmanaged",
        "VersionNumber": 1,
    }
    if obj is not None:
        row["object"] = obj
        row["TriggerType"] = trigger
        row["triggerType"] = trigger
    return row


def _flow_metadata(insecure: bool) -> list[dict[str, Any]]:
    cost = {"kind": "cost", "listed": 1 if insecure else 0, "read": 1 if insecure else 0, "cap": 25}
    if not insecure:
        return [cost]
    return [
        {
            "fullName": "Account_Loop",
            "label": "Account Loop",
            "processType": "AutoLaunchedFlow",
            "status": "Active",
            "apiVersion": 50,
            "triggerType": "RecordAfterSave",
            "object": "Account",
            "loops_with_dml": [{"loop": "Each", "element": "Create_It", "kind": "recordCreates"}],
            "missing_faults": [{"element": "Update_It", "kind": "recordUpdates"}],
        },
        cost,
    ]


def _workflows(insecure: bool) -> list[dict[str, Any]]:
    cost = {"kind": "cost", "listed": 1 if insecure else 0, "read": 1 if insecure else 0, "cap": 100}
    if not insecure:
        return [cost]
    return [{"fullName": "Account.SFSEC_Old_Rule", "active": True}, cost]


def _validation(insecure: bool) -> list[dict[str, Any]]:
    if not insecure:
        return [
            {
                "Id": "03d000000000001",
                "ValidationName": "Account_Required",
                "Active": True,
                "EntityDefinition": {"QualifiedApiName": "Account"},
            }
        ]
    return [
        {
            "Id": f"03d0000000000{index:02d}",
            "ValidationName": f"Old_{index}",
            "Active": False,
            "EntityDefinition": {"QualifiedApiName": "Account"},
        }
        for index in range(1, 12)
    ]


def _duplicates(insecure: bool) -> list[dict[str, Any]]:
    if insecure:
        return []
    return [
        {"Id": f"0Bm00000000000{index}", "DeveloperName": f"{name}_Dupe", "SobjectType": name, "IsActive": True}
        for index, name in enumerate(("Account", "Contact", "Lead"), start=1)
    ]


def _fields(insecure: bool) -> list[dict[str, Any]]:
    if not insecure:
        return [
            {
                "DurableId": f"Account.Kept_{index}__c",
                "QualifiedApiName": f"Kept_{index}__c",
                "EntityDefinition": {"QualifiedApiName": "Account"},
                "Description": "Kept",
                "InlineHelpText": "Kept",
            }
            for index in range(4)
        ]
    return [
        {
            "DurableId": f"Account.Field_{index:03d}__c",
            "QualifiedApiName": f"Field_{index:03d}__c",
            "EntityDefinition": {"QualifiedApiName": "Account"},
            "Description": None,
            "InlineHelpText": None,
        }
        for index in range(450)
    ]


def _roles(count: int) -> list[dict[str, Any]]:
    rows = []
    for index in range(count):
        record_id = f"00E0000000000{index:02d}"
        parent = None if index == 0 else f"00E0000000000{index - 1:02d}"
        rows.append({"Id": record_id, "Name": f"Role {index}", "ParentRoleId": parent})
    return rows


def _cron(insecure: bool, inactive_user: str) -> list[dict[str, Any]]:
    if not insecure:
        return []
    return [
        {
            "Id": "08e000000000001",
            "State": "WAITING",
            "OwnerId": inactive_user,
            "CronJobDetail": {"Name": "Nightly"},
        }
    ]


def _jobs(insecure: bool) -> list[dict[str, Any]]:
    if not insecure:
        return [_job(index, "Completed", "Queueable", 0) for index in range(6)]
    rows = [_job(index, "Completed", "Future", 0) for index in range(6)]
    rows.append(_job(6, "Failed", "BatchApex", 2))
    rows.append(_job(7, "Failed", "Queueable", 1))
    rows.append(_job(8, "Aborted", "ScheduledApex", 0))
    rows.append(_job(9, "Failed", "BatchApex", 1))
    rows.append(_job(10, "Failed", "TestRequest", 1))
    return rows


def _job(index: int, status: str, kind: str, errors: int) -> dict[str, Any]:
    return {
        "Id": f"7070000000000{index:02d}",
        "Status": status,
        "JobType": kind,
        "NumberOfErrors": errors,
        "CreatedDate": "2026-11-27T00:00:00Z",
    }


def _domains(insecure: bool) -> list[dict[str, Any]]:
    host = "customer.force.com" if insecure else "example.my.site.com"
    return [{"Id": "0I4000000000001", "Domain": host, "DomainType": "DNS"}]


def _skew(insecure: bool) -> list[dict[str, Any]]:
    cost = {"kind": "cost", "queries": 8, "cap": 20, "threshold": 10000, "errors": []}
    if not insecure:
        return [cost]
    return [
        {"kind": "ownership", "object": "Account", "parent_id": "005USER00000001", "count": 12000},
        {"kind": "account", "object": "Contact", "parent_id": "001ACCOUNT00001", "count": 15000},
        cost,
    ]
