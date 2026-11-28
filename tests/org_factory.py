"""Build the three phase-1 snapshot fixtures.

Records are the post-collection shape: attributes already removed, public-link
URLs already host-only, and health-check risks already carrying ``risk``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sfsec.collect.datasets import load_datasets
from sfsec.collect.registry import all_datasets
from sfsec.snapshot import (
    DatasetSnapshot,
    OrgInfo,
    ScanningUserInfo,
    Snapshot,
    SnapshotMeta,
    SnapshotOptions,
    snapshot_json,
)

ORG_ID = "00DFAKEORG001"
USER_A = "005USER00000001"
USER_B = "005USER00000002"
USER_C = "005USER00000003"
USER_D = "005USER00000004"
USER_E = "005USER00000005"
GUEST_USER = "005GUEST0000001"
PROFILE_ADMIN = "00eADMIN0000001"
PROFILE_STD = "00eSTD000000001"
PROFILE_GUEST = "00eGUEST0000001"
PS_A = "0PSMAD000000001"
PS_B = "0PSMAD000000002"
PS_C = "0PSMAD000000003"
PS_D = "0PSMAD000000004"
PS_STD = "0PSSTD000000001"
PS_GUEST = "0PSGUEST0000001"
OBJ_GUEST = "110GUEST0000001"
OBJ_SAFE = "110SAFE00000001"
REMOTE_UNSAFE = "0rpUNSAFE000001"
REMOTE_HTTP = "0rpHTTP00000001"
REMOTE_OK = "0rpHTTPS0000001"
CERT_SOON = "0P1SOON00000001"
CERT_OK = "0P1GOOD00000001"
APEX_LEAK = "01pLEAK00000001"
APEX_SAFE = "01pSAFE00000001"
CONTENT_OPEN = "05DOPEN00000001"
CONTENT_SAFE = "05DSAFE00000001"
COLLECTED_AT = "2026-11-28T10:00:00Z"

LOW_UNAVAILABLE = {
    "health_check": "INSUFFICIENT_ACCESS: Modify All Data is required",
    "health_check_risks": "INSUFFICIENT_ACCESS: Modify All Data is required",
    "mfa_methods": "INSUFFICIENT_ACCESS: Manage Multi-Factor Authentication in API is required",
    "setup_audit_trail": "INSUFFICIENT_ACCESS: View Setup and Configuration is required",
    "profiles_metadata": "INSUFFICIENT_ACCESS: metadata type is not visible",
    "sharing_rules": "INSUFFICIENT_ACCESS: metadata type is not visible",
    "connected_apps_metadata": "INSUFFICIENT_ACCESS: metadata type is not visible",
    "cors_origins": "INSUFFICIENT_ACCESS: metadata type is not visible",
    "saml_sso": "INSUFFICIENT_ACCESS: metadata type is not visible",
    "apex_classes": "INSUFFICIENT_ACCESS: source is not visible",
    "apex_triggers": "INSUFFICIENT_ACCESS: source is not visible",
    "visualforce_pages": "INSUFFICIENT_ACCESS: source is not visible",
    "visualforce_components": "INSUFFICIENT_ACCESS: source is not visible",
    "aura_sources": "INSUFFICIENT_ACCESS: source is not visible",
    "lwc_sources": "INSUFFICIENT_ACCESS: source is not visible",
}

_LEAK_APEX = """public without sharing class Leak {
    @AuraEnabled
    public static String go() {
        String password = 'hunter2secret';
        String access = 'AKIAEXAMPLEKEY000000';
        return access;
    }
}
"""

_SAFE_APEX = """public with sharing class Safe {
    public static String go() {
        return 'ok';
    }
}
"""


def build_snapshot(kind: str) -> Snapshot:
    """Return a schema v1 snapshot for insecure_org, hardened_org, or low_privilege_user."""
    if kind not in {"insecure_org", "hardened_org", "low_privilege_user"}:
        raise ValueError(kind)
    load_datasets()
    records = _records(kind)
    datasets: dict[str, DatasetSnapshot] = {}
    for dataset in all_datasets():
        reason = LOW_UNAVAILABLE.get(dataset.name) if kind == "low_privilege_user" else None
        if reason:
            datasets[dataset.name] = DatasetSnapshot(
                status="unavailable",
                reason=reason,
                source=dataset.source,  # type: ignore[arg-type]
                query=None,
                records=[],
            )
            continue
        rows = records[dataset.name]
        datasets[dataset.name] = DatasetSnapshot(
            status="ok",
            source=dataset.source,  # type: ignore[arg-type]
            query=None if dataset.source == "metadata" else f"SELECT Id FROM {dataset.sobject or dataset.name}",
            records=rows,
        )
    return Snapshot(
        schema_version=1,
        meta=SnapshotMeta(
            tool_version="0.1.0",
            api_version="62.0",
            collected_at=COLLECTED_AT,
            org=OrgInfo(
                id=ORG_ID,
                name="Example Org",
                edition="Developer Edition",
                is_sandbox=False,
                instance="NA1",
                namespace=None,
            ),
            scanning_user=ScanningUserInfo(
                id=USER_A,
                username="ada@example.test",
                profile="System Administrator",
                has_modify_all_data=True,
                has_view_setup=True,
                has_manage_mfa_api=False,
            ),
            api_calls=87,
            options=SnapshotOptions(include_source=kind != "low_privilege_user", redact_pii=False),
        ),
        datasets=datasets,
    )


def write_fixtures(directory: Path) -> None:
    """Write the three committed snapshots. Keys are sorted."""
    directory.mkdir(parents=True, exist_ok=True)
    for kind in ("insecure_org", "hardened_org", "low_privilege_user"):
        text = snapshot_json(build_snapshot(kind))
        (directory / f"{kind}.json").write_text(text, encoding="utf-8")


def _records(kind: str) -> dict[str, list[dict[str, Any]]]:
    insecure = kind == "insecure_org"
    users = _users(insecure)
    permsets = _permsets(insecure)
    return {
        "organization": [_organization()],
        "scanning_user": [_scanning_user()],
        "health_check": [{"Id": "0HC000000000001", "Score": 40 if insecure else 92, "DurableId": "hc-1"}],
        "health_check_risks": [
            {
                "DurableId": "risk-session",
                "RiskType": "HIGH_RISK" if insecure else "MEETS_STANDARD",
                "Setting": "SessionTimeout",
                "SettingGroup": "SessionSettings",
                "OrgValue": "24" if insecure else "2",
                "StandardValue": "2",
                "risk": "HIGH_RISK" if insecure else "MEETS_STANDARD",
            }
        ],
        "users": users,
        "user_logins": [{"UserId": USER_A, "IsFrozen": False, "IsPasswordLocked": False}],
        "permission_sets": permsets,
        "permission_set_assignments": [
            {"Id": "0Pa000000000001", "AssigneeId": USER_A, "PermissionSetId": PS_A, "PermissionSetGroupId": None}
        ],
        "object_permissions": _object_permissions(insecure),
        "field_permissions_guest": [
            {
                "ParentId": PS_GUEST,
                "SobjectType": "Account",
                "Field": "Account.Name",
                "PermissionsRead": True,
                "PermissionsEdit": insecure,
            }
        ],
        "setup_entity_access": [
            {"ParentId": PS_A, "SetupEntityId": APEX_LEAK if insecure else APEX_SAFE, "SetupEntityType": "ApexClass"}
        ],
        "mfa_methods": [{"UserId": USER_A, "HasTotp": True, "HasSalesforceAuthenticator": not insecure}],
        "login_history": [
            {
                "UserId": USER_A,
                "LoginTime": "2026-11-27T09:00:00Z",
                "LoginType": "Application",
                "Status": "Success",
                "SourceIp": "203.0.113.10",
                "Application": "Browser",
                "TlsProtocol": "TLS 1.2",
            }
        ],
        "setup_audit_trail": [
            {
                "Id": "0At000000000001",
                "Action": "changedpassword",
                "Section": "Manage Users",
                "Display": "Changed password policy",
                "CreatedDate": "2026-11-01T00:00:00Z",
                "CreatedById": USER_A,
                "CreatedBy": {"Username": "ada@example.test"},
                "DelegateUser": None,
            }
        ],
        "security_settings": [_security(insecure)],
        "profiles_metadata": [
            {
                "fullName": "Admin",
                "userLicense": "Salesforce",
                "custom": False,
                "loginHours": {},
                "loginIpRanges": [{"startAddress": "198.51.100.8", "endAddress": "198.51.100.20"}],
            }
        ],
        "sharing_models": [
            {
                "QualifiedApiName": "Account",
                "InternalSharingModel": "Private",
                "ExternalSharingModel": "Private",
                "IsCustomizable": True,
            }
        ],
        "sharing_rules": [
            {
                "fullName": "Account.Team",
                "sharingCriteriaRules": [
                    {
                        "fullName": "Team",
                        "label": "Team",
                        "accessLevel": "Read",
                        "sharedTo": {"allInternalUsers": True},
                        "booleanFilter": None,
                        "description": "Internal read",
                        "criteriaItems": [{"field": "Name", "operation": "equals", "value": "Example"}],
                    }
                ],
                "sharingOwnerRules": [],
                "sharingGuestRules": [],
            }
        ],
        "sites": [
            {
                "Id": "0DM000000000001",
                "Name": "Customer",
                "Subdomain": "customer",
                "UrlPathPrefix": "customer",
                "Status": "Active",
                "SiteType": "ChatterNetwork",
                "GuestUserId": GUEST_USER,
                "MasterLabel": "Customer",
            }
        ],
        "networks": [
            {
                "Id": "0DB000000000001",
                "Name": "Customer",
                "Status": "Live",
                "UrlPathPrefix": "customer",
                "OptionsGuestFileAccessEnabled": insecure,
            }
        ],
        "connected_apps": [
            {
                "Id": "0H4000000000001",
                "Name": "Example App",
                "OptionsAllowAdminApprovedUsersOnly": not insecure,
                "StartUrl": "https://app.example.test",
            }
        ],
        "connected_apps_metadata": [
            {
                "fullName": "Example_App",
                "oauthConfig": {
                    "scopes": ["Api", "RefreshToken"],
                    "isAdminApproved": not insecure,
                    "callbackUrl": "https://app.example.test/callback",
                    "isSecretRequiredForRefreshToken": True,
                    "isPkceRequired": not insecure,
                },
                "oauthPolicy": {"ipRelaxation": "ENFORCE", "refreshTokenPolicy": "infinite"},
            }
        ],
        "oauth_tokens": [
            {
                "Id": "0Oa000000000001",
                "AppName": "Example App",
                "UserId": USER_A,
                "CreatedDate": "2026-01-01T00:00:00Z",
                "LastUsedDate": "2026-11-01T00:00:00Z",
                "UseCount": 4,
            }
        ],
        "remote_sites": _remote_sites(insecure),
        "csp_trusted_sites": [
            {
                "Id": "0cs000000000001",
                "DeveloperName": "App",
                "EndpointUrl": "https://app.example.test",
                "IsActive": True,
                "Context": "All",
                "IsApplicableToConnectSrc": True,
            }
        ],
        "cors_origins": [{"fullName": "https://app.example.test", "urlPattern": "https://app.example.test"}],
        "named_credentials": [
            {
                "Id": "0XA000000000001",
                "DeveloperName": "Billing",
                "Endpoint": "https://billing.example.test",
                "PrincipalType": "NamedUser",
                "NamespacePrefix": None,
            }
        ],
        "certificates": [_certificate(insecure)],
        "saml_sso": [
            {
                "fullName": "ExampleSSO",
                "issuer": "https://idp.example.test",
                "samlVersion": "SAML 2.0",
                "requestSignatureMethod": "RSA-SHA256",
            }
        ],
        "auth_providers": [
            {
                "Id": "0SO000000000001",
                "DeveloperName": "ExampleAuth",
                "ProviderType": "OpenIdConnect",
                "RegistrationHandlerId": None,
                "ExecutionUserId": USER_A,
            }
        ],
        "installed_packages": [
            {
                "Id": "0A3000000000001",
                "SubscriberPackage": {"NamespacePrefix": "ex", "Name": "Example Package"},
                "SubscriberPackageVersion": {"Name": "1.2", "MajorVersion": "1", "MinorVersion": "2"},
            }
        ],
        "apex_classes": [_apex(insecure)],
        "apex_triggers": [
            {
                "Id": "01q000000000001",
                "Name": "AccountTrigger",
                "Body": "trigger AccountTrigger on Account (before insert) { }",
                "TableEnumOrId": "Account",
                "ApiVersion": "62.0",
            }
        ],
        "visualforce_pages": [
            {"Id": "066000000000001", "Name": "Hello", "Markup": "<apex:page>hello</apex:page>", "ApiVersion": "62.0"}
        ],
        "visualforce_components": [
            {"Id": "099000000000001", "Name": "Box", "Markup": "<apex:component>box</apex:component>"}
        ],
        "aura_sources": [
            {
                "Id": "0Ad000000000001",
                "DefType": "CONTROLLER",
                "Source": "({ doInit: function(cmp) {} })",
                "AuraDefinitionBundle": {"DeveloperName": "Example"},
            }
        ],
        "lwc_sources": [
            {
                "Id": "0Rd000000000001",
                "FilePath": "lwc/example/example.js",
                "Source": "export default class Example {}",
                "LightningComponentBundle": {"DeveloperName": "example"},
            }
        ],
        "trace_flags": [
            {
                "Id": "7tf000000000001",
                "TracedEntityId": USER_A,
                "LogType": "USER_DEBUG",
                "StartDate": "2026-11-01T00:00:00Z",
                "ExpirationDate": "2026-11-02T00:00:00Z",
                "DebugLevelId": "7dl000000000001",
            }
        ],
        "content_distributions": [_content(insecure)],
        "public_documents": [{"Id": "015000000000001", "Name": "Logo", "Type": "png", "FolderId": "00l000000000001"}],
        "event_log_files": [{"count": 4 if insecure else 12}],
        "transaction_security_policies": [
            {
                "Id": "0TP000000000001",
                "DeveloperName": "BlockExport",
                "State": "Enabled" if not insecure else "Disabled",
                "Type": "ReportEvent",
                "Action": "Block",
            }
        ],
        "encryption_secrets": [{"Id": "0TS000000000001", "Type": "Data", "Status": "Active"}],
    }


def _organization() -> dict[str, Any]:
    return {
        "Id": ORG_ID,
        "Name": "Example Org",
        "OrganizationType": "Developer Edition",
        "IsSandbox": False,
        "InstanceName": "NA1",
        "NamespacePrefix": None,
        "DefaultAccountAccess": "None",
        "DefaultContactAccess": "ControlledByParent",
        "DefaultOpportunityAccess": "None",
        "DefaultLeadAccess": "None",
        "DefaultCaseAccess": "None",
        "TrialExpirationDate": None,
    }


def _scanning_user() -> dict[str, Any]:
    return {
        "Id": USER_A,
        "Username": "ada@example.test",
        "Name": "Ada Example",
        "Email": "ada@example.test",
        "IsActive": True,
        "UserType": "Standard",
        "ProfileId": PROFILE_ADMIN,
        "Profile": {"Name": "System Administrator", "UserType": "Standard"},
        "has_modify_all_data": True,
        "has_view_setup": True,
        "has_manage_mfa_api": False,
        "permission_set_ids": [PS_A],
    }


def _users(insecure: bool) -> list[dict[str, Any]]:
    recent = "2026-11-20T10:00:00Z"
    stale = "2020-01-15T00:00:00Z"
    rows = [
        _user(USER_A, "ada@example.test", PROFILE_ADMIN, recent, "Standard"),
        _user(USER_B, "bea@example.test", PROFILE_ADMIN, recent, "Standard"),
        _user(USER_C, "cy@example.test", PROFILE_ADMIN, recent, "Standard"),
        _user(
            USER_D,
            "dee@example.test",
            PROFILE_ADMIN if insecure else PROFILE_STD,
            stale if insecure else recent,
            "Standard",
        ),
        _user(USER_E, "eli@example.test", PROFILE_STD, recent, "Standard"),
        _user(GUEST_USER, "guest@example.test", PROFILE_GUEST, None if insecure else recent, "Guest"),
    ]
    return rows


def _user(user_id: str, username: str, profile_id: str, last_login: str | None, user_type: str) -> dict[str, Any]:
    return {
        "Id": user_id,
        "Username": username,
        "Name": username.split("@", 1)[0],
        "Email": username,
        "IsActive": True,
        "UserType": user_type,
        "ProfileId": profile_id,
        "Profile": {"Name": "Guest" if user_type == "Guest" else "System Administrator", "UserType": user_type},
        "LastLoginDate": last_login,
        "CreatedDate": "2024-01-01T00:00:00Z",
    }


def _permsets(insecure: bool) -> list[dict[str, Any]]:
    rows = [
        _profile_permset(PS_A, PROFILE_ADMIN, "Admin", mad=True),
        _profile_permset(PS_B, PROFILE_ADMIN, "Admin", mad=True),
        _profile_permset(PS_C, PROFILE_ADMIN, "Admin", mad=True),
    ]
    if insecure:
        rows.append(_profile_permset(PS_D, PROFILE_ADMIN, "Admin", mad=True))
    else:
        rows.append(_profile_permset(PS_STD, PROFILE_STD, "Standard", mad=False))
    rows.append(_profile_permset(PS_GUEST, PROFILE_GUEST, "Guest User", mad=False, user_type="Guest"))
    return rows


def _profile_permset(
    perm_id: str,
    profile_id: str,
    label: str,
    *,
    mad: bool,
    user_type: str = "Standard",
) -> dict[str, Any]:
    return {
        "Id": perm_id,
        "Name": label.replace(" ", "_"),
        "Label": label,
        "Type": "Regular",
        "IsOwnedByProfile": True,
        "ProfileId": profile_id,
        "Profile": {"Name": label, "UserType": user_type},
        "PermissionsModifyAllData": mad,
        "PermissionsViewSetup": user_type != "Guest",
    }


def _object_permissions(insecure: bool) -> list[dict[str, Any]]:
    if insecure:
        return [
            {
                "Id": OBJ_GUEST,
                "ParentId": PS_GUEST,
                "SobjectType": "Account",
                "PermissionsRead": True,
                "PermissionsCreate": False,
                "PermissionsEdit": True,
                "PermissionsDelete": False,
                "PermissionsViewAllRecords": False,
                "PermissionsModifyAllRecords": False,
            }
        ]
    return [
        {
            "Id": OBJ_SAFE,
            "ParentId": PS_GUEST,
            "SobjectType": "Task",
            "PermissionsRead": True,
            "PermissionsCreate": False,
            "PermissionsEdit": False,
            "PermissionsDelete": False,
            "PermissionsViewAllRecords": False,
            "PermissionsModifyAllRecords": False,
        }
    ]


def _security(insecure: bool) -> dict[str, Any]:
    flag = not insecure
    return {
        "fullName": "Security",
        "sessionSettings": {"enableCSRFOnGet": flag, "enableCSRFOnPost": flag},
        "passwordPolicies": {"minimumPasswordLength": "8" if insecure else "12"},
        "networkAccess": {"ipRanges": [{"start": "203.0.113.10", "end": "203.0.113.20"}]},
    }


def _remote_sites(insecure: bool) -> list[dict[str, Any]]:
    if not insecure:
        return [
            {
                "Id": REMOTE_OK,
                "SiteName": "Billing",
                "EndpointUrl": "https://billing.example.test",
                "IsActive": True,
                "DisableProtocolSecurity": False,
                "Description": "Billing API",
            }
        ]
    return [
        {
            "Id": REMOTE_UNSAFE,
            "SiteName": "Unsafe",
            "EndpointUrl": "https://unsafe.example.test",
            "IsActive": True,
            "DisableProtocolSecurity": True,
            "Description": "Protocol checks off",
        },
        {
            "Id": REMOTE_HTTP,
            "SiteName": "Plain",
            "EndpointUrl": "http://plain.example.test",
            "IsActive": True,
            "DisableProtocolSecurity": False,
            "Description": "Cleartext callout",
        },
    ]


def _certificate(insecure: bool) -> dict[str, Any]:
    if insecure:
        return {
            "Id": CERT_SOON,
            "DeveloperName": "SsoSoon",
            "MasterLabel": "SSO Soon",
            "ExpirationDate": "2026-12-10T00:00:00Z",
            "KeySize": 2048,
            "IsPrivateKeyExportable": False,
        }
    return {
        "Id": CERT_OK,
        "DeveloperName": "SsoGood",
        "MasterLabel": "SSO Good",
        "ExpirationDate": "2028-06-01T00:00:00Z",
        "KeySize": 2048,
        "IsPrivateKeyExportable": False,
    }


def _apex(insecure: bool) -> dict[str, Any]:
    if insecure:
        return {"Id": APEX_LEAK, "Name": "Leak", "Body": _LEAK_APEX, "ApiVersion": "62.0", "Status": "Active"}
    return {"Id": APEX_SAFE, "Name": "Safe", "Body": _SAFE_APEX, "ApiVersion": "62.0", "Status": "Active"}


def _content(insecure: bool) -> dict[str, Any]:
    if insecure:
        return {
            "Id": CONTENT_OPEN,
            "Name": "Roadmap",
            "DistributionPublicUrl": "https://files.example.test",
            "PreferencesPasswordRequired": False,
            "PreferencesExpires": False,
            "ExpiryDate": None,
            "CreatedDate": "2026-11-01T00:00:00Z",
            "ContentDocumentId": "069000000000001",
        }
    return {
        "Id": CONTENT_SAFE,
        "Name": "Roadmap",
        "DistributionPublicUrl": "https://files.example.test",
        "PreferencesPasswordRequired": True,
        "PreferencesExpires": True,
        "ExpiryDate": "2027-01-01T00:00:00Z",
        "CreatedDate": "2026-11-01T00:00:00Z",
        "ContentDocumentId": "069000000000001",
    }


def _assert_every_dataset(payload: dict[str, Any]) -> None:
    load_datasets()
    names = {dataset.name for dataset in all_datasets()}
    assert set(payload["datasets"]) == names


if __name__ == "__main__":
    root = Path(__file__).resolve().parent / "fixtures" / "snapshots"
    write_fixtures(root)
    for path in sorted(root.glob("*.json")):
        _assert_every_dataset(json.loads(path.read_text(encoding="utf-8")))
        print(path.name, path.stat().st_size)
