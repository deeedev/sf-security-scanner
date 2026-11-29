"""Build the three snapshot fixtures.

Records are the post-collection shape: attributes already removed, public-link
URLs already host-only, and health-check risks already carrying ``risk``.
``insecure_org`` contains the data that makes every rule fail (Health Check
fallbacks fail when that dataset is hidden). ``hardened_org`` does not.
``low_privilege_user`` keeps the hardened records, marks the low-privilege
datasets unavailable, and uses weak session and password settings so the
fallback rules run.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sfsec.collect.datasets import load_datasets
from sfsec.collect.mask_source import mask_source_secrets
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
from tests.practices_records import (
    extra_classes,
    extra_objects,
    extra_page,
    extra_profiles,
    extra_triggers,
    practice_datasets,
    unused_permset,
)

ORG_ID = "00DFAKEORG001"
USER_A = "005USER00000001"
USER_B = "005USER00000002"
USER_C = "005USER00000003"
USER_D = "005USER00000004"
USER_E = "005USER00000005"
USER_TEST = "005USER00000006"
USER_NEVER = "005USER00000007"
USER_API = "005USER00000008"
USER_CLONE = "005USER00000009"
USER_SSO = "005USER00000010"
USER_INACTIVE = "005USER00000011"
GUEST_USER = "005GUEST0000001"
PROFILE_ADMIN = "00eADMIN0000001"
PROFILE_STD = "00eSTD000000001"
PROFILE_GUEST = "00eGUEST0000001"
PROFILE_CLONE = "00eCLONE0000001"
PS_ADMIN = "0PSADMIN0000001"
PS_STD = "0PSSTD000000001"
PS_GUEST = "0PSGUEST0000001"
PS_CLONE = "0PSCLONE0000001"
PS_POWER = "0PSPOWER0000001"
OBJ_GUEST = "110GUEST0000001"
OBJ_VIEW = "110VIEW00000001"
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
FLOW_ID = "300FLOW00000001"
COLLECTED_AT = "2026-11-28T10:00:00Z"
_SOURCE = Path(__file__).resolve().parent / "fixtures" / "source"

LOW_UNAVAILABLE = {
    "health_check": "INSUFFICIENT_ACCESS: Modify All Data is required",
    "health_check_risks": "INSUFFICIENT_ACCESS: Modify All Data is required",
    "mfa_methods": "INSUFFICIENT_ACCESS: Manage Multi-Factor Authentication in API is required",
    "setup_audit_trail": "INSUFFICIENT_ACCESS: View Setup and Configuration is required",
    "profiles_metadata": "INSUFFICIENT_ACCESS: metadata type is not visible",
    "sharing_rules": "INSUFFICIENT_ACCESS: metadata type is not visible",
    "connected_apps_metadata": "INSUFFICIENT_ACCESS: metadata type is not visible",
    "external_client_apps": "External Client Apps are not enabled in this org",
    "cors_origins": "INSUFFICIENT_ACCESS: metadata type is not visible",
    "saml_sso": "INSUFFICIENT_ACCESS: metadata type is not visible",
    "apex_classes": "INSUFFICIENT_ACCESS: source is not visible",
    "apex_triggers": "INSUFFICIENT_ACCESS: source is not visible",
    "visualforce_pages": "INSUFFICIENT_ACCESS: source is not visible",
    "visualforce_components": "INSUFFICIENT_ACCESS: source is not visible",
    "aura_sources": "INSUFFICIENT_ACCESS: source is not visible",
    "lwc_sources": "INSUFFICIENT_ACCESS: source is not visible",
    "org_limits": "INSUFFICIENT_ACCESS: View Setup and Configuration is required",
    "apex_org_wide_coverage": "INSUFFICIENT_ACCESS: View Setup and Configuration is required",
    "apex_code_coverage": "INSUFFICIENT_ACCESS: View Setup and Configuration is required",
    "apex_test_results": "INSUFFICIENT_ACCESS: View Setup and Configuration is required",
    "flows": "INSUFFICIENT_ACCESS: View Setup and Configuration is required",
    "flow_metadata": "INSUFFICIENT_ACCESS: metadata type is not visible",
    "workflow_rules": "INSUFFICIENT_ACCESS: metadata type is not visible",
    "validation_rules": "INSUFFICIENT_ACCESS: View Setup and Configuration is required",
    "duplicate_rules": "INSUFFICIENT_ACCESS: View Setup and Configuration is required",
    "field_definitions": "INSUFFICIENT_ACCESS: View Setup and Configuration is required",
    "user_roles": "INSUFFICIENT_ACCESS: View Setup and Configuration is required",
    "cron_triggers": "INSUFFICIENT_ACCESS: View Setup and Configuration is required",
    "async_apex_jobs": "INSUFFICIENT_ACCESS: View Setup and Configuration is required",
    "domains": "INSUFFICIENT_ACCESS: View Setup and Configuration is required",
    "data_skew": "INSUFFICIENT_ACCESS: View All Data is required",
    "permission_set_group_components": "INSUFFICIENT_ACCESS: View Setup and Configuration is required",
}

_PERM_KEYS = (
    "PermissionsModifyAllData",
    "PermissionsViewAllData",
    "PermissionsAuthorApex",
    "PermissionsManageUsers",
    "PermissionsPasswordNeverExpires",
    "PermissionsExportReport",
    "PermissionsApiEnabled",
    "PermissionsApiUserOnly",
    "PermissionsBypassMFAForUiLogins",
    "PermissionsViewAllUsers",
    "PermissionsAssignPermissionSets",
    "PermissionsManageProfilesPermissionsets",
    "PermissionsCustomizeApplication",
    "PermissionsViewSetup",
    "PermissionsViewAllForeignKeyNames",
)


def build_snapshot(kind: str) -> Snapshot:
    """Return a schema v1 snapshot for insecure_org, hardened_org, or low_privilege_user."""
    if kind not in {"insecure_org", "hardened_org", "low_privilege_user"}:
        raise ValueError(kind)
    load_datasets()
    records = _records(kind)
    insecure = kind == "insecure_org"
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
    mask_source_secrets(datasets)
    return Snapshot(
        schema_version=1,
        meta=SnapshotMeta(
            tool_version="0.1.0",
            api_version="62.0",
            collected_at=COLLECTED_AT,
            org=OrgInfo(
                id=ORG_ID,
                name="Example Org",
                edition="Enterprise Edition" if insecure else "Developer Edition",
                is_sandbox=insecure,
                instance="NA1",
                namespace=None,
            ),
            scanning_user=ScanningUserInfo(
                id=USER_A,
                username="ada@example.test",
                profile="System Administrator",
                has_modify_all_data=True,
                has_view_setup=True,
                has_manage_mfa_api=kind != "low_privilege_user",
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
    rows = {
        "organization": [_organization(insecure)],
        "scanning_user": [_scanning_user()],
        "health_check": [_health_score(insecure)],
        "health_check_risks": _risks(insecure),
        "users": _users(insecure),
        "user_logins": _logins(insecure),
        "permission_sets": _permsets(insecure),
        "permission_set_assignments": _assignments(insecure),
        "object_permissions": _object_permissions(insecure),
        "field_permissions_guest": _field_permissions(insecure),
        "setup_entity_access": _setup_access(insecure),
        "mfa_methods": _mfa(insecure),
        "login_history": _login_history(insecure),
        "setup_audit_trail": _audit(insecure),
        "security_settings": [_security(kind)],
        "profiles_metadata": _profiles(insecure),
        "sharing_models": _sharing_models(insecure),
        "sharing_rules": _sharing_rules(insecure),
        "sites": _sites(insecure),
        "networks": _networks(insecure),
        "connected_apps": [_connected_app(insecure)],
        "connected_apps_metadata": [_connected_metadata(insecure)],
        "external_client_apps": [_external_client_app(insecure)],
        "oauth_tokens": _tokens(insecure),
        "remote_sites": _remote_sites(insecure),
        "csp_trusted_sites": [_csp(insecure)],
        "cors_origins": [_cors(insecure)],
        "named_credentials": [_named(insecure)],
        "certificates": [_certificate(insecure)],
        "saml_sso": [_saml(insecure)],
        "auth_providers": [_auth_provider(insecure)],
        "installed_packages": _packages(insecure),
        "apex_classes": _apex(insecure),
        "apex_triggers": _triggers(insecure),
        "visualforce_pages": _pages(insecure),
        "visualforce_components": [_component()],
        "aura_sources": [_aura(insecure)],
        "lwc_sources": _lwc(insecure),
        "trace_flags": _traces(insecure),
        "content_distributions": [_content(insecure)],
        "public_documents": _documents(insecure),
        "event_log_files": [{"count": 0 if insecure else 12}],
        "transaction_security_policies": [_transaction(insecure)],
        "encryption_secrets": [_secret(insecure)],
    }
    rows.update(practice_datasets(insecure, USER_INACTIVE))
    return rows


def _src(name: str) -> str:
    return (_SOURCE / name).read_text(encoding="utf-8")


def _organization(insecure: bool) -> dict[str, Any]:
    return {
        "Id": ORG_ID,
        "Name": "Example Org",
        "OrganizationType": "Enterprise Edition" if insecure else "Developer Edition",
        "IsSandbox": insecure,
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
        "permission_set_ids": [PS_ADMIN],
    }


def _health_score(insecure: bool) -> dict[str, Any]:
    return {"Id": "0HC000000000001", "Score": 40 if insecure else 92, "DurableId": "hc-1"}


def _risks(insecure: bool) -> list[dict[str, Any]]:
    if not insecure:
        return [
            {
                "DurableId": "risk-ok",
                "RiskType": "MEETS_STANDARD",
                "Setting": "SessionTimeout",
                "SettingGroup": "Session Settings",
                "OrgValue": "2 hours",
                "StandardValue": "2 hours",
                "risk": "MEETS_STANDARD",
            }
        ]
    return [
        _risk("risk-high", "HIGH_RISK", "Session Settings", "Session timeout", "24 hours", "2 hours"),
        _risk("risk-med", "MEDIUM_RISK", "Password Policies", "Minimum password length", "5", "8"),
        _risk("risk-low", "LOW_RISK", "Session Settings", "Lock sessions to IP", "Disabled", "Enabled"),
        _risk("risk-info", "INFORMATIONAL", "Session Settings", "Cache", "On", "Off"),
        _risk("risk-ok", "MEETS_STANDARD", "Session Settings", "CSRF", "On", "On"),
    ]


def _risk(item_id: str, risk: str, group: str, setting: str, org: str, standard: str) -> dict[str, Any]:
    return {
        "DurableId": item_id,
        "RiskType": risk,
        "SettingGroup": group,
        "Setting": setting,
        "OrgValue": org,
        "StandardValue": standard,
        "risk": risk,
    }


def _users(insecure: bool) -> list[dict[str, Any]]:
    recent = "2026-11-20T10:00:00Z"
    stale = "2020-01-15T00:00:00Z"
    rows = [
        _user(USER_A, "ada@example.test", PROFILE_ADMIN, "System Administrator", recent, "Standard"),
        _user(USER_B, "bea@example.test", PROFILE_ADMIN, "System Administrator", recent, "Standard"),
        _user(USER_C, "cy@example.test", PROFILE_ADMIN, "System Administrator", recent, "Standard"),
        _user(
            USER_D,
            "dee@example.test",
            PROFILE_ADMIN if insecure else PROFILE_STD,
            "System Administrator" if insecure else "Standard User",
            stale if insecure else recent,
            "Standard",
        ),
        _user(USER_E, "eli@example.test", PROFILE_STD, "Standard User", recent, "Standard"),
        _user(
            GUEST_USER,
            "guest@example.test",
            PROFILE_GUEST,
            "Guest User",
            None if insecure else recent,
            "Guest",
        ),
    ]
    if insecure:
        rows.extend(
            [
                _user(USER_TEST, "test@example.test", PROFILE_STD, "Standard User", recent, "Standard"),
                _user(USER_NEVER, "never@example.test", PROFILE_STD, "Standard User", None, "Standard"),
                _user(USER_API, "api.sync@example.test", PROFILE_ADMIN, "System Administrator", recent, "Standard"),
                _user(USER_CLONE, "clone@example.test", PROFILE_CLONE, "Cloned Admin", recent, "Standard"),
                _user(
                    USER_SSO,
                    "sso@example.test",
                    PROFILE_STD,
                    "Standard User",
                    recent,
                    "Standard",
                    federation="idp-user-1",
                ),
                _user(
                    USER_INACTIVE,
                    "retired@example.test",
                    PROFILE_STD,
                    "Standard User",
                    None,
                    "Standard",
                    active=False,
                ),
            ]
        )
    for row in rows:
        row["UserPreferencesLightningExperiencePreferred"] = not (insecure and row["Id"] == USER_E)
    return rows


def _user(
    user_id: str,
    username: str,
    profile_id: str,
    profile_name: str,
    last_login: str | None,
    user_type: str,
    federation: str | None = None,
    active: bool = True,
) -> dict[str, Any]:
    return {
        "Id": user_id,
        "Username": username,
        "Name": username.split("@", 1)[0],
        "Email": username,
        "IsActive": active,
        "UserType": user_type,
        "ProfileId": profile_id,
        "Profile": {"Name": profile_name, "UserType": user_type},
        "LastLoginDate": last_login,
        "CreatedDate": "2024-01-01T00:00:00Z",
        "FederationIdentifier": federation,
    }


def _logins(insecure: bool) -> list[dict[str, Any]]:
    frozen = {USER_E} if insecure else set()
    users = _users(insecure)
    return [{"UserId": user["Id"], "IsFrozen": user["Id"] in frozen, "IsPasswordLocked": False} for user in users]


def _permsets(insecure: bool) -> list[dict[str, Any]]:
    rows = [
        _profile_permset(
            PS_ADMIN,
            PROFILE_ADMIN,
            "System Administrator",
            PermissionsModifyAllData=True,
            PermissionsViewAllData=insecure,
            PermissionsManageUsers=True,
            PermissionsExportReport=insecure,
            PermissionsViewSetup=True,
            PermissionsApiEnabled=True,
        ),
        _profile_permset(
            PS_STD,
            PROFILE_STD,
            "Standard User",
            PermissionsPasswordNeverExpires=insecure,
            PermissionsManageUsers=insecure,
            PermissionsExportReport=insecure,
            PermissionsViewSetup=True,
        ),
        _profile_permset(
            PS_GUEST,
            PROFILE_GUEST,
            "Guest User",
            user_type="Guest",
            PermissionsApiEnabled=insecure,
            PermissionsViewAllUsers=insecure,
            PermissionsViewAllForeignKeyNames=insecure,
        ),
    ]
    if insecure:
        rows.append(
            _profile_permset(
                PS_CLONE,
                PROFILE_CLONE,
                "Cloned Admin",
                PermissionsModifyAllData=True,
                PermissionsViewAllData=True,
                PermissionsExportReport=True,
                PermissionsViewSetup=True,
            )
        )
        rows.append(
            _permset(
                PS_POWER,
                "Superuser",
                owned=False,
                PermissionsModifyAllData=True,
                PermissionsAuthorApex=True,
                PermissionsBypassMFAForUiLogins=True,
            )
        )
        rows.append(unused_permset())
    return rows


def _profile_permset(
    perm_id: str, profile_id: str, label: str, *, user_type: str = "Standard", **flags: bool
) -> dict[str, Any]:
    record = _permset(perm_id, label, owned=True, **flags)
    record["ProfileId"] = profile_id
    record["Profile"] = {"Name": label, "UserType": user_type}
    return record


def _permset(perm_id: str, label: str, *, owned: bool, **flags: bool) -> dict[str, Any]:
    record: dict[str, Any] = {
        "Id": perm_id,
        "Name": label.replace(" ", "_"),
        "Label": label,
        "Type": "Regular",
        "IsOwnedByProfile": owned,
        "ProfileId": None,
        "Profile": None,
        "NamespacePrefix": None,
        "PermissionSetGroupId": None,
    }
    for key in _PERM_KEYS:
        record[key] = False
    record.update(flags)
    return record


def _assignments(insecure: bool) -> list[dict[str, Any]]:
    if not insecure:
        return [
            {
                "Id": "0Pa000000000001",
                "AssigneeId": USER_A,
                "PermissionSetId": PS_ADMIN,
                "PermissionSetGroupId": None,
                "ExpirationDate": "2027-06-01T00:00:00Z",
            }
        ]
    return [
        {
            "Id": "0Pa000000000001",
            "AssigneeId": USER_A,
            "PermissionSetId": PS_ADMIN,
            "PermissionSetGroupId": None,
            "ExpirationDate": None,
        },
        {
            "Id": "0Pa000000000002",
            "AssigneeId": USER_A,
            "PermissionSetId": PS_POWER,
            "PermissionSetGroupId": None,
            "ExpirationDate": None,
        },
    ]


def _object_permissions(insecure: bool) -> list[dict[str, Any]]:
    if not insecure:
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
        },
        {
            "Id": OBJ_VIEW,
            "ParentId": PS_STD,
            "SobjectType": "Contact",
            "PermissionsRead": True,
            "PermissionsCreate": False,
            "PermissionsEdit": False,
            "PermissionsDelete": False,
            "PermissionsViewAllRecords": True,
            "PermissionsModifyAllRecords": False,
        },
    ]


def _field_permissions(insecure: bool) -> list[dict[str, Any]]:
    if not insecure:
        return [
            {
                "ParentId": PS_GUEST,
                "SobjectType": "Task",
                "Field": "Task.Subject",
                "PermissionsRead": True,
                "PermissionsEdit": False,
            }
        ]
    return [
        {
            "ParentId": PS_GUEST,
            "SobjectType": "Account",
            "Field": "Account.PersonEmail",
            "PermissionsRead": True,
            "PermissionsEdit": False,
        },
        {
            "ParentId": PS_GUEST,
            "SobjectType": "Account",
            "Field": "Account.SSN__c",
            "PermissionsRead": True,
            "PermissionsEdit": False,
        },
    ]


def _setup_access(insecure: bool) -> list[dict[str, Any]]:
    if not insecure:
        return [
            {"Id": "0J0SAFE00000001", "ParentId": PS_ADMIN, "SetupEntityId": APEX_SAFE, "SetupEntityType": "ApexClass"}
        ]
    return [
        {"Id": "0J0LEAK00000001", "ParentId": PS_GUEST, "SetupEntityId": APEX_LEAK, "SetupEntityType": "ApexClass"},
        {"Id": "0J0FLOW00000001", "ParentId": PS_GUEST, "SetupEntityId": FLOW_ID, "SetupEntityType": "FlowDefinition"},
        {
            "Id": "0J0PAGE00000001",
            "ParentId": PS_GUEST,
            "SetupEntityId": "066000000000099",
            "SetupEntityType": "ApexPage",
        },
    ]


def _mfa(insecure: bool) -> list[dict[str, Any]]:
    enrolled = [USER_A, USER_B] if insecure else [USER_A, USER_B, USER_C, USER_D, USER_E]
    return [{"UserId": user_id, "HasTotp": True, "HasSalesforceAuthenticator": False} for user_id in enrolled]


def _login_history(insecure: bool) -> list[dict[str, Any]]:
    rows = [
        _login(USER_A, "Application", "Success", "TLS 1.2", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "Browser"),
    ]
    if not insecure:
        return rows
    rows.append(_login(USER_A, "Application", "Success", "TLSv1.0", "TLS_RSA_WITH_RC4_128_SHA", "Browser"))
    rows.append(
        _login(USER_TEST, "Application", "Success", "TLS 1.2", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "Browser")
    )
    rows.append(
        _login(USER_A, "SOAP Partner", "Success", "TLS 1.2", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "Partner")
    )
    for index in range(10):
        rows.append(
            _login(
                USER_A,
                "Application",
                "Invalid Password",
                "TLS 1.2",
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                "Browser",
                when=f"2026-11-27T09:{index:02d}:00Z",
            )
        )
    return rows


def _login(
    user_id: str,
    login_type: str,
    status: str,
    protocol: str,
    cipher: str,
    application: str,
    when: str = "2026-11-27T09:00:00Z",
) -> dict[str, Any]:
    return {
        "UserId": user_id,
        "LoginTime": when,
        "LoginType": login_type,
        "Status": status,
        "SourceIp": "203.0.113.10",
        "Application": application,
        "TlsProtocol": protocol,
        "CipherSuite": cipher,
    }


def _audit(insecure: bool) -> list[dict[str, Any]]:
    if not insecure:
        return [_audit_row("0At000000000099", "createdReportFolder", "Reports", "Created report folder Quarterly")]
    rows = [
        ("0At000000000001", "permsetAssign", "Manage Users", "Assigned permission set Superuser with Modify All Data"),
        ("0At000000000002", "suOrgAdminLogin", "Manage Users", "Logged in using Login As"),
        ("0At000000000003", "sessionTimeout", "Security Controls", "Changed session timeout to 24 hours"),
        ("0At000000000004", "remoteSite", "Security Controls", "Created remote site setting Unsafe"),
        ("0At000000000005", "sharingRule", "Security Controls", "Changed guest user sharing rule"),
        ("0At000000000006", "mfaChange", "Security Controls", "Disabled multi-factor authentication"),
    ]
    return [_audit_row(*row) for row in rows]


def _audit_row(item_id: str, action: str, section: str, display: str) -> dict[str, Any]:
    return {
        "Id": item_id,
        "Action": action,
        "Section": section,
        "Display": display,
        "CreatedDate": "2026-11-01T00:00:00Z",
        "CreatedById": USER_A,
        "CreatedBy": {"Username": "ada@example.test"},
        "DelegateUser": None,
    }


def _security(kind: str) -> dict[str, Any]:
    if kind == "hardened_org":
        return {
            "fullName": "Security",
            "sessionSettings": {
                "sessionTimeout": "TwoHours",
                "lockSessionsToIp": True,
                "lockSessionsToDomain": True,
                "forceLogoutOnSessionTimeout": True,
                "enableClickjackNonsetupSFDC": True,
                "enableClickjackNonsetupUser": True,
                "enableClickjackNonsetupUserHeaderless": True,
                "enableClickjackSetup": True,
                "enableCSRFOnGet": True,
                "enableCSRFOnPost": True,
                "requireHttpOnly": True,
                "enableXssProtection": True,
                "enableContentSniffingProtection": True,
                "enableCacheAndAutocomplete": False,
                "identityConfirmationOnEmailChange": True,
                "enforceIpRangesEveryRequest": True,
                "requireHttps": True,
                "forceRelogin": True,
            },
            "passwordPolicies": {
                "minimumPasswordLength": "15",
                "complexity": "AlphaNumeric",
                "maxLoginAttempts": "ThreeAttempts",
                "lockoutInterval": "Forever",
                "historyRestriction": "FivePasswords",
                "obscureSecretAnswer": True,
                "expiration": "NinetyDays",
            },
            "networkAccess": {"ipRanges": [{"start": "203.0.113.10", "end": "203.0.113.20"}]},
        }
    if kind == "low_privilege_user":
        settings = _weak_session()
        settings["enableClickjackNonsetupSFDC"] = True
        settings["enableClickjackNonsetupUser"] = True
        settings["enableClickjackNonsetupUserHeaderless"] = True
        settings["enableClickjackSetup"] = True
        settings["enableCSRFOnGet"] = True
        settings["enableCSRFOnPost"] = True
        settings["enableXssProtection"] = True
        settings["enableContentSniffingProtection"] = True
        return {
            "fullName": "Security",
            "sessionSettings": settings,
            "passwordPolicies": _weak_passwords(),
            "networkAccess": {"ipRanges": [{"start": "203.0.113.10", "end": "203.0.113.20"}]},
        }
    return {
        "fullName": "Security",
        "sessionSettings": _weak_session(),
        "passwordPolicies": _weak_passwords(),
        "networkAccess": {"ipRanges": [{"start": "0.0.0.0", "end": "255.255.255.255"}]},
    }


def _weak_session() -> dict[str, Any]:
    return {
        "sessionTimeout": "TwentyFourHours",
        "lockSessionsToIp": False,
        "lockSessionsToDomain": False,
        "forceLogoutOnSessionTimeout": False,
        "enableClickjackNonsetupSFDC": False,
        "enableClickjackNonsetupUser": False,
        "enableClickjackNonsetupUserHeaderless": False,
        "enableClickjackSetup": False,
        "enableCSRFOnGet": False,
        "enableCSRFOnPost": False,
        "requireHttpOnly": False,
        "enableXssProtection": False,
        "enableContentSniffingProtection": False,
        "enableCacheAndAutocomplete": True,
        "identityConfirmationOnEmailChange": False,
        "enforceIpRangesEveryRequest": False,
        "requireHttps": False,
        "forceRelogin": False,
    }


def _weak_passwords() -> dict[str, Any]:
    return {
        "minimumPasswordLength": "5",
        "complexity": "NoRestriction",
        "maxLoginAttempts": "NoLimit",
        "lockoutInterval": "FiveMinutes",
        "historyRestriction": "NoHistory",
        "obscureSecretAnswer": False,
        "expiration": "Never",
    }


def _profiles(insecure: bool) -> list[dict[str, Any]]:
    tight = [{"startAddress": "198.51.100.8", "endAddress": "198.51.100.20"}]
    wide = [{"startAddress": "0.0.0.0", "endAddress": "255.255.255.255"}]
    if not insecure:
        return [
            _profile("System Administrator", False, tight),
            _profile("Standard User", False, tight),
            _profile("Guest User", False, tight),
        ]
    return [
        _profile("System Administrator", False, []),
        _profile("Cloned Admin", True, wide),
        _profile("Standard User", False, tight),
        _profile("Guest User", False, []),
        *extra_profiles(),
    ]


def _profile(name: str, custom: bool, ranges: list[dict[str, str]]) -> dict[str, Any]:
    return {
        "fullName": name,
        "userLicense": "Salesforce",
        "custom": custom,
        "loginHours": {},
        "loginIpRanges": ranges,
    }


def _sharing_models(insecure: bool) -> list[dict[str, Any]]:
    if not insecure:
        return [
            _model("Account", "Read", "Private"),
            _model("Contact", "ControlledByParent", "ControlledByParent"),
            _model("Secret__c", "Private", "Private"),
        ]
    return [
        _model("Account", "ReadWrite", "Read"),
        _model("Contact", "Private", "Private"),
        _model("Secret__c", "Private", "Read"),
        *extra_objects(),
    ]


def _model(name: str, internal: str, external: str) -> dict[str, Any]:
    return {
        "QualifiedApiName": name,
        "InternalSharingModel": internal,
        "ExternalSharingModel": external,
        "IsCustomizable": True,
    }


def _sharing_rules(insecure: bool) -> list[dict[str, Any]]:
    if not insecure:
        return [
            {
                "fullName": "Account.Team",
                "sharingCriteriaRules": [
                    {
                        "fullName": "Account.Team",
                        "label": "Team",
                        "accessLevel": "Read",
                        "sharedTo": {"allInternalUsers": True},
                    }
                ],
                "sharingOwnerRules": [],
                "sharingGuestRules": [],
            }
        ]
    return [
        {
            "fullName": "Account.Exposed",
            "sharingCriteriaRules": [
                {
                    "fullName": "Account.Partners",
                    "accessLevel": "Read",
                    "sharedTo": {"allPartnerUsers": True},
                },
                {
                    "fullName": "Account.Everyone",
                    "accessLevel": "Edit",
                    "sharedTo": {"allInternalUsers": True},
                },
            ],
            "sharingGuestRules": [
                {
                    "fullName": "Account.Guest",
                    "accessLevel": "Read",
                    "sharedTo": {"guestUser": True},
                }
            ],
            "sharingOwnerRules": [],
        }
    ]


def _sites(insecure: bool) -> list[dict[str, Any]]:
    if not insecure:
        return []
    return [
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
    ]


def _networks(insecure: bool) -> list[dict[str, Any]]:
    if not insecure:
        return []
    return [
        {
            "Id": "0DB000000000001",
            "Name": "Customer",
            "Status": "Live",
            "UrlPathPrefix": "customer",
            "OptionsSelfRegistrationEnabled": True,
            "OptionsGuestFileAccessEnabled": True,
            "OptionsGuestChatterEnabled": True,
            "OptionsApiAccessEnabled": True,
        }
    ]


def _connected_app(insecure: bool) -> dict[str, Any]:
    return {
        "Id": "0H4000000000001",
        "Name": "Loose App" if insecure else "Example App",
        "OptionsAllowAdminApprovedUsersOnly": not insecure,
        "StartUrl": "https://app.example.test",
    }


def _connected_metadata(insecure: bool) -> dict[str, Any]:
    if insecure:
        return {
            "fullName": "Loose_App",
            "oauthConfig": {
                "scopes": ["Full"],
                "isAdminApproved": False,
                "callbackUrl": "https://app.example.test/callback",
                "isSecretRequiredForRefreshToken": False,
                "isPkceRequired": False,
            },
            "oauthPolicy": {"ipRelaxation": "BYPASS", "refreshTokenPolicy": "infinite"},
        }
    return {
        "fullName": "Example_App",
        "oauthConfig": {
            "scopes": ["Api"],
            "isAdminApproved": True,
            "callbackUrl": "https://app.example.test/callback",
            "isSecretRequiredForRefreshToken": True,
            "isPkceRequired": True,
        },
        "oauthPolicy": {"ipRelaxation": "ENFORCE", "refreshTokenPolicy": "specific_lifetime"},
    }


def _external_client_app(insecure: bool) -> dict[str, Any]:
    if insecure:
        return {
            "fullName": "Loose_Eca",
            "label": "Loose ECA",
            "distributionState": "Local",
            "scopes": ["Full", "Api", "RefreshToken"],
            "callbackUrl": "https://app.example.test/eca",
            "isPkceRequired": False,
            "isSecretRequiredForRefreshToken": False,
            "permittedUsersPolicyType": "AllSelfAuthorized",
            "refreshTokenPolicyType": "Infinite",
            "ipRelaxationPolicyType": "Bypass",
            "isOauthPluginEnabled": True,
            "isEnabled": True,
        }
    return {
        "fullName": "Example_Eca",
        "label": "Example ECA",
        "distributionState": "Local",
        "scopes": ["Api"],
        "callbackUrl": "https://app.example.test/eca",
        "isPkceRequired": True,
        "isSecretRequiredForRefreshToken": True,
        "permittedUsersPolicyType": "AdminApprovedPreAuthorized",
        "refreshTokenPolicyType": "SpecificLifetime",
        "ipRelaxationPolicyType": "Enforce",
        "isOauthPluginEnabled": True,
        "isEnabled": True,
    }


def _token(insecure: bool) -> dict[str, Any]:
    return {
        "Id": "0Oa000000000001",
        "AppName": "Loose App" if insecure else "Example App",
        "UserId": USER_A,
        "CreatedDate": "2026-01-01T00:00:00Z",
        "LastUsedDate": "2025-01-01T00:00:00Z" if insecure else "2026-11-20T00:00:00Z",
        "UseCount": 4,
    }


def _tokens(insecure: bool) -> list[dict[str, Any]]:
    rows = [_token(insecure)]
    if insecure:
        rows.append(
            {
                "Id": "0Oa000000000002",
                "AppName": "Loose ECA",
                "UserId": USER_A,
                "CreatedDate": "2026-01-01T00:00:00Z",
                "LastUsedDate": "2025-01-01T00:00:00Z",
                "UseCount": 1,
            }
        )
    return rows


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


def _csp(insecure: bool) -> dict[str, Any]:
    if insecure:
        return {
            "Id": "0cs000000000001",
            "DeveloperName": "Wildcard",
            "EndpointUrl": "https://*.com",
            "IsActive": True,
            "Context": "All",
            "IsApplicableToConnectSrc": True,
            "IsApplicableToScriptSrc": True,
        }
    return {
        "Id": "0cs000000000001",
        "DeveloperName": "App",
        "EndpointUrl": "https://app.example.test",
        "IsActive": True,
        "Context": "All",
        "IsApplicableToConnectSrc": True,
        "IsApplicableToScriptSrc": False,
    }


def _cors(insecure: bool) -> dict[str, Any]:
    pattern = "*" if insecure else "https://app.example.test"
    return {"fullName": pattern, "urlPattern": pattern}


def _named(insecure: bool) -> dict[str, Any]:
    if insecure:
        return {
            "Id": "0XA000000000001",
            "DeveloperName": "Legacy",
            "Endpoint": "http://legacy.example.test",
            "PrincipalType": "PerUser",
            "NamespacePrefix": None,
        }
    return {
        "Id": "0XA000000000001",
        "DeveloperName": "Billing",
        "Endpoint": "https://billing.example.test",
        "PrincipalType": "NamedUser",
        "NamespacePrefix": None,
    }


def _certificate(insecure: bool) -> dict[str, Any]:
    if insecure:
        return {
            "Id": CERT_SOON,
            "DeveloperName": "SsoSoon",
            "MasterLabel": "SSO Soon",
            "ExpirationDate": "2026-12-10T00:00:00Z",
            "KeySize": 1024,
            "IsPrivateKeyExportable": True,
        }
    return {
        "Id": CERT_OK,
        "DeveloperName": "SsoGood",
        "MasterLabel": "SSO Good",
        "ExpirationDate": "2028-06-01T00:00:00Z",
        "KeySize": 2048,
        "IsPrivateKeyExportable": False,
    }


def _saml(insecure: bool) -> dict[str, Any]:
    if insecure:
        return {
            "fullName": "ExampleSSO",
            "issuer": "https://idp.example.test",
            "samlVersion": "1.1",
            "requestSignatureMethod": "RSA-SHA1",
        }
    return {
        "fullName": "ExampleSSO",
        "issuer": "https://idp.example.test",
        "samlVersion": "2.0",
        "requestSignatureMethod": "RSA-SHA256",
    }


def _auth_provider(insecure: bool) -> dict[str, Any]:
    if insecure:
        return {
            "Id": "0SO000000000001",
            "DeveloperName": "FacebookLogin",
            "ProviderType": "Facebook",
            "RegistrationHandlerId": "01pHANDLER00001",
            "ExecutionUserId": None,
        }
    return {
        "Id": "0SO000000000001",
        "DeveloperName": "ExampleAuth",
        "ProviderType": "OpenIdConnect",
        "RegistrationHandlerId": None,
        "ExecutionUserId": USER_A,
    }


def _packages(insecure: bool) -> list[dict[str, Any]]:
    if not insecure:
        return []
    return [
        {
            "Id": "0A3000000000001",
            "SubscriberPackage": {"NamespacePrefix": "ext", "Name": "Example Package"},
            "SubscriberPackageVersion": {"Name": "1.2", "MajorVersion": 1, "MinorVersion": 2},
        },
        {
            "Id": "0A3000000000002",
            "SubscriberPackage": {"NamespacePrefix": None, "Name": "Local Package"},
            "SubscriberPackageVersion": {"Name": "1.0", "MajorVersion": 1, "MinorVersion": 0},
        },
    ]


def _apex(insecure: bool) -> list[dict[str, Any]]:
    if insecure:
        return [
            {
                "Id": APEX_LEAK,
                "Name": "Leak",
                "Body": _src("apex/leak.cls"),
                "ApiVersion": "40.0",
                "Status": "Active",
                "LengthWithoutComments": len(_src("apex/leak.cls")),
            },
            *extra_classes(True, _src),
        ]
    return [
        {
            "Id": APEX_SAFE,
            "Name": "Safe",
            "Body": _src("apex/safe.cls"),
            "ApiVersion": "62.0",
            "Status": "Active",
            "LengthWithoutComments": len(_src("apex/safe.cls")),
        }
    ]


def _triggers(insecure: bool) -> list[dict[str, Any]]:
    empty = {
        "Id": "01q000000000001",
        "Name": "AccountTrigger",
        "Body": "trigger AccountTrigger on Account (before insert) { }",
        "TableEnumOrId": "Account",
        "ApiVersion": "62.0",
        "Status": "Active",
    }
    if not insecure:
        return [empty]
    return extra_triggers(True, _src)


def _pages(insecure: bool) -> list[dict[str, Any]]:
    body = _src("visualforce/vulnerable.page") if insecure else _src("visualforce/safe.page")
    pages = [{"Id": "066000000000001", "Name": "Hello", "Markup": body, "ApiVersion": "62.0"}]
    if insecure:
        pages.append(
            {
                "Id": "066000000000099",
                "Name": "GuestLeak",
                "Markup": '<apex:page controller="Leak"><apex:outputText value="guest" /></apex:page>',
                "ApiVersion": "62.0",
            }
        )
    return [*pages, *extra_page(insecure)]


def _component() -> dict[str, Any]:
    return {"Id": "099000000000001", "Name": "Box", "Markup": "<apex:component>box</apex:component>"}


def _aura(insecure: bool) -> dict[str, Any]:
    body = _src("aura/vulnerable.cmp") if insecure else _src("aura/safe.cmp")
    return {
        "Id": "0Ad000000000001",
        "DefType": "COMPONENT",
        "Source": body,
        "AuraDefinitionBundle": {"DeveloperName": "Example"},
    }


def _lwc(insecure: bool) -> list[dict[str, Any]]:
    if insecure:
        return [
            {
                "Id": "0Rd000000000001",
                "FilePath": "lwc/vulnerable/vulnerable.js",
                "Source": _src("lwc/vulnerable.js"),
                "LightningComponentBundle": {"DeveloperName": "vulnerable"},
            },
            {
                "Id": "0Rd000000000002",
                "FilePath": "lwc/vulnerable/vulnerable.html",
                "Source": _src("lwc/vulnerable.html"),
                "LightningComponentBundle": {"DeveloperName": "vulnerable"},
            },
        ]
    return [
        {
            "Id": "0Rd000000000001",
            "FilePath": "lwc/example/example.js",
            "Source": _src("lwc/safe.js"),
            "LightningComponentBundle": {"DeveloperName": "example"},
        },
        {
            "Id": "0Rd000000000002",
            "FilePath": "lwc/example/example.html",
            "Source": _src("lwc/safe.html"),
            "LightningComponentBundle": {"DeveloperName": "example"},
        },
    ]


def _traces(insecure: bool) -> list[dict[str, Any]]:
    if not insecure:
        return [
            {
                "Id": "7tf000000000001",
                "TracedEntityId": USER_A,
                "LogType": "USER_DEBUG",
                "StartDate": "2026-11-28T08:00:00Z",
                "ExpirationDate": "2026-11-28T16:00:00Z",
                "DebugLevelId": "7dl000000000001",
            }
        ]
    return [
        {
            "Id": "7tf000000000001",
            "TracedEntityId": USER_A,
            "LogType": "USER_DEBUG",
            "StartDate": "2026-11-01T00:00:00Z",
            "ExpirationDate": "2026-12-31T00:00:00Z",
            "DebugLevelId": "7dl000000000001",
        },
        {
            "Id": "7tf000000000002",
            "TracedEntityId": GUEST_USER,
            "LogType": "USER_DEBUG",
            "StartDate": "2026-11-28T09:00:00Z",
            "ExpirationDate": "2026-11-28T12:00:00Z",
            "DebugLevelId": "7dl000000000001",
        },
    ]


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


def _documents(insecure: bool) -> list[dict[str, Any]]:
    if not insecure:
        return []
    return [{"Id": "015000000000001", "Name": "Logo", "Type": "png", "FolderId": "00l000000000001", "IsPublic": True}]


def _transaction(insecure: bool) -> dict[str, Any]:
    return {
        "Id": "0TP000000000001",
        "DeveloperName": "BlockExport",
        "State": "Disabled" if insecure else "Enabled",
        "Type": "ReportEvent",
        "Action": "Block",
    }


def _secret(insecure: bool) -> dict[str, Any]:
    return {"Id": "0TS000000000001", "Type": "Data", "Status": "Archived" if insecure else "Active"}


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
