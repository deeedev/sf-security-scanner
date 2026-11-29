"""Declarative REST and tooling datasets. Custom collectors live in special.py."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit, urlunsplit

from sfsec.collect.datasets.base import SoqlDataset
from sfsec.collect.soql import namespace_clause


def _with_risk(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    normalised: list[dict[str, Any]] = []
    for record in records:
        item = dict(record)
        item["risk"] = record.get("RiskType") or record.get("SettingRiskCategory")
        normalised.append(item)
    return normalised


def normalize_remote_sites(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Map the tooling field ProtocolMismatch onto DisableProtocolSecurity.

    Metadata deploys the flag as disableProtocolSecurity. Tooling query on current
    API versions returns ProtocolMismatch and does not expose DisableProtocolSecurity.
    """
    rewritten: list[dict[str, Any]] = []
    for record in records:
        item = dict(record)
        if "DisableProtocolSecurity" not in item and "ProtocolMismatch" in item:
            item["DisableProtocolSecurity"] = item["ProtocolMismatch"]
        rewritten.append(item)
    return rewritten


def _host_only(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep the host of a public link and drop the path token."""
    rewritten: list[dict[str, Any]] = []
    for record in records:
        item = dict(record)
        url = item.get("DistributionPublicUrl")
        if isinstance(url, str) and url:
            parts = urlsplit(url)
            if parts.netloc:
                item["DistributionPublicUrl"] = urlunsplit((parts.scheme, parts.netloc, "", "", ""))
        rewritten.append(item)
    return rewritten


def _namespace_where(ctx: Any) -> str:
    return namespace_clause("NamespacePrefix", getattr(ctx, "org_namespace", None))


def _aura_where(ctx: Any) -> str:
    return namespace_clause("AuraDefinitionBundle.NamespacePrefix", getattr(ctx, "org_namespace", None))


def _lwc_where(ctx: Any) -> str:
    namespace = namespace_clause("LightningComponentBundle.NamespacePrefix", getattr(ctx, "org_namespace", None))
    return f"{namespace} AND (FilePath LIKE '%.js' OR FilePath LIKE '%.html')"


def _risks_have_a_category(fields: set[str]) -> str | None:
    if "RiskType" not in fields and "SettingRiskCategory" not in fields:
        return "neither RiskType nor SettingRiskCategory is available on SecurityHealthCheckRisks"
    return None


def standard_datasets() -> list[SoqlDataset]:
    """Every describe-driven SOQL dataset in plan section 5, except the custom collectors."""
    return [
        SoqlDataset(
            name="organization",
            source="rest",
            sobject="Organization",
            requires_permission="View Setup and Configuration",
            desired_fields=(
                "Id",
                "Name",
                "OrganizationType",
                "IsSandbox",
                "InstanceName",
                "NamespacePrefix",
                "DefaultAccountAccess",
                "DefaultContactAccess",
                "DefaultOpportunityAccess",
                "DefaultLeadAccess",
                "DefaultCaseAccess",
                "DefaultCalendarAccess",
                "DefaultPricebookAccess",
                "DefaultCampaignAccess",
                "TrialExpirationDate",
            ),
            required_fields=("Id", "Name"),
        ),
        SoqlDataset(
            name="health_check",
            source="tooling",
            sobject="SecurityHealthCheck",
            requires_permission="Modify All Data",
            desired_fields=("Id", "Score", "CustomBaselineId", "DurableId"),
            required_fields=("Id", "Score"),
        ),
        SoqlDataset(
            name="health_check_risks",
            source="tooling",
            sobject="SecurityHealthCheckRisks",
            requires_permission="Modify All Data",
            desired_fields=(
                "DurableId",
                "RiskType",
                "SettingRiskCategory",
                "Setting",
                "SettingGroup",
                "OrgValue",
                "StandardValue",
                "OrgValueRaw",
                "StandardValueRaw",
            ),
            required_fields=("DurableId",),
            field_check=_risks_have_a_category,
            transform=_with_risk,
        ),
        SoqlDataset(
            name="users",
            source="rest",
            sobject="User",
            requires_permission="View All Users",
            desired_fields=(
                "Id",
                "Username",
                "Name",
                "Email",
                "IsActive",
                "UserType",
                "ProfileId",
                "LastLoginDate",
                "CreatedDate",
                "LastPasswordChangeDate",
                "UserRoleId",
                "IsPortalEnabled",
                "FederationIdentifier",
            ),
            relationship_fields=("Profile.Name", "Profile.UserType"),
            required_fields=("Id", "IsActive", "UserType"),
            where=(
                "UserType IN ('Standard','PowerPartner','PowerCustomerSuccess',"
                "'CspLitePortal','CustomerSuccess','Guest','CsnOnly')"
            ),
            where_fields=("UserType",),
        ),
        SoqlDataset(
            name="user_logins",
            source="rest",
            sobject="UserLogin",
            requires_permission="Manage Users",
            desired_fields=("UserId", "IsFrozen", "IsPasswordLocked"),
            required_fields=("UserId",),
        ),
        SoqlDataset(
            name="permission_sets",
            source="rest",
            sobject="PermissionSet",
            requires_permission="View Setup and Configuration",
            desired_fields=(
                "Id",
                "Name",
                "Label",
                "Type",
                "IsOwnedByProfile",
                "ProfileId",
                "NamespacePrefix",
                "PermissionSetGroupId",
                "LicenseId",
            ),
            relationship_fields=("Profile.Name", "Profile.UserType"),
            required_fields=("Id",),
            include_permission_fields=True,
        ),
        SoqlDataset(
            name="permission_set_assignments",
            source="rest",
            sobject="PermissionSetAssignment",
            requires_permission="View Setup and Configuration",
            desired_fields=(
                "Id",
                "AssigneeId",
                "PermissionSetId",
                "PermissionSetGroupId",
                "ExpirationDate",
            ),
            required_fields=("Id", "AssigneeId", "PermissionSetId"),
            where="Assignee.IsActive = true",
            where_fields=("Assignee.IsActive",),
        ),
        SoqlDataset(
            name="object_permissions",
            source="rest",
            sobject="ObjectPermissions",
            requires_permission="View Setup and Configuration",
            desired_fields=(
                "Id",
                "ParentId",
                "SobjectType",
                "PermissionsRead",
                "PermissionsCreate",
                "PermissionsEdit",
                "PermissionsDelete",
                "PermissionsViewAllRecords",
                "PermissionsModifyAllRecords",
            ),
            required_fields=("ParentId", "SobjectType"),
        ),
        SoqlDataset(
            name="setup_entity_access",
            source="rest",
            sobject="SetupEntityAccess",
            requires_permission="View Setup and Configuration",
            desired_fields=("ParentId", "SetupEntityId", "SetupEntityType"),
            required_fields=("ParentId", "SetupEntityId", "SetupEntityType"),
            where=(
                "SetupEntityType IN ('ApexClass','ApexPage','FlowDefinition','ConnectedApplication','CustomPermission')"
            ),
            where_fields=("SetupEntityType",),
        ),
        SoqlDataset(
            name="login_history",
            source="rest",
            sobject="LoginHistory",
            requires_permission="Manage Users",
            desired_fields=(
                "UserId",
                "LoginTime",
                "LoginType",
                "Status",
                "SourceIp",
                "Application",
                "TlsProtocol",
                "CipherSuite",
                "AuthenticationServiceId",
                "Platform",
            ),
            required_fields=("UserId", "LoginTime"),
            where="LoginTime = LAST_N_DAYS:30",
            where_fields=("LoginTime",),
            order_by="LoginTime DESC, Id",
        ),
        SoqlDataset(
            name="setup_audit_trail",
            source="rest",
            sobject="SetupAuditTrail",
            requires_permission="View Setup and Configuration",
            desired_fields=(
                "Id",
                "Action",
                "Section",
                "Display",
                "CreatedDate",
                "CreatedById",
                "DelegateUser",
            ),
            relationship_fields=("CreatedBy.Username",),
            required_fields=("Id", "Action", "CreatedDate"),
            where="CreatedDate = LAST_N_DAYS:90",
            where_fields=("CreatedDate",),
            order_by="CreatedDate DESC, Id",
        ),
        SoqlDataset(
            name="sites",
            source="rest",
            sobject="Site",
            requires_permission="View Setup and Configuration",
            desired_fields=(
                "Id",
                "Name",
                "Subdomain",
                "UrlPathPrefix",
                "Status",
                "SiteType",
                "GuestUserId",
                "MasterLabel",
            ),
            required_fields=("Id", "Name"),
        ),
        SoqlDataset(
            name="networks",
            source="rest",
            sobject="Network",
            requires_permission="View Setup and Configuration",
            desired_fields=(
                "Id",
                "Name",
                "Status",
                "UrlPathPrefix",
                "SelfRegProfileId",
                "OptionsSelfRegistrationEnabled",
                "OptionsGuestChatterEnabled",
                "OptionsAllowMembersToFlag",
                "OptionsShowAllNetworkSettings",
                "OptionsGuestFileAccessEnabled",
                "OptionsApiAccessEnabled",
            ),
            required_fields=("Id", "Name"),
        ),
        SoqlDataset(
            name="connected_apps",
            source="rest",
            sobject="ConnectedApplication",
            requires_permission="View Setup and Configuration",
            desired_fields=(
                "Id",
                "Name",
                "OptionsAllowAdminApprovedUsersOnly",
                "OptionsRefreshTokenValidityMetric",
                "RefreshTokenValidityPeriod",
                "OptionsHasSessionLevelPolicy",
                "OptionsIsInternal",
                "OptionsFullContentPushNotifications",
                "StartUrl",
                "MobileSessionTimeout",
                "PinLength",
            ),
            required_fields=("Id", "Name"),
        ),
        SoqlDataset(
            name="oauth_tokens",
            source="rest",
            sobject="OauthToken",
            requires_permission="View Setup and Configuration",
            desired_fields=(
                "Id",
                "AppName",
                "UserId",
                "CreatedDate",
                "LastUsedDate",
                "UseCount",
                "AppMenuItemId",
            ),
            required_fields=("Id",),
        ),
        SoqlDataset(
            name="remote_sites",
            source="tooling",
            sobject="RemoteProxy",
            requires_permission="View Setup and Configuration",
            desired_fields=(
                "Id",
                "SiteName",
                "EndpointUrl",
                "IsActive",
                "DisableProtocolSecurity",
                "ProtocolMismatch",
                "Description",
            ),
            required_fields=("Id", "EndpointUrl"),
            transform=normalize_remote_sites,
        ),
        SoqlDataset(
            name="csp_trusted_sites",
            source="tooling",
            sobject="CspTrustedSite",
            requires_permission="View Setup and Configuration",
            desired_fields=(
                "Id",
                "DeveloperName",
                "EndpointUrl",
                "IsActive",
                "Context",
                "IsApplicableToConnectSrc",
                "IsApplicableToScriptSrc",
                "IsApplicableToFrameSrc",
                "IsApplicableToImgSrc",
                "IsApplicableToStyleSrc",
                "IsApplicableToFontSrc",
                "IsApplicableToMediaSrc",
            ),
            required_fields=("Id",),
        ),
        SoqlDataset(
            name="named_credentials",
            source="rest",
            sobject="NamedCredential",
            requires_permission="View Setup and Configuration",
            desired_fields=("Id", "DeveloperName", "Endpoint", "PrincipalType", "NamespacePrefix"),
            required_fields=("Id",),
        ),
        SoqlDataset(
            name="certificates",
            source="tooling",
            sobject="Certificate",
            requires_permission="View Setup and Configuration",
            desired_fields=(
                "Id",
                "DeveloperName",
                "MasterLabel",
                "ExpirationDate",
                "KeySize",
                "IsPrivateKeyExportable",
                "OptionsIsCaSigned",
            ),
            required_fields=("Id",),
        ),
        SoqlDataset(
            name="auth_providers",
            source="rest",
            sobject="AuthProvider",
            requires_permission="View Setup and Configuration",
            desired_fields=(
                "Id",
                "DeveloperName",
                "ProviderType",
                "RegistrationHandlerId",
                "ExecutionUserId",
            ),
            required_fields=("Id",),
        ),
        SoqlDataset(
            name="installed_packages",
            source="tooling",
            sobject="InstalledSubscriberPackage",
            requires_permission="View Setup and Configuration",
            desired_fields=("Id",),
            relationship_fields=(
                "SubscriberPackage.NamespacePrefix",
                "SubscriberPackage.Name",
                "SubscriberPackageVersion.Name",
                "SubscriberPackageVersion.MajorVersion",
                "SubscriberPackageVersion.MinorVersion",
                "SubscriberPackageVersion.IsManaged",
            ),
            required_fields=(),
        ),
        SoqlDataset(
            name="apex_classes",
            source="tooling",
            sobject="ApexClass",
            requires_permission="Author Apex",
            desired_fields=("Id", "Name", "Body", "ApiVersion", "Status", "LengthWithoutComments"),
            required_fields=("Id", "Name"),
            where_fields=("NamespacePrefix",),
            where_fn=_namespace_where,
        ),
        SoqlDataset(
            name="apex_triggers",
            source="tooling",
            sobject="ApexTrigger",
            requires_permission="Author Apex",
            desired_fields=("Id", "Name", "Body", "TableEnumOrId", "ApiVersion"),
            required_fields=("Id", "Name"),
            where_fields=("NamespacePrefix",),
            where_fn=_namespace_where,
        ),
        SoqlDataset(
            name="visualforce_pages",
            source="tooling",
            sobject="ApexPage",
            requires_permission="Customize Application",
            desired_fields=("Id", "Name", "Markup", "ApiVersion"),
            required_fields=("Id", "Name"),
            where_fields=("NamespacePrefix",),
            where_fn=_namespace_where,
        ),
        SoqlDataset(
            name="visualforce_components",
            source="tooling",
            sobject="ApexComponent",
            requires_permission="Customize Application",
            desired_fields=("Id", "Name", "Markup"),
            required_fields=("Id", "Name"),
            where_fields=("NamespacePrefix",),
            where_fn=_namespace_where,
        ),
        SoqlDataset(
            name="aura_sources",
            source="tooling",
            sobject="AuraDefinition",
            requires_permission="Customize Application",
            desired_fields=("Id", "DefType", "Source"),
            relationship_fields=("AuraDefinitionBundle.DeveloperName",),
            required_fields=("Id",),
            where_fields=("AuraDefinitionBundle.NamespacePrefix",),
            where_fn=_aura_where,
        ),
        SoqlDataset(
            name="lwc_sources",
            source="tooling",
            sobject="LightningComponentResource",
            requires_permission="Customize Application",
            desired_fields=("Id", "FilePath", "Source"),
            relationship_fields=("LightningComponentBundle.DeveloperName",),
            required_fields=("Id",),
            where_fields=("LightningComponentBundle.NamespacePrefix", "FilePath"),
            where_fn=_lwc_where,
        ),
        SoqlDataset(
            name="trace_flags",
            source="tooling",
            sobject="TraceFlag",
            requires_permission="View Setup and Configuration",
            desired_fields=(
                "Id",
                "TracedEntityId",
                "LogType",
                "StartDate",
                "ExpirationDate",
                "DebugLevelId",
            ),
            required_fields=("Id",),
        ),
        SoqlDataset(
            name="content_distributions",
            source="rest",
            sobject="ContentDistribution",
            requires_permission="View All Data",
            desired_fields=(
                "Id",
                "Name",
                "DistributionPublicUrl",
                "PreferencesPasswordRequired",
                "ExpiryDate",
                "PreferencesExpires",
                "PreferencesAllowViewInBrowser",
                "CreatedDate",
                "ContentDocumentId",
            ),
            required_fields=("Id",),
            transform=_host_only,
        ),
        SoqlDataset(
            name="public_documents",
            source="rest",
            sobject="Document",
            requires_permission="View All Data",
            desired_fields=("Id", "Name", "Type", "FolderId"),
            required_fields=("Id",),
            where="IsPublic = true",
            where_fields=("IsPublic",),
        ),
        SoqlDataset(
            name="transaction_security_policies",
            source="rest",
            sobject="TransactionSecurityPolicy",
            requires_permission="Transaction Security",
            desired_fields=("Id", "DeveloperName", "State", "Type", "Action"),
            required_fields=("Id",),
        ),
        SoqlDataset(
            name="encryption_secrets",
            source="rest",
            sobject="TenantSecret",
            requires_permission="Manage Encryption Keys",
            desired_fields=("Id", "Type", "Status"),
            required_fields=("Id",),
        ),
    ]
