"""In-memory Salesforce org for collector tests. No sockets are opened."""

from __future__ import annotations

import re
import threading
from collections import defaultdict
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx

from sfsec.collect.datasets import load_datasets
from sfsec.collect.registry import all_datasets

INSTANCE = "https://example.test"
USER_ID = "005USER00000001"
ORG_ID = "00DFAKEORG001"
GUEST_PS = "0PSGUEST0000001"
PROFILE_GUEST = "00eGUEST0000001"


class FakeOrg:
    """Routes describe, SOQL, limits, and metadata SOAP for one pretend org."""

    def __init__(
        self,
        *,
        remaining: int | None = 10000,
        omit_daily_limit: bool = False,
        fail_sobject: str | None = None,
        daily_limit_after_org: bool = False,
        hide_permission_set: bool = False,
        omit_remote_description: bool = False,
        namespace: str = "Acme",
    ) -> None:
        self.remaining = remaining
        self.omit_daily_limit = omit_daily_limit
        self.fail_sobject = fail_sobject
        self.daily_limit_after_org = daily_limit_after_org
        self.hide_permission_set = hide_permission_set
        self.omit_remote_description = omit_remote_description
        self.namespace = namespace
        self.queries: list[str] = []
        self.describe_hits: dict[str, int] = defaultdict(int)
        self.soap_posts = 0
        self._lock = threading.Lock()
        self._fields, self._rels = _catalog()

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = urlsplit(str(request.url)).path
        if path in {"/services/data", "/services/data/"}:
            return _json([{"version": "62.0", "label": "Winter"}, {"version": "61.0", "label": "Summer"}])
        if path.endswith("/limits"):
            if self.omit_daily_limit:
                return _json({})
            return _json({"DailyApiRequests": {"Remaining": self.remaining, "Max": 100000}})
        if path.endswith("/describe"):
            return self._describe(path)
        if request.method == "POST" and "/services/Soap/m/" in path:
            return self._soap(request.content)
        if path.endswith("/query") or "/query/" in path:
            return self._query(request)
        return httpx.Response(404, json=[{"message": "not found", "errorCode": "NOT_FOUND"}])

    def _describe(self, path: str) -> httpx.Response:
        name = path.rstrip("/").split("/")[-2]
        with self._lock:
            self.describe_hits[name] += 1
        if name == "PermissionSet" and self.hide_permission_set:
            return httpx.Response(404, json=[{"message": "not found", "errorCode": "NOT_FOUND"}])
        fields = set(self._fields.get(name, set()))
        fields.add("Id")
        if name == "RemoteProxy" and self.omit_remote_description:
            fields.discard("Description")
        payload = {
            "name": name,
            "fields": [{"name": field, "relationshipName": None} for field in sorted(fields)],
        }
        for rel in sorted(self._rels.get(name, set())):
            payload["fields"].append({"name": f"{rel}Id", "relationshipName": rel})
        return _json(payload)

    def _query(self, request: httpx.Request) -> httpx.Response:
        soql = parse_qs(urlsplit(str(request.url)).query).get("q", [""])[0]
        with self._lock:
            self.queries.append(soql)
        match = re.search(r"\bFROM\s+([A-Za-z0-9_]+)", soql)
        sobject = match.group(1) if match else ""
        if self.daily_limit_after_org and sobject != "Organization":
            return httpx.Response(
                403,
                json=[
                    {
                        "message": "TotalRequests Limit exceeded.",
                        "errorCode": "REQUEST_LIMIT_EXCEEDED",
                    }
                ],
            )
        if self.fail_sobject and sobject == self.fail_sobject:
            return httpx.Response(500, json=[{"message": "boom", "errorCode": "UNKNOWN_EXCEPTION"}])
        if "COUNT()" in soql.upper():
            return _json({"totalSize": 1, "done": True, "records": []})
        rows = _rows(sobject, namespace=self.namespace)
        return _json({"totalSize": len(rows), "done": True, "records": rows})

    def _soap(self, body: bytes) -> httpx.Response:
        text = body.decode("utf-8", errors="replace")
        with self._lock:
            self.soap_posts += 1
        if self.daily_limit_after_org:
            return httpx.Response(
                500,
                content=_fault("REQUEST_LIMIT_EXCEEDED", "TotalRequests Limit exceeded."),
                headers={"Content-Type": "text/xml"},
            )
        if "describeMetadata" in text:
            return _xml(_describe_metadata())
        type_name = _tag(text, "type") or "Unknown"
        if "listMetadata" in text:
            return _xml(_list_metadata(type_name))
        return _xml(_read_metadata(type_name))


def _catalog() -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    load_datasets()
    fields: dict[str, set[str]] = defaultdict(set)
    rels: dict[str, set[str]] = defaultdict(set)
    for dataset in all_datasets():
        sobject = getattr(dataset, "sobject", None)
        if not sobject:
            continue
        for name in getattr(dataset, "desired_fields", ()):
            _place(name, sobject, fields, rels)
        for name in getattr(dataset, "relationship_fields", ()):
            _place(name, sobject, fields, rels)
        for name in getattr(dataset, "where_fields", ()):
            _place(name, sobject, fields, rels)
    fields["User"].update({"Username", "Name", "Email", "IsActive", "UserType", "ProfileId"})
    rels["User"].add("Profile")
    fields["PermissionSet"].update(
        {
            "IsOwnedByProfile",
            "ProfileId",
            "PermissionsModifyAllData",
            "PermissionsViewSetup",
            "PermissionsManageTwoFactor",
            "PermissionsManageMFA",
            "Type",
            "PermissionSetGroupId",
            "Label",
            "Name",
        }
    )
    rels["PermissionSet"].add("Profile")
    rels["PermissionSetAssignment"].add("Assignee")
    fields["PermissionSetAssignment"].update({"AssigneeId", "PermissionSetId", "PermissionSetGroupId"})
    fields["EntityDefinition"].update(
        {"QualifiedApiName", "InternalSharingModel", "ExternalSharingModel", "IsCustomizable", "IsCustomSetting"}
    )
    fields["EventLogFile"].update({"Id", "LogDate"})
    fields["FieldPermissions"].update({"ParentId", "SobjectType", "Field", "PermissionsRead", "PermissionsEdit"})
    fields["TwoFactorMethodsInfo"].update(
        {"UserId", "HasTotp", "HasSecurityKey", "HasSalesforceAuthenticator", "HasU2F"}
    )
    fields["ApexTestResult"].update(
        {"Outcome", "MethodName", "Message", "ApexClassId", "ApexTestRunResultId", "AsyncApexJobId"}
    )
    return fields, rels


def _place(name: str, sobject: str, fields: dict[str, set[str]], rels: dict[str, set[str]]) -> None:
    if "." in name:
        rels[sobject].add(name.split(".", 1)[0])
    else:
        fields[sobject].add(name)


def _rows(sobject: str, *, namespace: str) -> list[dict[str, Any]]:
    guest_profile = {"Name": "Guest License User", "UserType": "Guest"}
    admin_profile = {"Name": "System Administrator", "UserType": "Standard"}
    table: dict[str, list[dict[str, Any]]] = {
        "Organization": [
            {
                "attributes": {"type": "Organization"},
                "Id": ORG_ID,
                "Name": "Example Org",
                "OrganizationType": "Developer Edition",
                "IsSandbox": False,
                "InstanceName": "NA1",
                "NamespacePrefix": namespace,
            }
        ],
        "User": [
            {
                "attributes": {"type": "User"},
                "Id": USER_ID,
                "Username": "ada@example.test",
                "Name": "Ada Example",
                "Email": "ada@example.test",
                "IsActive": True,
                "UserType": "Standard",
                "ProfileId": "00eADMIN0000001",
                "Profile": admin_profile,
                "LastLoginDate": "2026-11-20T00:00:00Z",
            },
            {
                "attributes": {"type": "User"},
                "Id": "005GUEST0000001",
                "Username": "guest@example.test",
                "Name": "Guest",
                "Email": "guest@example.test",
                "IsActive": True,
                "UserType": "Guest",
                "ProfileId": PROFILE_GUEST,
                "Profile": guest_profile,
            },
        ],
        "PermissionSet": [
            {
                "attributes": {"type": "PermissionSet"},
                "Id": "0PSADMIN0000001",
                "Name": "Admin",
                "Label": "Admin",
                "IsOwnedByProfile": True,
                "ProfileId": "00eADMIN0000001",
                "Profile": admin_profile,
                "PermissionsModifyAllData": True,
                "PermissionsViewSetup": True,
                "PermissionsManageTwoFactor": True,
                "PermissionsManageMFA": True,
            },
            {
                "attributes": {"type": "PermissionSet"},
                "Id": GUEST_PS,
                "Name": "Guest",
                "Label": "Guest",
                "IsOwnedByProfile": True,
                "ProfileId": PROFILE_GUEST,
                "Profile": guest_profile,
                "PermissionsModifyAllData": False,
                "PermissionsViewSetup": False,
            },
        ],
        "PermissionSetAssignment": [
            {"Id": "0Pa000000000001", "AssigneeId": USER_ID, "PermissionSetId": "0PSADMIN0000001"}
        ],
        "FieldPermissions": [
            {
                "Id": "01k000000000001",
                "ParentId": GUEST_PS,
                "SobjectType": "Account",
                "Field": "Account.Name",
                "PermissionsRead": True,
                "PermissionsEdit": False,
            }
        ],
        "ContentDistribution": [
            {
                "attributes": {"type": "ContentDistribution"},
                "Id": "05DOPEN00000001",
                "Name": "Roadmap",
                "DistributionPublicUrl": "https://files.example.test/sfc/p/secret-path",
                "PreferencesPasswordRequired": False,
                "PreferencesExpires": False,
                "CreatedDate": "2026-11-01T00:00:00Z",
            }
        ],
        "SecurityHealthCheck": [{"Id": "0HC000000000001", "Score": 70, "DurableId": "hc"}],
        "SecurityHealthCheckRisks": [
            {"DurableId": "risk-1", "RiskType": "HIGH_RISK", "Setting": "Timeout", "SettingGroup": "Session"}
        ],
        "EntityDefinition": [
            {
                "QualifiedApiName": "Account",
                "InternalSharingModel": "Private",
                "ExternalSharingModel": "Private",
                "IsCustomizable": True,
                "IsCustomSetting": False,
            }
        ],
        "TwoFactorMethodsInfo": [{"UserId": USER_ID, "HasTotp": True, "HasSalesforceAuthenticator": False}],
        "LoginHistory": [
            {
                "UserId": USER_ID,
                "LoginTime": "2026-11-27T09:00:00Z",
                "Status": "Success",
                "SourceIp": "203.0.113.55",
                "LoginType": "Application",
            }
        ],
        "SetupAuditTrail": [
            {
                "Id": "0At000000000001",
                "Action": "changedpassword",
                "CreatedDate": "2026-11-01T00:00:00Z",
                "CreatedById": USER_ID,
                "CreatedBy": {"Username": "ada@example.test"},
            }
        ],
        "ApexClass": [
            {
                "Id": "01p000000000001",
                "Name": "Example",
                "Body": "public class Example {}",
                "NamespacePrefix": None,
                "Status": "Active",
            }
        ],
    }
    if sobject in table:
        return table[sobject]
    return [{"attributes": {"type": sobject}, "Id": "000000000000001", "Name": sobject}]


def _list_metadata(type_name: str) -> str:
    return _envelope(
        "listMetadataResponse",
        f"<result><fullName>{type_name}_One</fullName></result><result><fullName>{type_name}_Two</fullName></result>",
    )


def _read_metadata(type_name: str) -> str:
    if type_name == "SecuritySettings":
        inner = (
            "<fullName>Security</fullName>"
            "<sessionSettings><enableCSRFOnGet>true</enableCSRFOnGet><enableCSRFOnPost>true</enableCSRFOnPost></sessionSettings>"
            "<networkAccess><ipRanges><start>203.0.113.10</start><end>203.0.113.40</end></ipRanges></networkAccess>"
        )
    elif type_name == "Profile":
        inner = (
            "<fullName>Admin</fullName><userLicense>Salesforce</userLicense><custom>false</custom>"
            "<loginIpRanges><startAddress>198.51.100.8</startAddress><endAddress>198.51.100.20</endAddress></loginIpRanges>"
        )
    elif type_name == "SharingRules":
        inner = (
            "<fullName>Account</fullName>"
            "<sharingCriteriaRules><fullName>Team</fullName><accessLevel>Read</accessLevel>"
            "<sharedTo><allInternalUsers/></sharedTo></sharingCriteriaRules>"
        )
    elif type_name == "ConnectedApp":
        inner = (
            "<fullName>Example</fullName><oauthConfig>"
            "<consumerSecret>placeholder-secret</consumerSecret>"
            "<scopes>Api</scopes><scopes>Web</scopes>"
            "<callbackUrl>https://app.example.test/callback</callbackUrl>"
            "<isAdminApproved>true</isAdminApproved>"
            "</oauthConfig><oauthPolicy><ipRelaxation>ENFORCE</ipRelaxation></oauthPolicy>"
        )
    elif type_name == "ExternalClientApplication":
        inner = (
            "<fullName>Example_Eca</fullName><label>Example ECA</label>"
            "<distributionState>Local</distributionState>"
            "<contactEmail>sfsec-vuln@example.invalid</contactEmail>"
            "<orgScopedExternalApp>00DFAKEORG001:Example_Eca</orgScopedExternalApp>"
        )
    elif type_name == "ExtlClntAppOauthSettings":
        inner = (
            "<fullName>Example_Eca_oauth</fullName>"
            "<externalClientApplication>Example_Eca</externalClientApplication>"
            "<label>Example ECA Oauth</label>"
            "<commaSeparatedOauthScopes>Api, Web</commaSeparatedOauthScopes>"
        )
    elif type_name == "ExtlClntAppGlobalOauthSettings":
        inner = (
            "<fullName>Example_Eca_glbl</fullName>"
            "<externalClientApplication>Example_Eca</externalClientApplication>"
            "<consumerKey>3MVGexampleConsumerKey</consumerKey>"
            "<consumerSecret>eca-consumer-secret-value</consumerSecret>"
            "<callbackUrl>https://app.example.test/callback</callbackUrl>"
            "<isPkceRequired>true</isPkceRequired>"
            "<isSecretRequiredForRefreshToken>true</isSecretRequiredForRefreshToken>"
            "<oauthLink>00DFAKEORG001:consumer</oauthLink>"
        )
    elif type_name == "ExtlClntAppOauthConfigurablePolicies":
        inner = (
            "<fullName>Example_Eca_plcy</fullName>"
            "<externalClientApplication>Example_Eca</externalClientApplication>"
            "<permittedUsersPolicyType>AdminApprovedPreAuthorized</permittedUsersPolicyType>"
            "<refreshTokenPolicyType>SpecificLifetime</refreshTokenPolicyType>"
            "<ipRelaxationPolicyType>Enforce</ipRelaxationPolicyType>"
        )
    elif type_name == "ExtlClntAppConfigurablePolicies":
        inner = (
            "<fullName>Example_Eca_plugins</fullName>"
            "<externalClientApplication>Example_Eca</externalClientApplication>"
            "<isEnabled>true</isEnabled><isOauthPluginEnabled>true</isOauthPluginEnabled>"
        )
    elif type_name == "CorsWhitelistOrigin":
        inner = "<fullName>https://app.example.test</fullName><urlPattern>https://app.example.test</urlPattern>"
    elif type_name == "SamlSsoConfig":
        cert = "BEGIN CERTIFICATE " + ("A" * 90)
        inner = (
            f"<fullName>ExampleSSO</fullName><issuer>https://idp.example.test</issuer>"
            f"<samlVersion>SAML 2.0</samlVersion><validationCert>{cert}</validationCert>"
        )
    else:
        inner = f"<fullName>{type_name}</fullName>"
    return _envelope("readMetadataResponse", f"<result><records>{inner}</records></result>")


def _describe_metadata() -> str:
    objects = "".join(
        f"<metadataObjects><xmlName>{name}</xmlName></metadataObjects>"
        for name in (
            "SecuritySettings",
            "Profile",
            "SharingRules",
            "ConnectedApp",
            "CorsWhitelistOrigin",
            "SamlSsoConfig",
            "ExternalClientApplication",
            "ExtlClntAppOauthSettings",
            "ExtlClntAppGlobalOauthSettings",
            "ExtlClntAppOauthConfigurablePolicies",
            "ExtlClntAppConfigurablePolicies",
        )
    )
    return _envelope("describeMetadataResponse", f"<result>{objects}</result>")


def _envelope(operation: str, inner: str) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">'
        f"<soapenv:Body><{operation}>{inner}</{operation}></soapenv:Body>"
        "</soapenv:Envelope>"
    )


def _fault(code: str, message: str) -> bytes:
    xml = _envelope("Fault", f"<faultcode>{code}</faultcode><faultstring>{message}</faultstring>")
    return xml.encode("utf-8")


def _tag(text: str, name: str) -> str | None:
    match = re.search(rf"<(?:[\w-]+:)?{name}>([^<]+)</(?:[\w-]+:)?{name}>", text)
    return match.group(1) if match else None


def _json(payload: object) -> httpx.Response:
    return httpx.Response(200, json=payload)


def _xml(text: str) -> httpx.Response:
    return httpx.Response(200, content=text.encode("utf-8"), headers={"Content-Type": "text/xml"})
