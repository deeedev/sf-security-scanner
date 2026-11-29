"""Authentication rules."""

from __future__ import annotations

import re
from typing import Any

from sfsec.coerce import as_true
from sfsec.engine.models import AffectedItem, Finding, Severity
from sfsec.engine.rule import RuleContext, RuleOutcome, build_finding, registered, rule
from sfsec.rules.support import (
    active_users,
    done,
    experience_active,
    failed,
    ip_ranges,
    one,
    profile_name,
    user_item,
    within_window,
)

_MFA = ("https://help.salesforce.com/s/articleView?id=sf.security_mfa.htm&type=5",)
_NETWORK = ("https://help.salesforce.com/s/articleView?id=sf.security_networkaccess.htm&type=5",)
_SAML = ("https://help.salesforce.com/s/articleView?id=sf.sso_saml.htm&type=5",)
_PROVIDER = ("https://help.salesforce.com/s/articleView?id=sf.sso_provider_parent.htm&type=5",)
_OAUTH = ("https://help.salesforce.com/s/articleView?id=sf.remoteaccess_oauth_flows.htm&type=5",)
_MFA_FIELDS = (
    "HasTotp",
    "HasSecurityKey",
    "HasU2F",
    "HasSalesforceAuthenticator",
    "HasVerifiedMobileNumber",
    "HasUserVerifiedMobileNumber",
    "HasBuiltInAuthenticator",
)
_PRIVILEGED = (
    "PermissionsModifyAllData",
    "PermissionsViewAllData",
    "PermissionsAuthorApex",
    "PermissionsManageUsers",
)
_PASSWORD_LOGINS = {
    "other apex api",
    "partner product",
    "soap enterprise",
    "soap partner",
}
_PASSWORD_APP = re.compile(r"(?i)username[- ]password|user-password")
_SOCIAL = re.compile(r"(?i)facebook|google|linkedin|twitter|janrain|apple|slack")
_SSO_NOTE = "Users with a FederationIdentifier are treated as SSO and are excluded."


@rule(
    id="AUTH-001",
    title="Internal users without MFA or SSO",
    category="Authentication",
    severity=Severity.HIGH,
    requires=("users", "mfa_methods"),
    description=(
        "Active internal users (UserType Standard) with no registered MFA method and no FederationIdentifier. "
        + _SSO_NOTE
        + " The rule is not evaluated when MFA methods could not be read."
    ),
    risk=(
        "A password-only internal user can be phished. MFA or SSO is the control that stops a stolen password from "
        "becoming a session."
    ),
    remediation=(
        "Open Setup > Identity > Multi-Factor Authentication and require MFA for UI logins. "
        "Enrol each listed user under Setup > Users > Users, or set a FederationIdentifier and send them through SSO."
    ),
    references=_MFA,
    tags=("mfa",),
)
def check_user_mfa(ctx: RuleContext) -> RuleOutcome:
    """A user with any verified factor is enrolled. Federation is the only SSO signal available here."""
    missing = [
        user
        for user in active_users(ctx)
        if _interactive_internal(ctx, user) and not _federated(user) and not _enrolled(ctx, str(user["Id"]))
    ]
    if not missing:
        return done()
    return one(
        "AUTH-001",
        summary=f"{len(missing)} internal user(s) have no MFA method. {_SSO_NOTE}",
        affected=[user_item(user, "no MFA method") for user in missing],
        evidence={"total": len(missing), "assumption": _SSO_NOTE},
    )


@rule(
    id="AUTH-002",
    title="Administrator without an MFA method",
    category="Authentication",
    severity=Severity.CRITICAL,
    requires=("users", "permission_sets", "permission_set_assignments", "mfa_methods"),
    description=(
        "Active users with Modify All Data who have no registered MFA method. "
        "A FederationIdentifier does not exempt an administrator."
    ),
    risk="An administrator without MFA is one phished password away from full access to data and configuration.",
    remediation=(
        "Open Setup > Users > Users for each administrator and register a verified MFA method. "
        "Do not leave Modify All Data on an account that cannot complete MFA."
    ),
    references=_MFA,
    tags=("mfa", "admin"),
)
def check_admin_mfa(ctx: RuleContext) -> RuleOutcome:
    """Admins are a subset of AUTH-001 and are reported on their own because the severity is critical."""
    missing = []
    for user in active_users(ctx):
        if "PermissionsModifyAllData" not in ctx.effective_permissions(str(user["Id"])):
            continue
        if not _enrolled(ctx, str(user["Id"])):
            missing.append(user)
    if not missing:
        return done()
    return one(
        "AUTH-002",
        summary=f"{len(missing)} administrator(s) have no MFA method",
        affected=[user_item(user, "admin without MFA") for user in missing],
        evidence={"total": len(missing)},
    )


@rule(
    id="AUTH-003",
    title="Privileged profile has no login IP ranges",
    category="Authentication",
    severity=Severity.MEDIUM,
    requires=("users", "permission_sets", "permission_set_assignments", "profiles_metadata"),
    description=(
        "Profiles of active users with Modify All Data, View All Data, Author Apex, or Manage Users "
        "that have no login IP ranges in profile metadata. A profile nobody active holds is not listed."
    ),
    risk=(
        "Without a login IP range, those users can authenticate from any network once they have a password or a "
        "session."
    ),
    remediation=(
        "Open Setup > Users > Profiles, edit the profile, and add Login IP Ranges that cover only the networks those "
        "users use."
    ),
    references=_NETWORK,
    tags=("network",),
)
def check_privileged_profile_ranges(ctx: RuleContext) -> RuleOutcome:
    """An empty loginIpRanges list is the same as a missing list."""
    ranges_by_name = {}
    for record in ctx.records("profiles_metadata"):
        name = record.get("fullName")
        if not isinstance(name, str):
            continue
        ranges_by_name[name] = ip_ranges(record.get("loginIpRanges"))
    flagged = []
    seen: set[str] = set()
    for user in active_users(ctx):
        if not any(permission in ctx.effective_permissions(str(user["Id"])) for permission in _PRIVILEGED):
            continue
        name = profile_name(user)
        if not name or name in seen:
            continue
        seen.add(name)
        if ranges_by_name.get(name):
            continue
        flagged.append(name)
    if not flagged:
        return done()
    return one(
        "AUTH-003",
        summary=f"{len(flagged)} privileged profile(s) have no login IP ranges",
        affected=[AffectedItem(type="Profile", id=name, name=name, detail="no login IP ranges") for name in flagged],
        evidence={"total": len(flagged)},
    )


@rule(
    id="AUTH-004",
    title="SAML single sign-on uses SHA-1 or SAML below 2.0",
    category="Authentication",
    severity=Severity.MEDIUM,
    requires=("saml_sso",),
    description=(
        "SAML configs whose request signature method contains SHA-1, or whose samlVersion is present and below 2.0. "
        "A missing signature method or version is skipped."
    ),
    risk="SHA-1 request signing can be forged, and SAML 1.1 does not carry the protections later profiles assume.",
    remediation=(
        "Open Setup > Identity > Single Sign-On Settings. Edit the SAML configuration, "
        "set the request signature method to RSA-SHA256, and set the SAML version to 2.0."
    ),
    references=_SAML,
    tags=("saml",),
)
def check_saml(ctx: RuleContext) -> RuleOutcome:
    """SHA-256 is not a hit. A version string of 2.0 or SAML 2.0 is not a hit."""
    findings = []
    for record in ctx.records("saml_sso"):
        issues = []
        method = record.get("requestSignatureMethod")
        if isinstance(method, str) and re.search(r"sha-?1(?!\d)", method, re.IGNORECASE):
            issues.append(f"request signature {method}")
        version = record.get("samlVersion")
        if isinstance(version, str) and version.strip() and _saml_below_2(version):
            issues.append(f"SAML version {version}")
        if not issues:
            continue
        name = str(record.get("fullName") or record.get("Id") or "saml")
        findings.append(
            _saml_finding(name, issues),
        )
    return failed(findings)


@rule(
    id="AUTH-005",
    title="Auth provider needs review",
    category="Authentication",
    severity=Severity.LOW,
    requires=("auth_providers",),
    description=(
        "Auth providers that have a registration handler and no execution user, "
        "or social providers (Facebook, Google, LinkedIn, Twitter, and similar) while a site or network is active."
    ),
    risk=(
        "A registration handler without an execution user fails open or runs as a surprising user. "
        "A social login on an Experience Cloud site is another front door."
    ),
    remediation=(
        "Open Setup > Identity > Auth. Providers. Set an execution user on every provider that has a registration "
        "handler, "
        "and disable social providers that the Experience Cloud site does not need."
    ),
    references=_PROVIDER,
    tags=("sso",),
)
def check_auth_providers(ctx: RuleContext) -> RuleOutcome:
    """Social providers are only listed when an Experience Cloud site or network is active."""
    sites = experience_active(ctx)
    findings = []
    for record in ctx.records("auth_providers"):
        reasons = []
        handler = record.get("RegistrationHandlerId")
        execution = record.get("ExecutionUserId")
        if handler and not execution:
            reasons.append("registration handler without an execution user")
        provider = str(record.get("ProviderType") or "")
        if sites and _SOCIAL.search(provider):
            reasons.append(f"social provider {provider} with an active site")
        if not reasons:
            continue
        name = str(record.get("DeveloperName") or record.get("Id") or provider)
        item_id = str(record.get("Id") or name)
        findings.append(
            one(
                "AUTH-005",
                summary=f"Auth provider {name}: {'; '.join(reasons)}",
                affected=[AffectedItem(type="AuthProvider", id=item_id, name=name, detail="; ".join(reasons))],
                evidence={"total": 1, "reasons": reasons},
            ).findings[0]
        )
    return failed(findings)


@rule(
    id="AUTH-006",
    title="Username-password API logins",
    category="Authentication",
    severity=Severity.MEDIUM,
    requires=("login_history",),
    description=(
        "Logins in the last 30 days whose LoginType is Other Apex API, Partner Product, SOAP Enterprise, "
        "or SOAP Partner, or whose Application names a username-password OAuth flow."
    ),
    risk="Username-password API logins send a long-lived password and skip the OAuth consent and certificate controls.",
    remediation=(
        "Open Setup > Users > Users > Login History to find the client, then move it to an OAuth JWT bearer "
        "or client-credentials flow under Setup > App Manager. Disable the username-password OAuth policy when "
        "the clients are gone."
    ),
    references=_OAUTH,
    tags=("oauth",),
)
def check_password_api_logins(ctx: RuleContext) -> RuleOutcome:
    """Rows without LoginTime are kept, because the login history dataset is already limited to 30 days."""
    flagged = []
    for row in ctx.records("login_history"):
        if not within_window(row.get("LoginTime"), ctx.now, 30):
            continue
        login_type = str(row.get("LoginType") or "")
        application = str(row.get("Application") or "")
        if login_type.lower() not in _PASSWORD_LOGINS and _PASSWORD_APP.search(application) is None:
            continue
        item_id = str(row.get("Id") or f"{row.get('UserId')}:{row.get('LoginTime')}:{login_type}")
        flagged.append(
            AffectedItem(
                type="LoginHistory",
                id=item_id,
                name=login_type or application,
                detail=str(row.get("UserId") or ""),
            )
        )
    if not flagged:
        return done()
    return one(
        "AUTH-006",
        summary=f"{len(flagged)} username-password API login(s) in the last 30 days",
        affected=flagged,
        evidence={"total": len(flagged)},
    )


def _interactive_internal(ctx: RuleContext, user: dict[str, Any]) -> bool:
    """Standard users who sign in to the UI. API-only and integration licences are excluded.

    Chatter-only (CsnOnly), guest, and portal UserType values are not Standard.
    A frozen user stays in this set: freezing is a separate finding.
    """
    if user.get("IsActive") is not True or user.get("UserType") != "Standard":
        return False
    if not isinstance(user.get("Id"), str):
        return False
    if "PermissionsApiUserOnly" in ctx.effective_permissions(str(user["Id"])):
        return False
    return not _integration_licence(user)


def _integration_licence(user: dict[str, Any]) -> bool:
    """True when the snapshot already carries a Salesforce Integration user licence.

    The collector does not query UserLicense. A missing field is not a match.
    """
    profile = user.get("Profile")
    if not isinstance(profile, dict):
        return False
    licence = profile.get("UserLicense")
    if isinstance(licence, dict):
        licence = licence.get("Name")
    if not isinstance(licence, str):
        return False
    return "integration" in licence.lower()


def _federated(user: dict[str, Any]) -> bool:
    value = user.get("FederationIdentifier")
    return isinstance(value, str) and bool(value.strip())


def _enrolled(ctx: RuleContext, user_id: str) -> bool:
    for row in ctx.records("mfa_methods"):
        if row.get("UserId") != user_id:
            continue
        if any(as_true(row.get(field)) for field in _MFA_FIELDS):
            return True
    return False


def _saml_below_2(version: str) -> bool:
    match = re.search(r"(\d+)(?:\.(\d+))?", version)
    if match is None:
        return False
    major = int(match.group(1))
    return major < 2


def _saml_finding(name: str, issues: list[str]) -> Finding:
    return build_finding(
        registered("AUTH-004"),
        summary=f"SAML config {name}: {'; '.join(issues)}",
        affected=[AffectedItem(type="SamlSsoConfig", id=name, name=name, detail="; ".join(issues))],
        evidence={"total": 1, "issues": issues},
    )
