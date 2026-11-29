"""Connected apps, certificates, packages, and named credentials."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from sfsec.coerce import as_false, as_int, as_true
from sfsec.engine.models import AffectedItem, Severity
from sfsec.engine.rule import RuleContext, RuleOutcome, build_finding, registered, rule
from sfsec.rules.support import done, failed, normalize_name, skip
from sfsec.timeutil import parse_datetime

_APPS = ("https://help.salesforce.com/s/articleView?id=sf.connected_app_overview.htm&type=5",)
_OAUTH = ("https://help.salesforce.com/s/articleView?id=sf.connected_app_manage_oauth.htm&type=5",)
_CERTS = ("https://help.salesforce.com/s/articleView?id=sf.security_keys_about.htm&type=5",)
_PACKAGES = ("https://help.salesforce.com/s/articleView?id=sf.distribution_installed_packages.htm&type=5",)
_NAMED = ("https://help.salesforce.com/s/articleView?id=sf.named_credentials_about.htm&type=5",)


@rule(
    id="INTEG-001",
    title="Connected app allows all users to self-authorize",
    category="Integrations",
    severity=Severity.MEDIUM,
    requires=("connected_apps", "oauth_tokens"),
    description=(
        "Connected apps where all users may self-authorize (OptionsAllowAdminApprovedUsersOnly is false, "
        "or metadata isAdminApproved is false) and at least one OAuth token exists for the app."
    ),
    risk="Anyone who can sign in can approve the app for themselves, and a token shows that has already happened.",
    remediation=(
        "Open Setup > App Manager, edit the connected app, and under OAuth Policies select "
        "Admin approved users are pre-authorized. Then assign the app with a permission set."
    ),
    references=_OAUTH,
    tags=("oauth",),
)
def check_self_authorize(ctx: RuleContext) -> RuleOutcome:
    """A missing admin-approved flag is not treated as false. A token is required."""
    findings = []
    for app in _apps(ctx):
        if not _self_authorize(app):
            continue
        tokens = _tokens_for(ctx, app)
        if not tokens:
            continue
        name = app["name"]
        findings.append(
            build_finding(
                registered("INTEG-001"),
                summary=f"Connected app {name} lets users self-authorize and has {len(tokens)} token(s)",
                affected=[AffectedItem(type="ConnectedApplication", id=app["id"], name=name, detail="self-authorize")],
                evidence={"total": len(tokens)},
            )
        )
    return failed(findings)


@rule(
    id="INTEG-002",
    title="OAuth tokens unused for too long",
    category="Integrations",
    severity=Severity.LOW,
    requires=("oauth_tokens",),
    description=(
        "One finding per connected app whose tokens have not been used for oauth_token_unused_days (default 90). "
        "A missing LastUsedDate counts as never used. A use on the cutoff day is still recent."
    ),
    risk=(
        "An unused token is still a credential. It should be revoked rather than left until someone remembers the "
        "integration."
    ),
    remediation=(
        "Open Setup > Security > Session Management or the user's OAuth connected apps and revoke tokens that have not "
        "been used. "
        "Then open Setup > App Manager and remove the connected app if the integration is gone."
    ),
    references=_OAUTH,
    tags=("oauth",),
)
def check_unused_tokens(ctx: RuleContext) -> RuleOutcome:
    """OAuth tokens unused for too long."""
    window = ctx.config.thresholds.oauth_token_unused_days
    cutoff = ctx.now - timedelta(days=window)
    grouped: dict[str, list[dict[str, Any]]] = {}
    for token in ctx.records("oauth_tokens"):
        used = parse_datetime(token.get("LastUsedDate"))
        if used is not None and used >= cutoff:
            continue
        name = str(token.get("AppName") or token.get("Id") or "token")
        grouped.setdefault(name, []).append(token)
    if not grouped:
        return done()
    findings = []
    for name, tokens in sorted(grouped.items()):
        findings.append(
            build_finding(
                registered("INTEG-002"),
                summary=f"{name} has {len(tokens)} OAuth token(s) unused for {window} days",
                affected=[
                    AffectedItem(
                        type="OauthToken",
                        id=str(token.get("Id") or f"{name}:{index}"),
                        name=name,
                        detail="unused",
                    )
                    for index, token in enumerate(tokens)
                ],
                evidence={"total": len(tokens), "unused_days": window},
            )
        )
    return failed(findings)


@rule(
    id="INTEG-003",
    title="Refresh token does not expire",
    category="Integrations",
    severity=Severity.MEDIUM,
    requires=("connected_apps",),
    description=(
        "Refresh token policy infinite, or a connected app whose RefreshTokenValidityPeriod is 0. "
        "A finite policy such as specific_lifetime passes."
    ),
    risk="A refresh token that lasts until someone revokes it survives password changes and employee departures.",
    remediation=(
        "Open Setup > App Manager, edit the connected app, and set the refresh token policy to expire after a "
        "period of inactivity "
        "or after a fixed lifetime."
    ),
    references=_OAUTH,
    tags=("oauth",),
)
def check_refresh_policy(ctx: RuleContext) -> RuleOutcome:
    """Refresh token does not expire."""
    findings = []
    for app in _apps(ctx):
        if not _infinite_refresh(app):
            continue
        findings.append(
            build_finding(
                registered("INTEG-003"),
                summary=f"Connected app {app['name']} refresh tokens do not expire",
                affected=[
                    AffectedItem(type="ConnectedApplication", id=app["id"], name=app["name"], detail="infinite refresh")
                ],
                evidence={"total": 1, "policy": app.get("refresh_policy")},
            )
        )
    return failed(findings)


@rule(
    id="INTEG-004",
    title="Connected app has Full scope and relaxes IP restrictions",
    category="Integrations",
    severity=Severity.HIGH,
    requires=("connected_apps_metadata",),
    description=(
        "Full scope together with ipRelaxation BYPASS is high. Api plus RefreshToken with BYPASS is high. "
        "Full scope on its own is medium."
    ),
    risk=(
        "Full scope can call any API the user can call. Bypassing IP relaxation means that token works from any "
        "network."
    ),
    remediation=(
        "Open Setup > App Manager, edit the connected app, remove the Full scope, and set IP relaxation to enforce IP "
        "restrictions."
    ),
    references=_OAUTH,
    tags=("oauth",),
)
def check_scope_and_ip(ctx: RuleContext) -> RuleOutcome:
    """Connected app has Full scope and relaxes IP restrictions."""
    findings = []
    for app in _apps(ctx):
        scopes = {scope.lower() for scope in app["scopes"]}
        bypass = str(app.get("ip_relaxation") or "").upper() == "BYPASS"
        full = "full" in scopes
        api_refresh = "api" in scopes and "refreshtoken" in scopes
        if (full and bypass) or (api_refresh and bypass):
            severity = Severity.HIGH
            detail = "broad scope and IP relaxation bypass"
        elif full:
            severity = Severity.MEDIUM
            detail = "Full scope"
        else:
            continue
        findings.append(
            build_finding(
                registered("INTEG-004"),
                summary=f"Connected app {app['name']}: {detail}",
                severity=severity,
                affected=[AffectedItem(type="ConnectedApplication", id=app["id"], name=app["name"], detail=detail)],
                evidence={"total": 1, "scopes": sorted(scopes), "ip_relaxation": app.get("ip_relaxation")},
            )
        )
    return failed(findings)


@rule(
    id="INTEG-005",
    title="Connected app does not require PKCE or a secret for refresh",
    category="Integrations",
    severity=Severity.LOW,
    requires=("connected_apps_metadata",),
    description=(
        "isPkceRequired or isSecretRequiredForRefreshToken is explicitly false. "
        "The rule is not evaluated when neither field was collected."
    ),
    risk=(
        "A public client that refreshes tokens without PKCE, or a confidential client that refreshes without its "
        "secret, is easier to impersonate."
    ),
    remediation=(
        "Open Setup > App Manager, edit the connected app, and require PKCE and a secret for the refresh token flow."
    ),
    references=_OAUTH,
    tags=("oauth",),
)
def check_pkce(ctx: RuleContext) -> RuleOutcome:
    """Connected app does not require PKCE or a secret for refresh."""
    apps = _apps(ctx)
    if not apps or not any(app["saw_pkce_fields"] for app in apps):
        return skip("PKCE and refresh-secret fields were not in the snapshot")
    findings = []
    for app in apps:
        reasons = []
        if app["pkce_false"]:
            reasons.append("PKCE is not required")
        if app["secret_false"]:
            reasons.append("secret is not required for refresh")
        if not reasons:
            continue
        findings.append(
            build_finding(
                registered("INTEG-005"),
                summary=f"Connected app {app['name']}: {'; '.join(reasons)}",
                affected=[
                    AffectedItem(type="ConnectedApplication", id=app["id"], name=app["name"], detail="; ".join(reasons))
                ],
                evidence={"total": 1, "reasons": reasons},
            )
        )
    return failed(findings)


@rule(
    id="INTEG-006",
    title="Certificate expiry, key size, or exportable private key",
    category="Integrations",
    severity=Severity.HIGH,
    requires=("certificates",),
    description=(
        "One finding per certificate. Expiry inside cert_expiry_warning_days (default 30) "
        "is high, an already expired certificate is medium, a key shorter than 2048 bits "
        "is medium, and an exportable private key is low. The highest issue sets the severity."
    ),
    risk=(
        "An expired or weak certificate breaks SSO and signed requests, and an exportable "
        "private key can be copied out of the org."
    ),
    remediation=(
        "Open Setup > Security > Certificate and Key Management. Create a replacement "
        "certificate of at least 2048 bits, switch consumers to it before the old one "
        "expires, and leave the private key non-exportable unless a documented process "
        "requires the export."
    ),
    references=_CERTS,
    tags=("certificates",),
)
def check_certificates(ctx: RuleContext) -> RuleOutcome:
    """Boundary day of the warning window is included. Expired is not also 'expiring'."""
    window = ctx.config.thresholds.cert_expiry_warning_days
    findings = []
    for record in ctx.records("certificates"):
        if not isinstance(record.get("Id"), str):
            continue
        issues = _cert_issues(record, ctx, window)
        if not issues:
            continue
        severity = max(issues, key=lambda item: item[0].rank)[0]
        detail = "; ".join(text for _severity, text in issues)
        name = str(record.get("DeveloperName") or record.get("MasterLabel") or record["Id"])
        findings.append(
            build_finding(
                registered("INTEG-006"),
                summary=f"Certificate {name}: {detail}",
                severity=severity,
                affected=[AffectedItem(type="Certificate", id=record["Id"], name=name, detail=detail)],
                evidence={"total": len(issues), "issues": [text for _severity, text in issues]},
            )
        )
    return failed(findings)


@rule(
    id="INTEG-007",
    title="Installed packages",
    category="Integrations",
    severity=Severity.INFO,
    requires=("installed_packages",),
    description=(
        "Managed packages (a namespace is present) are an informational inventory. "
        "Packages with no namespace are unmanaged and are reported as low."
    ),
    risk=(
        "An unmanaged package is editable source inside the org. A managed package is third-party code the org has "
        "chosen to trust."
    ),
    remediation=(
        "Open Setup > Apps > Packaging > Installed Packages. Remove packages that are no longer used, "
        "and replace unmanaged packages with a managed package or source control."
    ),
    references=_PACKAGES,
    tags=("packages",),
)
def check_packages(ctx: RuleContext) -> RuleOutcome:
    """No installed packages is a pass. Managed and unmanaged are separate findings."""
    managed = []
    unmanaged = []
    for record in ctx.records("installed_packages"):
        package = record.get("SubscriberPackage")
        info = package if isinstance(package, dict) else {}
        namespace = info.get("NamespacePrefix")
        name = str(info.get("Name") or record.get("Id") or "package")
        item_id = str(record.get("Id") or name)
        item = AffectedItem(type="InstalledSubscriberPackage", id=item_id, name=name, detail=str(namespace or ""))
        if isinstance(namespace, str) and namespace.strip():
            managed.append(item)
        else:
            unmanaged.append(item)
    findings = []
    if managed:
        findings.append(
            build_finding(
                registered("INTEG-007"),
                summary=f"{len(managed)} managed package(s) installed",
                severity=Severity.INFO,
                affected=managed,
                evidence={"total": len(managed), "kind": "managed"},
            )
        )
    if unmanaged:
        findings.append(
            build_finding(
                registered("INTEG-007"),
                summary=f"{len(unmanaged)} unmanaged package(s) installed",
                severity=Severity.LOW,
                affected=unmanaged,
                evidence={"total": len(unmanaged), "kind": "unmanaged"},
            )
        )
    return failed(findings)


@rule(
    id="INTEG-008",
    title="Named credential uses a legacy principal",
    category="Integrations",
    severity=Severity.LOW,
    requires=("named_credentials",),
    description=(
        "Named credentials whose principal type is per-user or password. Named User and Anonymous are not findings."
    ),
    risk=(
        "Legacy named credentials store a password or a per-user secret in the older model, which external credentials "
        "replace."
    ),
    remediation=(
        "Open Setup > Security > Named Credentials. Recreate the credential with an External Credential "
        "instead of a per-user or password principal."
    ),
    references=_NAMED,
    tags=("named-credentials",),
)
def check_named_principal(ctx: RuleContext) -> RuleOutcome:
    """Named credential uses a legacy principal."""
    findings = []
    for record in ctx.records("named_credentials"):
        principal = str(record.get("PrincipalType") or "")
        if not _legacy_principal(principal) or not isinstance(record.get("Id"), str):
            continue
        name = str(record.get("DeveloperName") or record["Id"])
        findings.append(
            build_finding(
                registered("INTEG-008"),
                summary=f"Named credential {name} uses principal {principal}",
                affected=[AffectedItem(type="NamedCredential", id=record["Id"], name=name, detail=principal)],
                evidence={"total": 1, "principal": principal},
            )
        )
    return failed(findings)


def _apps(ctx: RuleContext) -> list[dict[str, Any]]:
    merged: dict[str, dict[str, Any]] = {}
    for record in ctx.records("connected_apps"):
        name = str(record.get("Name") or record.get("Id") or "")
        if not name:
            continue
        slot = _blank_app(name, str(record.get("Id") or name))
        slot["rest"] = record
        merged[normalize_name(name)] = slot
    for record in ctx.records("connected_apps_metadata"):
        full_name = str(record.get("fullName") or "")
        if not full_name:
            continue
        key = normalize_name(full_name)
        existing = merged.get(key)
        if existing is None:
            existing = _blank_app(full_name, full_name)
            merged[key] = existing
        existing["meta"] = record
        _apply_metadata(existing, record)
    for slot in merged.values():
        rest = slot.get("rest")
        if isinstance(rest, dict):
            period = rest.get("RefreshTokenValidityPeriod")
            if "RefreshTokenValidityPeriod" in rest and as_int(period) == 0:
                slot["infinite"] = True
            if "OptionsAllowAdminApprovedUsersOnly" in rest:
                slot["self_authorize"] = as_false(rest.get("OptionsAllowAdminApprovedUsersOnly"))
    return list(merged.values())


def _blank_app(name: str, item_id: str) -> dict[str, Any]:
    return {
        "name": name,
        "id": item_id,
        "rest": None,
        "meta": None,
        "scopes": [],
        "ip_relaxation": None,
        "refresh_policy": None,
        "infinite": False,
        "self_authorize": False,
        "pkce_false": False,
        "secret_false": False,
        "saw_pkce_fields": False,
    }


def _apply_metadata(slot: dict[str, Any], record: dict[str, Any]) -> None:
    oauth = record.get("oauthConfig")
    policy = record.get("oauthPolicy")
    oauth_map = oauth if isinstance(oauth, dict) else {}
    policy_map = policy if isinstance(policy, dict) else {}
    slot["scopes"] = _scope_names(oauth_map.get("scopes"))
    slot["ip_relaxation"] = policy_map.get("ipRelaxation")
    slot["refresh_policy"] = policy_map.get("refreshTokenPolicy")
    if isinstance(slot["refresh_policy"], str) and slot["refresh_policy"].lower() == "infinite":
        slot["infinite"] = True
    if "isAdminApproved" in oauth_map and as_false(oauth_map.get("isAdminApproved")):
        slot["self_authorize"] = True
    if "isPkceRequired" in oauth_map:
        slot["saw_pkce_fields"] = True
        slot["pkce_false"] = as_false(oauth_map.get("isPkceRequired"))
    if "isSecretRequiredForRefreshToken" in oauth_map:
        slot["saw_pkce_fields"] = True
        slot["secret_false"] = as_false(oauth_map.get("isSecretRequiredForRefreshToken"))


def _scope_names(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(item) for item in value]
    if isinstance(value, str) and value:
        return [value]
    if isinstance(value, dict):
        return [str(item) for item in value.values() if isinstance(item, str)]
    return []


def _self_authorize(app: dict[str, Any]) -> bool:
    return bool(app.get("self_authorize"))


def _infinite_refresh(app: dict[str, Any]) -> bool:
    return bool(app.get("infinite"))


def _tokens_for(ctx: RuleContext, app: dict[str, Any]) -> list[dict[str, Any]]:
    key = normalize_name(app["name"])
    matched = []
    for token in ctx.records("oauth_tokens"):
        if normalize_name(str(token.get("AppName") or "")) == key:
            matched.append(token)
    return matched


def _legacy_principal(principal: str) -> bool:
    key = "".join(character for character in principal.lower() if character.isalnum())
    return key in {"peruser", "password"} or "peruser" in key


def _cert_issues(record: dict[str, Any], ctx: RuleContext, window: int) -> list[tuple[Severity, str]]:
    issues: list[tuple[Severity, str]] = []
    expires = parse_datetime(record.get("ExpirationDate"))
    if expires is not None:
        days = (expires.date() - ctx.now.date()).days
        if days < 0:
            issues.append((Severity.MEDIUM, f"expired {-days} days ago"))
        elif days <= window:
            issues.append((Severity.HIGH, f"expires in {days} days"))
    key_size = as_int(record.get("KeySize"))
    if key_size is not None and key_size < 2048:
        issues.append((Severity.MEDIUM, f"key size {key_size}"))
    if as_true(record.get("IsPrivateKeyExportable")):
        issues.append((Severity.LOW, "private key is exportable"))
    return issues
