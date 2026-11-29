"""Network and endpoint rules."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from sfsec.coerce import as_false, as_true
from sfsec.engine.models import AffectedItem, Severity
from sfsec.engine.rule import RuleContext, RuleOutcome, build_finding, registered, rule
from sfsec.rules.support import (
    corporate_host,
    failed,
    host_of,
    ip_ranges,
    range_endpoints,
    security_block,
    skip,
)

_NETWORK = ("https://help.salesforce.com/s/articleView?id=sf.security_networkaccess.htm&type=5",)
_REMOTE = ("https://help.salesforce.com/s/articleView?id=sf.configuring_remoteproxy.htm&type=5",)
_CSP = ("https://help.salesforce.com/s/articleView?id=sf.csp_trusted_sites.htm&type=5",)
_CORS = ("https://help.salesforce.com/s/articleView?id=sf.extend_code_cors.htm&type=5",)
_NAMED = ("https://help.salesforce.com/s/articleView?id=sf.named_credentials_about.htm&type=5",)
_BROAD = 65536


@rule(
    id="NET-001",
    title="Org trusted IP range is too broad",
    category="Network",
    severity=Severity.HIGH,
    requires=("security_settings",),
    description=(
        "Trusted IP ranges on the org (networkAccess.ipRanges). "
        "A range larger than 65536 addresses is high. The entire IPv4 or IPv6 space is critical."
    ),
    risk=(
        "A trusted range that covers the internet treats every address as inside the org, so IP restrictions stop "
        "meaning anything."
    ),
    remediation=(
        "Open Setup > Security > Network Access. Delete 0.0.0.0-255.255.255.255 and any range larger than a /16, "
        "and keep only the networks the org actually uses."
    ),
    references=_NETWORK,
    tags=("network",),
)
def check_org_ranges(ctx: RuleContext) -> RuleOutcome:
    """Exactly 65536 addresses is not broad. One more address is."""
    block = security_block(ctx)
    if block is None:
        return skip("security settings record is empty")
    return failed(_range_findings("NET-001", "NetworkAccess", ip_ranges(block.get("networkAccess"))))


@rule(
    id="NET-002",
    title="Profile login IP range is too broad",
    category="Network",
    severity=Severity.HIGH,
    requires=("profiles_metadata",),
    description=(
        "Profile login IP ranges use the same size thresholds as the org trusted ranges, including critical for the "
        "full address space. When users were collected, a profile is skipped only when its name matches a "
        "profile-owned permission set that no active user holds."
    ),
    risk=(
        "A profile range of the whole internet lets every user on that profile sign in from anywhere the password "
        "works."
    ),
    remediation=(
        "Open Setup > Users > Profiles, edit Login IP Ranges, and replace overly broad ranges with the networks those "
        "users use."
    ),
    references=_NETWORK,
    tags=("network",),
)
def check_profile_ranges(ctx: RuleContext) -> RuleOutcome:
    """A profile nobody holds is skipped only when that link is positive. An unknown name is kept."""
    findings = []
    for record in ctx.records("profiles_metadata"):
        name = str(record.get("fullName") or "profile")
        if ctx.profile_is_unassigned(name):
            continue
        findings.extend(_range_findings("NET-002", name, ip_ranges(record.get("loginIpRanges")), profile=name))
    return failed(findings)


@rule(
    id="NET-003",
    title="Insecure remote site settings",
    category="Network",
    severity=Severity.HIGH,
    requires=("remote_sites",),
    description=(
        "Remote site settings with protocol security disabled, or active endpoints "
        "that use http://, allow callouts that are not protected in transit."
    ),
    risk=(
        "Callouts to those endpoints can be read or modified on the network, and "
        "disabling protocol security turns off Salesforce's certificate checks."
    ),
    remediation=(
        "Open Setup > Security > Remote Site Settings. Turn off "
        "Disable Protocol Security, change http:// endpoints to https://, "
        "and deactivate any site that is no longer used."
    ),
    references=_REMOTE,
    tags=("network",),
)
def check_remote_sites(ctx: RuleContext) -> RuleOutcome:
    """Protocol security disabled is high. An active http:// endpoint is medium."""
    findings = []
    for record in ctx.records("remote_sites"):
        if not isinstance(record.get("Id"), str):
            continue
        url = str(record.get("EndpointUrl") or "")
        name = str(record.get("SiteName") or record["Id"])
        disabled = as_true(record.get("DisableProtocolSecurity"))
        active = as_true(record.get("IsActive")) if "IsActive" in record else True
        if disabled:
            severity = Severity.HIGH
            summary = f"Remote site {name} disables protocol security"
            detail = url or "DisableProtocolSecurity"
        elif active and url.lower().startswith("http://"):
            severity = Severity.MEDIUM
            summary = f"Remote site {name} calls an active http:// endpoint"
            detail = url
        else:
            continue
        findings.append(
            build_finding(
                registered("NET-003"),
                summary=summary,
                severity=severity,
                affected=[AffectedItem(type="RemoteProxy", id=record["Id"], name=name, detail=detail)],
                evidence={"total": 1, "endpoint": url, "disable_protocol_security": disabled},
            )
        )
    return failed(findings)


@rule(
    id="NET-004",
    title="CSP trusted site is overly broad",
    category="Network",
    severity=Severity.MEDIUM,
    requires=("csp_trusted_sites",),
    description=(
        "A CSP trusted site whose host is * or a *.tld wildcard, that uses http://, "
        "or that allows script-src for a host that is not a Salesforce platform domain. "
        "script-src combined with a wildcard is high."
    ),
    risk=(
        "A script-src exception lets that host run JavaScript in the Salesforce origin. A wildcard makes the exception "
        "unbounded."
    ),
    remediation=(
        "Open Setup > Security > CSP Trusted Sites. Remove wildcard and http:// entries, "
        "and clear script-src for any site that is not operated by Salesforce."
    ),
    references=_CSP,
    tags=("csp",),
)
def check_csp(ctx: RuleContext) -> RuleOutcome:
    """Inactive sites are skipped. A missing IsActive is treated as active."""
    findings = []
    for record in ctx.records("csp_trusted_sites"):
        if "IsActive" in record and (as_false(record.get("IsActive")) or record.get("IsActive") is False):
            continue
        url = str(record.get("EndpointUrl") or "")
        severity = _csp_severity(url, as_true(record.get("IsApplicableToScriptSrc")))
        if severity is None or not isinstance(record.get("Id"), str):
            continue
        name = str(record.get("DeveloperName") or record["Id"])
        findings.append(
            build_finding(
                registered("NET-004"),
                summary=f"CSP trusted site {name} is overly broad",
                severity=severity,
                affected=[AffectedItem(type="CspTrustedSite", id=record["Id"], name=name, detail=url)],
                evidence={"total": 1, "endpoint": url, "script_src": as_true(record.get("IsApplicableToScriptSrc"))},
            )
        )
    return failed(findings)


@rule(
    id="NET-005",
    title="CORS allowed origin is overly broad",
    category="Network",
    severity=Severity.HIGH,
    requires=("cors_origins",),
    description="A CORS origin of * is critical, http:// is high, and a wildcard subdomain is medium.",
    risk="A browser on another origin can call the org with the user's session when the origin is this broad.",
    remediation=(
        "Open Setup > Security > CORS. Remove *, http:// origins, and wildcard subdomains. Allow only the exact https "
        "origins that need the API."
    ),
    references=_CORS,
    tags=("cors",),
)
def check_cors(ctx: RuleContext) -> RuleOutcome:
    """CORS allowed origin is overly broad."""
    findings = []
    for record in ctx.records("cors_origins"):
        pattern = str(record.get("urlPattern") or record.get("UrlPattern") or record.get("fullName") or "")
        severity = _cors_severity(pattern)
        if severity is None:
            continue
        name = str(record.get("fullName") or pattern or "cors")
        findings.append(
            build_finding(
                registered("NET-005"),
                summary=f"CORS origin {pattern or name} is overly broad",
                severity=severity,
                affected=[AffectedItem(type="CorsWhitelistOrigin", id=name, name=name, detail=pattern)],
                evidence={"total": 1, "pattern": pattern},
            )
        )
    return failed(findings)


@rule(
    id="NET-006",
    title="Named credential uses http://",
    category="Network",
    severity=Severity.MEDIUM,
    requires=("named_credentials",),
    description="Named credentials whose endpoint starts with http://.",
    risk="Callouts through that named credential are visible on the network, including any secret the credential adds.",
    remediation=(
        "Open Setup > Security > Named Credentials. Change the endpoint to https:// or replace it with an external "
        "credential that uses TLS."
    ),
    references=_NAMED,
    tags=("named-credentials",),
)
def check_named_http(ctx: RuleContext) -> RuleOutcome:
    """Named credential uses http://."""
    findings = []
    for record in ctx.records("named_credentials"):
        endpoint = str(record.get("Endpoint") or "")
        if not endpoint.lower().startswith("http://") or not isinstance(record.get("Id"), str):
            continue
        name = str(record.get("DeveloperName") or record["Id"])
        findings.append(
            build_finding(
                registered("NET-006"),
                summary=f"Named credential {name} points at http://",
                affected=[AffectedItem(type="NamedCredential", id=record["Id"], name=name, detail=endpoint)],
                evidence={"total": 1, "endpoint": endpoint},
            )
        )
    return failed(findings)


def _range_findings(
    rule_id: str,
    label: str,
    ranges: list[dict[str, Any]],
    *,
    profile: str | None = None,
) -> list[Any]:
    findings = []
    for index, record in enumerate(ranges):
        endpoints = range_endpoints(record)
        if endpoints is None:
            continue
        severity = _range_severity(*endpoints)
        if severity is None:
            continue
        start, end = endpoints
        item_id = f"{label}:{start}-{end}:{index}"
        type_name = "Profile" if profile else "NetworkAccess"
        findings.append(
            build_finding(
                registered(rule_id),
                summary=f"{label} allows {start}-{end}",
                severity=severity,
                affected=[AffectedItem(type=type_name, id=item_id, name=profile or label, detail=f"{start}-{end}")],
                evidence={"total": 1, "start": start, "end": end, "addresses": _address_count(start, end)},
            )
        )
    return findings


def _range_severity(start: str, end: str) -> Severity | None:
    count = _address_count(start, end)
    if count is None:
        return None
    try:
        left = ipaddress.ip_address(start.strip())
        right = ipaddress.ip_address(end.strip())
    except ValueError:
        return None
    if int(left) == 0 and int(right) == (1 << left.max_prefixlen) - 1:
        return Severity.CRITICAL
    if count > _BROAD:
        return Severity.HIGH
    return None


def _address_count(start: str, end: str) -> int | None:
    try:
        left = ipaddress.ip_address(start.strip())
        right = ipaddress.ip_address(end.strip())
    except ValueError:
        return None
    if left.version != right.version or int(right) < int(left):
        return None
    return int(right) - int(left) + 1


def _csp_severity(url: str, script: bool) -> Severity | None:
    host = host_of(url)
    wildcard = _wildcard_host(host, url)
    cleartext = url.lower().startswith("http://")
    third_party_script = script and bool(host) and host not in {"*", ""} and not corporate_host(host)
    if script and wildcard:
        return Severity.HIGH
    if wildcard or cleartext or third_party_script:
        return Severity.MEDIUM
    return None


def _wildcard_host(host: str, url: str) -> bool:
    if host == "*" or url.strip() in {"*", "http://*", "https://*"}:
        return True
    return bool(re.fullmatch(r"\*\.[A-Za-z0-9-]+", host))


def _cors_severity(pattern: str) -> Severity | None:
    text = pattern.strip()
    host = host_of(text)
    if text in {"*", "http://*", "https://*"} or host == "*":
        return Severity.CRITICAL
    if text.lower().startswith("http://"):
        return Severity.HIGH
    if "*" in host:
        return Severity.MEDIUM
    return None
