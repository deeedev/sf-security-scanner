"""Network seed rule."""

from __future__ import annotations

from sfsec.coerce import as_true
from sfsec.engine.models import AffectedItem, Severity, Status
from sfsec.engine.rule import RuleContext, RuleOutcome, build_finding, registered, rule

_REFERENCE = ("https://help.salesforce.com/s/articleView?id=sf.configuring_remoteproxy.htm&type=5",)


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
    references=_REFERENCE,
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
    if not findings:
        return RuleOutcome(Status.PASS)
    return RuleOutcome(Status.FAIL, findings=findings)
