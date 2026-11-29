"""Monitoring and audit rules.
Keyword table for MON-001. An event is filed under the first category whose keyword
appears in Action, Section, or Display. Higher-impact categories are listed first.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from sfsec.coerce import as_int, as_true
from sfsec.engine.models import AffectedItem, Severity
from sfsec.engine.rule import RuleContext, RuleOutcome, build_finding, registered, rule
from sfsec.rules.support import (
    done,
    failed,
    integration_text,
    one,
    profile_name,
    skip,
    user_label,
    within_window,
)
from sfsec.timeutil import parse_datetime

_AUDIT = ("https://help.salesforce.com/s/articleView?id=sf.admin_monitorsetup.htm&type=5",)
_EVENTS = ("https://help.salesforce.com/s/articleView?id=sf.elf_event_monitoring.htm&type=5",)
_TRANSACTION = ("https://help.salesforce.com/s/articleView?id=sf.enhanced_transaction_security_about.htm&type=5",)
_DEBUG = ("https://help.salesforce.com/s/articleView?id=sf.code_debug_log.htm&type=5",)
_SANDBOX = ("https://help.salesforce.com/s/articleView?id=sf.data_sandbox_create.htm&type=5",)
CATEGORIES: dict[str, dict[str, Any]] = {
    "privilege_grants": {
        "severity": Severity.MEDIUM,
        "keywords": (
            "modify all data",
            "view all data",
            "author apex",
            "permission set",
            "changed profile",
            "cloned profile",
        ),
    },
    "mfa": {
        "severity": Severity.MEDIUM,
        "keywords": ("multi-factor", "multifactor", "two-factor", "two factor", "mfa"),
    },
    "session_password_ip": {
        "severity": Severity.MEDIUM,
        "keywords": (
            "session timeout",
            "session setting",
            "password polic",
            "password complexity",
            "minimum password",
            "lock sessions",
            "trusted ip",
            "ip range",
            "network access",
            "lockout",
        ),
    },
    "login_as": {
        "severity": Severity.INFO,
        "keywords": ("login as", "logged in as", "suorgadminlogin"),
    },
    "endpoints": {
        "severity": Severity.INFO,
        "keywords": ("remote site", "csp trusted", "cors", "connected app", "named credential"),
    },
    "guest_sharing": {
        "severity": Severity.INFO,
        "keywords": ("guest user", "sharing rule", "organization-wide default", "external sharing"),
    },
}


@rule(
    id="MON-001",
    title="Risky setup changes in the last 90 days",
    category="Monitoring",
    severity=Severity.INFO,
    requires=("setup_audit_trail",),
    description=(
        "SetupAuditTrail rows from the last 90 days, grouped into one finding per category: "
        "privilege grants, MFA changes, session/password/IP changes, Login As, remote site and connected app changes, "
        "and guest or sharing changes. Privilege, MFA, and session/password/IP changes are medium. The rest are info."
    ),
    risk=(
        "These changes alter who can sign in and what they can see. A 90 day trail is the window in which an unnoticed "
        "change is still actionable."
    ),
    remediation=(
        "Open Setup > Security > View Setup Audit Trail. Confirm each listed change was intended, and revert privilege,"
        "MFA, or session changes that were not."
    ),
    references=_AUDIT,
    tags=("audit",),
)
def check_audit(ctx: RuleContext) -> RuleOutcome:
    """Each event is placed in the first matching category so it is not counted twice."""
    grouped: dict[str, list[dict[str, Any]]] = {name: [] for name in CATEGORIES}
    for row in ctx.records("setup_audit_trail"):
        if not within_window(row.get("CreatedDate"), ctx.now, 90):
            continue
        category = _category(row)
        if category is None:
            continue
        grouped[category].append(row)
    findings = []
    for name, spec in CATEGORIES.items():
        rows = grouped[name]
        if not rows:
            continue
        severity: Severity = spec["severity"]
        findings.append(
            build_finding(
                registered("MON-001"),
                summary=f"{len(rows)} setup change(s) in {name.replace('_', ' ')}",
                severity=severity,
                affected=[_audit_item(row) for row in rows],
                evidence={"total": len(rows), "category": name},
            )
        )
    return failed(findings)


@rule(
    id="MON-002",
    title="Event Monitoring has no recent log files",
    category="Monitoring",
    severity=Severity.INFO,
    requires=("event_log_files",),
    description="Zero EventLogFile rows in the last 7 days. A positive count passes. A missing count is not evaluated.",
    risk="Without event logs the org cannot investigate logins, report exports, or API use after the fact.",
    remediation=(
        "Open Setup > Event Monitoring (or the Event Monitoring app). Confirm the org is licensed and that log files "
        "are being generated."
    ),
    references=_EVENTS,
    tags=("event-monitoring",),
)
def check_event_logs(ctx: RuleContext) -> RuleOutcome:
    """Event Monitoring has no recent log files."""
    records = ctx.records("event_log_files")
    if not records or "count" not in records[0]:
        return skip("event log count was not collected")
    count = as_int(records[0].get("count"))
    if count is None:
        return skip("event log count is not numeric")
    if count > 0:
        return done()
    return one(
        "MON-002",
        summary="No Event Monitoring log files in the last 7 days (not licensed or not in use)",
        affected=[AffectedItem(type="EventLogFile", id="event-log-files", name="EventLogFile", detail="count 0")],
        evidence={"total": 1, "count": 0},
    )


@rule(
    id="MON-003",
    title="No active Transaction Security policy",
    category="Monitoring",
    severity=Severity.LOW,
    requires=(),
    description=(
        "No Transaction Security policy is in an enabled or active state. "
        "When the dataset is unavailable the finding is informational, because that usually means the feature "
        "is not licensed."
    ),
    risk=(
        "Transaction Security is what blocks a report export or a login that matches a policy. With none active, those "
        "actions are only logged."
    ),
    remediation=(
        "Open Setup > Security > Transaction Security Policies and enable a policy for report exports or logins. "
        "If the feature is not licensed, the informational result is expected."
    ),
    references=_TRANSACTION,
    tags=("transaction-security",),
)
def check_transaction_security(ctx: RuleContext) -> RuleOutcome:
    """Unavailable is info rather than a hard failure, because many orgs are not licensed."""
    status, reason = ctx.dataset_status("transaction_security_policies")
    if status != "ok":
        return one(
            "MON-003",
            summary="Transaction Security policies were not readable (often not licensed)",
            severity=Severity.INFO,
            affected=[
                AffectedItem(type="TransactionSecurityPolicy", id="transaction-security", name="Transaction Security")
            ],
            evidence={"total": 1, "reason": reason or status},
        )
    active = [
        row
        for row in ctx.records("transaction_security_policies")
        if str(row.get("State") or "").lower() in {"enabled", "active"}
    ]
    if active:
        return done()
    return one(
        "MON-003",
        summary="No Transaction Security policy is active",
        affected=[
            AffectedItem(type="TransactionSecurityPolicy", id="transaction-security", name="Transaction Security")
        ],
        evidence={"total": 1},
    )


@rule(
    id="MON-004",
    title="Debug trace flag is long-lived or covers a guest or integration user",
    category="Monitoring",
    severity=Severity.LOW,
    requires=("trace_flags", "users"),
    description=(
        "A trace flag that is active for more than 24 hours is low. "
        "An active trace on a guest user or an integration user is medium."
    ),
    risk=(
        "Debug logs capture request bodies and variables. A long or guest trace keeps that data after the debugging "
        "session should have ended."
    ),
    remediation=(
        "Open Setup > Debug Logs and delete trace flags older than 24 hours, and any flag on a guest or integration "
        "user."
    ),
    references=_DEBUG,
    tags=("debug",),
)
def check_trace_flags(ctx: RuleContext) -> RuleOutcome:
    """A flag whose expiration is already past is not active and is ignored."""
    users = {user["Id"]: user for user in ctx.records("users") if isinstance(user.get("Id"), str)}
    findings = []
    for row in ctx.records("trace_flags"):
        if not isinstance(row.get("Id"), str) or not _trace_active(row, ctx):
            continue
        user = users.get(row.get("TracedEntityId"))
        sensitive_user = _guest_or_integration(user)
        long_lived = _trace_long(row, ctx)
        if not sensitive_user and not long_lived:
            continue
        severity = Severity.MEDIUM if sensitive_user else Severity.LOW
        detail = "guest or integration user" if sensitive_user else "active longer than 24 hours"
        name = user_label(user) if user else str(row.get("TracedEntityId") or row["Id"])
        findings.append(
            build_finding(
                registered("MON-004"),
                summary=f"Trace flag {row['Id']} is {detail}",
                severity=severity,
                affected=[AffectedItem(type="TraceFlag", id=row["Id"], name=name, detail=detail)],
                evidence={"total": 1, "traced_entity": row.get("TracedEntityId")},
            )
        )
    return failed(findings)


@rule(
    id="MON-005",
    title="Scan ran in a sandbox",
    category="Monitoring",
    severity=Severity.INFO,
    requires=("organization",),
    description="Sandbox orgs get an informational note that production may differ. Production orgs pass.",
    risk="A clean sandbox does not prove the production org has the same profiles, sites, or session settings.",
    remediation=(
        "Open Setup in production and run the same scan there. Treat sandbox results as a rehearsal, "
        "not the production posture."
    ),
    references=_SANDBOX,
    tags=("sandbox",),
)
def check_sandbox(ctx: RuleContext) -> RuleOutcome:
    """Either the organization row or the snapshot header can mark the org as a sandbox."""
    records = ctx.records("organization")
    flagged = bool(records and as_true(records[0].get("IsSandbox"))) or ctx.snapshot.meta.org.is_sandbox is True
    if not flagged:
        return done()
    org_id = str((records[0].get("Id") if records else None) or ctx.snapshot.meta.org.id or "organization")
    return one(
        "MON-005",
        summary="This org is a sandbox. Production settings may differ.",
        affected=[
            AffectedItem(
                type="Organization", id=org_id, name=str((records[0].get("Name") if records else None) or "sandbox")
            )
        ],
        evidence={"total": 1, "is_sandbox": True},
    )


def _category(row: dict[str, Any]) -> str | None:
    text = " ".join(str(row.get(key) or "") for key in ("Action", "Section", "Display")).lower()
    for name, spec in CATEGORIES.items():
        if any(keyword in text for keyword in spec["keywords"]):
            return name
    return None


def _audit_item(row: dict[str, Any]) -> AffectedItem:
    item_id = str(row.get("Id") or f"{row.get('CreatedDate')}:{row.get('Action')}")
    display = str(row.get("Display") or row.get("Action") or item_id)
    return AffectedItem(type="SetupAuditTrail", id=item_id, name=display[:120], detail=str(row.get("Section") or ""))


def _trace_active(row: dict[str, Any], ctx: RuleContext) -> bool:
    start = parse_datetime(row.get("StartDate"))
    end = parse_datetime(row.get("ExpirationDate"))
    if end is not None and end <= ctx.now:
        return False
    return not (start is not None and start > ctx.now)


def _trace_long(row: dict[str, Any], ctx: RuleContext) -> bool:
    start = parse_datetime(row.get("StartDate"))
    end = parse_datetime(row.get("ExpirationDate"))
    day = timedelta(hours=24)
    if start is not None and end is not None:
        return end - start > day
    if start is not None and end is None:
        return ctx.now - start > day
    if start is None and end is not None:
        return end - ctx.now > day
    return False


def _guest_or_integration(user: dict[str, Any] | None) -> bool:
    if user is None:
        return False
    if user.get("UserType") == "Guest":
        return True
    return integration_text(user.get("Username"), profile_name(user))
