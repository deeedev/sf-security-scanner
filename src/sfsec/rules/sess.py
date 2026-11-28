"""Session setting seed rule. CSRF checks always run; they are not a Health Check fallback."""

from __future__ import annotations

from typing import Any

from sfsec.coerce import as_false
from sfsec.engine.models import AffectedItem, Severity, Status
from sfsec.engine.rule import RuleContext, RuleOutcome, build_finding, registered, rule

_REFERENCE = ("https://help.salesforce.com/s/articleView?id=sf.admin_sessions.htm&type=5",)
_KEYS = ("enableCSRFOnGet", "enableCSRFOnPost")


@rule(
    id="SESS-006",
    title="CSRF protection is disabled",
    category="Session Security",
    severity=Severity.HIGH,
    requires=("security_settings",),
    fallback_for=None,
    description=(
        "Session settings enableCSRFOnGet and enableCSRFOnPost should be on. "
        "A missing key is skipped; only an explicit false value is a finding."
    ),
    risk=(
        "With CSRF protection off, a malicious page can submit requests as a user who is already logged into the org."
    ),
    remediation=(
        "Open Setup > Security > Session Settings. Enable CSRF protection on GET "
        "and POST requests, then save. Re-run the scan to confirm both values are true."
    ),
    references=_REFERENCE,
    tags=("session", "csrf"),
)
def check_csrf(ctx: RuleContext) -> RuleOutcome:
    """Fail when either CSRF flag is explicitly false."""
    records = ctx.records("security_settings")
    if not records:
        return RuleOutcome(Status.NOT_EVALUATED, reason="security settings record is empty")
    settings = records[0].get("sessionSettings")
    if not isinstance(settings, dict):
        return RuleOutcome(Status.NOT_EVALUATED, reason="sessionSettings is missing")
    present = [key for key in _KEYS if key in settings]
    if not present:
        return RuleOutcome(
            Status.NOT_EVALUATED,
            reason="CSRF session settings are not in the snapshot",
        )
    disabled = [key for key in present if as_false(settings[key])]
    if not disabled:
        return RuleOutcome(Status.PASS)
    finding = build_finding(
        registered("SESS-006"),
        summary="CSRF protection is disabled for " + ", ".join(disabled),
        affected=[
            AffectedItem(
                type="SecuritySettings",
                id="Security",
                name="Session Settings",
                detail=", ".join(disabled),
            )
        ],
        evidence={"total": len(disabled), "disabled": disabled, "sessionSettings": _public(settings)},
    )
    return RuleOutcome(Status.FAIL, findings=[finding])


def _public(settings: dict[str, Any]) -> dict[str, Any]:
    return {key: settings.get(key) for key in _KEYS if key in settings}
