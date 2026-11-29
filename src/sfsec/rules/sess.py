"""Session settings. Rules marked fallback_for HC are skipped when Health Check risks were collected."""

from __future__ import annotations

from typing import Any

from sfsec.coerce import as_false, as_int, as_true
from sfsec.engine.models import AffectedItem, Severity, Status
from sfsec.engine.rule import RuleContext, RuleOutcome, build_finding, registered, rule
from sfsec.rules.support import done, ip_ranges, security_block, session_settings, skip

_REFERENCE = ("https://help.salesforce.com/s/articleView?id=sf.admin_sessions.htm&type=5",)
_TIMEOUTS = {
    "fifteenminutes": 15,
    "thirtyminutes": 30,
    "sixtyminutes": 60,
    "ninetyminutes": 90,
    "twohours": 120,
    "threehours": 180,
    "fourhours": 240,
    "eighthours": 480,
    "twelvehours": 720,
    "twentyfourhours": 1440,
}
_CLICKJACK = (
    "enableClickjackNonsetupSFDC",
    "enableClickjackNonsetupUser",
    "enableClickjackNonsetupUserHeaderless",
    "enableClickjackSetup",
)
_XSS = ("enableXssProtection", "enableContentSniffingProtection")
_CSRF = ("enableCSRFOnGet", "enableCSRFOnPost")


@rule(
    id="SESS-001",
    title="Session timeout is longer than the threshold",
    category="Session Security",
    severity=Severity.MEDIUM,
    requires=("security_settings",),
    fallback_for="HC",
    description=(
        "sessionTimeout longer than session_timeout_max_minutes (default 120). A missing or unrecognised value is not "
        "guessed."
    ),
    risk="A long session stays valid on a shared or unlocked machine after the user walks away.",
    remediation=("Open Setup > Security > Session Settings. Set the session timeout to 2 hours or less and save."),
    references=_REFERENCE,
    tags=("session",),
)
def check_timeout(ctx: RuleContext) -> RuleOutcome:
    """A timeout equal to the threshold passes. Only a longer value fails."""
    settings, outcome = _ready(ctx)
    if outcome is not None:
        return outcome
    if settings is None:
        return skip("session settings were not collected")
    if "sessionTimeout" not in settings:
        return skip("sessionTimeout is not in the snapshot")
    minutes = _timeout_minutes(settings.get("sessionTimeout"))
    if minutes is None:
        return skip("session timeout value is not recognized")
    limit = ctx.config.thresholds.session_timeout_max_minutes
    if minutes <= limit:
        return done()
    return _fail(
        "SESS-001",
        f"Session timeout is {minutes} minutes (threshold {limit})",
        ["sessionTimeout"],
        {"minutes": minutes, "threshold": limit},
    )


@rule(
    id="SESS-002",
    title="Sessions are not locked to the IP address",
    category="Session Security",
    severity=Severity.LOW,
    requires=("security_settings",),
    fallback_for="HC",
    description="lockSessionsToIp is explicitly false. A missing key is skipped.",
    risk=(
        "A stolen session id can be replayed from another network when the session is not locked to the address that "
        "created it."
    ),
    remediation=(
        "Open Setup > Security > Session Settings. Enable Lock sessions to the IP address from which they originated."
    ),
    references=_REFERENCE,
    tags=("session",),
)
def check_lock_ip(ctx: RuleContext) -> RuleOutcome:
    """Sessions are not locked to the IP address."""
    return _false_flag(ctx, "SESS-002", "lockSessionsToIp", "Sessions are not locked to the originating IP address")


@rule(
    id="SESS-003",
    title="Sessions are not locked to the domain",
    category="Session Security",
    severity=Severity.MEDIUM,
    requires=("security_settings",),
    fallback_for="HC",
    description="lockSessionsToDomain is explicitly false. A missing key is skipped.",
    risk="A session cookie accepted on one Salesforce domain can be replayed on another when domain locking is off.",
    remediation=(
        "Open Setup > Security > Session Settings. Enable Lock sessions to the domain in which they were first used."
    ),
    references=_REFERENCE,
    tags=("session",),
)
def check_lock_domain(ctx: RuleContext) -> RuleOutcome:
    """Sessions are not locked to the domain."""
    return _false_flag(ctx, "SESS-003", "lockSessionsToDomain", "Sessions are not locked to the first domain")


@rule(
    id="SESS-004",
    title="Sessions are not ended when they time out",
    category="Session Security",
    severity=Severity.LOW,
    requires=("security_settings",),
    fallback_for="HC",
    description="forceLogoutOnSessionTimeout is explicitly false. A missing key is skipped.",
    risk="Without a forced logout, a timed-out browser can resume the session when the user returns.",
    remediation="Open Setup > Security > Session Settings. Enable Force logout on session timeout.",
    references=_REFERENCE,
    tags=("session",),
)
def check_force_logout(ctx: RuleContext) -> RuleOutcome:
    """Sessions are not ended when they time out."""
    return _false_flag(ctx, "SESS-004", "forceLogoutOnSessionTimeout", "Session timeout does not force a logout")


@rule(
    id="SESS-005",
    title="Clickjack protection is disabled",
    category="Session Security",
    severity=Severity.MEDIUM,
    requires=("security_settings",),
    description=(
        "Any of enableClickjackNonsetupSFDC, enableClickjackNonsetupUser, "
        "enableClickjackNonsetupUserHeaderless, or enableClickjackSetup is explicitly false. This rule always runs."
    ),
    risk="With clickjack protection off, another site can frame a Salesforce page and trick a user into clicking it.",
    remediation=(
        "Open Setup > Security > Session Settings. Enable clickjack protection for setup pages and for non-setup "
        "Salesforce pages."
    ),
    references=_REFERENCE,
    tags=("session", "clickjack"),
)
def check_clickjack(ctx: RuleContext) -> RuleOutcome:
    """Clickjack protection is disabled."""
    return _any_false(ctx, "SESS-005", _CLICKJACK, "Clickjack protection is disabled")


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
    settings, outcome = _ready(ctx)
    if outcome is not None:
        return outcome
    if settings is None:
        return skip("session settings were not collected")
    present = [key for key in _CSRF if key in settings]
    if not present:
        return RuleOutcome(Status.NOT_EVALUATED, reason="CSRF session settings are not in the snapshot")
    disabled = [key for key in present if as_false(settings[key])]
    if not disabled:
        return done()
    finding = build_finding(
        registered("SESS-006"),
        summary="CSRF protection is disabled for " + ", ".join(disabled),
        affected=[
            AffectedItem(type="SecuritySettings", id="Security", name="Session Settings", detail=", ".join(disabled))
        ],
        evidence={
            "total": len(disabled),
            "disabled": disabled,
            "sessionSettings": {key: settings.get(key) for key in present},
        },
    )
    return RuleOutcome(Status.FAIL, findings=[finding])


@rule(
    id="SESS-007",
    title="Session cookie is not HttpOnly",
    category="Session Security",
    severity=Severity.MEDIUM,
    requires=("security_settings",),
    fallback_for="HC",
    description="requireHttpOnly is explicitly false. A missing key is skipped.",
    risk="A script running in the browser can read a session cookie that is not marked HttpOnly.",
    remediation="Open Setup > Security > Session Settings. Enable Require HttpOnly attribute.",
    references=_REFERENCE,
    tags=("session",),
)
def check_http_only(ctx: RuleContext) -> RuleOutcome:
    """Session cookie is not HttpOnly."""
    return _false_flag(ctx, "SESS-007", "requireHttpOnly", "The session cookie is not marked HttpOnly")


@rule(
    id="SESS-008",
    title="XSS or content-sniffing protection is disabled",
    category="Session Security",
    severity=Severity.MEDIUM,
    requires=("security_settings",),
    description=(
        "enableXssProtection or enableContentSniffingProtection is explicitly false. This rule always runs. Missing "
        "keys are skipped."
    ),
    risk=(
        "Browsers will not apply those protections to Salesforce pages, so a reflected payload or a mislabelled "
        "file is more likely to run."
    ),
    remediation=("Open Setup > Security > Session Settings. Enable XSS protection and content sniffing protection."),
    references=_REFERENCE,
    tags=("session", "xss"),
)
def check_xss(ctx: RuleContext) -> RuleOutcome:
    """XSS or content-sniffing protection is disabled."""
    return _any_false(ctx, "SESS-008", _XSS, "XSS or content-sniffing protection is disabled")


@rule(
    id="SESS-009",
    title="Caching and autocomplete are enabled",
    category="Session Security",
    severity=Severity.LOW,
    requires=("security_settings",),
    fallback_for="HC",
    description="enableCacheAndAutocomplete is explicitly true. A missing key is skipped.",
    risk="The browser may store Salesforce form fields and pages, which matters on a shared computer.",
    remediation="Open Setup > Security > Session Settings. Disable caching and autocomplete.",
    references=_REFERENCE,
    tags=("session",),
)
def check_autocomplete(ctx: RuleContext) -> RuleOutcome:
    """Only an explicit true is a finding. False and missing are not."""
    settings, outcome = _ready(ctx)
    if outcome is not None:
        return outcome
    if settings is None:
        return skip("session settings were not collected")
    if "enableCacheAndAutocomplete" not in settings:
        return skip("enableCacheAndAutocomplete is not in the snapshot")
    if not as_true(settings.get("enableCacheAndAutocomplete")):
        return done()
    return _fail("SESS-009", "Caching and autocomplete are enabled", ["enableCacheAndAutocomplete"])


@rule(
    id="SESS-010",
    title="Email changes or IP ranges are not enforced on every request",
    category="Session Security",
    severity=Severity.LOW,
    requires=("security_settings",),
    fallback_for="HC",
    description=(
        "identityConfirmationOnEmailChange is false, or enforceIpRangesEveryRequest is false while trusted IP ranges "
        "exist. "
        "Missing keys are skipped."
    ),
    risk=(
        "An email change without confirmation, or an IP range that is checked only at login, leaves a gap after the "
        "session starts."
    ),
    remediation=(
        "Open Setup > Security > Session Settings. Require identity confirmation for email changes, "
        "and enforce login IP ranges on every request when trusted IP ranges are configured under Setup > Security >"
        "Network Access."
    ),
    references=_REFERENCE,
    tags=("session",),
)
def check_identity_and_ranges(ctx: RuleContext) -> RuleOutcome:
    """enforceIpRangesEveryRequest false is a finding only when at least one trusted range exists."""
    settings, outcome = _ready(ctx)
    if outcome is not None:
        return outcome
    if settings is None:
        return skip("session settings were not collected")
    identity = "identityConfirmationOnEmailChange" in settings
    enforce = "enforceIpRangesEveryRequest" in settings
    if not identity and not enforce:
        return skip("identity and IP-range session settings are not in the snapshot")
    disabled: list[str] = []
    if identity and as_false(settings.get("identityConfirmationOnEmailChange")):
        disabled.append("identityConfirmationOnEmailChange")
    block = security_block(ctx) or {}
    ranges = ip_ranges(block.get("networkAccess"))
    if enforce and as_false(settings.get("enforceIpRangesEveryRequest")) and ranges:
        disabled.append("enforceIpRangesEveryRequest")
    if not disabled:
        return done()
    return _fail("SESS-010", "Session identity or IP-range enforcement is off for " + ", ".join(disabled), disabled)


@rule(
    id="SESS-011",
    title="HTTPS or re-login after Login As is not required",
    category="Session Security",
    severity=Severity.MEDIUM,
    requires=("security_settings",),
    fallback_for="HC",
    description=(
        "requireHttps or forceRelogin is explicitly false. Missing keys are skipped. This is a Health Check fallback."
    ),
    risk=(
        "Cleartext connections expose the session, and Login As without a fresh login leaves the administrator inside "
        "the other user's session."
    ),
    remediation=(
        "Open Setup > Security > Session Settings. Require secure connections (HTTPS) and force a re-login after Login "
        "As."
    ),
    references=_REFERENCE,
    tags=("session",),
)
def check_https_and_relogin(ctx: RuleContext) -> RuleOutcome:
    """HTTPS or re-login after Login As is not required."""
    return _any_false(ctx, "SESS-011", ("requireHttps", "forceRelogin"), "HTTPS or Login As re-login is not required")


def _ready(ctx: RuleContext) -> tuple[dict[str, Any] | None, RuleOutcome | None]:
    records = ctx.records("security_settings")
    if not records:
        return None, skip("security settings record is empty")
    settings = session_settings(ctx)
    if settings is None:
        return None, skip("sessionSettings is missing")
    return settings, None


def _false_flag(ctx: RuleContext, rule_id: str, key: str, summary: str) -> RuleOutcome:
    settings, outcome = _ready(ctx)
    if outcome is not None:
        return outcome
    if settings is None:
        return skip("session settings were not collected")
    if key not in settings:
        return skip(f"{key} is not in the snapshot")
    if not as_false(settings.get(key)):
        return done()
    return _fail(rule_id, summary, [key])


def _any_false(ctx: RuleContext, rule_id: str, keys: tuple[str, ...], summary: str) -> RuleOutcome:
    settings, outcome = _ready(ctx)
    if outcome is not None:
        return outcome
    if settings is None:
        return skip("session settings were not collected")
    present = [key for key in keys if key in settings]
    if not present:
        return skip(", ".join(keys) + " are not in the snapshot")
    disabled = [key for key in present if as_false(settings.get(key))]
    if not disabled:
        return done()
    return _fail(rule_id, summary + " for " + ", ".join(disabled), disabled)


def _fail(rule_id: str, summary: str, disabled: list[str], extra: dict[str, object] | None = None) -> RuleOutcome:
    evidence: dict[str, object] = {"total": len(disabled), "disabled": disabled}
    if extra:
        evidence.update(extra)
    finding = build_finding(
        registered(rule_id),
        summary=summary,
        affected=[
            AffectedItem(type="SecuritySettings", id="Security", name="Session Settings", detail=", ".join(disabled))
        ],
        evidence=evidence,
    )
    return RuleOutcome(Status.FAIL, findings=[finding])


def _timeout_minutes(value: Any) -> int | None:
    number = as_int(value)
    if number is not None:
        return number
    if not isinstance(value, str):
        return None
    return _TIMEOUTS.get(re_key(value))


def re_key(value: str) -> str:
    """Lowercase letters and digits, for session-timeout labels."""
    return "".join(character for character in value.lower() if character.isalnum())
