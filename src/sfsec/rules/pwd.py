"""Password policy rules. All of them are Health Check fallbacks."""

from __future__ import annotations

from typing import Any

from sfsec.coerce import as_false, as_int
from sfsec.engine.models import AffectedItem, Severity, Status
from sfsec.engine.rule import RuleContext, RuleOutcome, build_finding, registered, rule
from sfsec.rules.support import done, password_policies, skip

_REFERENCE = ("https://help.salesforce.com/s/articleView?id=sf.security_overview_passwords.htm&type=5",)
_LOCKOUT = {
    "forever": None,
    "fifteenminutes": 15,
    "thirtyminutes": 30,
    "sixtyminutes": 60,
    "fiveminutes": 5,
    "tenminutes": 10,
    "nominutes": 0,
}
_HISTORY = {
    "nohistory": 0,
    "zeropasswords": 0,
    "nopasswords": 0,
    "onepassword": 1,
    "twopasswords": 2,
    "threepasswords": 3,
    "fivepasswords": 5,
    "tenpasswords": 10,
    "twentyfourpasswords": 24,
}
_ATTEMPTS = {
    "nolimit": None,
    "threeattempts": 3,
    "fiveattempts": 5,
    "tenattempts": 10,
}


@rule(
    id="PWD-001",
    title="Minimum password length is below the baseline",
    category="Password Policy",
    severity=Severity.HIGH,
    requires=("security_settings",),
    fallback_for="HC",
    description=(
        "minimumPasswordLength below 8 is high. A length of at least 8 but below min_password_length (default 12) is "
        "low."
    ),
    risk="Short passwords are practical to guess, especially for accounts that are not covered by MFA.",
    remediation=(
        "Open Setup > Security > Password Policies. Set the minimum password length to at least 12, and not below 8."
    ),
    references=_REFERENCE,
    tags=("passwords",),
)
def check_length(ctx: RuleContext) -> RuleOutcome:
    """Eight is the high-severity floor. The configured target defaults to 12 and is low severity."""
    policies, outcome = _ready(ctx)
    if outcome is not None:
        return outcome
    if policies is None:
        return skip("password policies were not collected")
    if "minimumPasswordLength" not in policies:
        return skip("minimumPasswordLength is not in the snapshot")
    length = as_int(policies.get("minimumPasswordLength"))
    if length is None:
        return skip("minimum password length is not numeric")
    target = ctx.config.thresholds.min_password_length
    if length >= target:
        return done()
    severity = Severity.HIGH if length < 8 else Severity.LOW
    return _fail(
        "PWD-001",
        f"Minimum password length is {length} (target {target})",
        "minimumPasswordLength",
        severity,
        {"length": length, "target": target},
    )


@rule(
    id="PWD-002",
    title="Password complexity is not restricted",
    category="Password Policy",
    severity=Severity.MEDIUM,
    requires=("security_settings",),
    fallback_for="HC",
    description="Password complexity NoRestriction. Any other recognised value passes. A missing key is not evaluated.",
    risk="With no complexity requirement, a password can be a single dictionary word.",
    remediation=(
        "Open Setup > Security > Password Policies. Set password complexity to a value other than No Restriction."
    ),
    references=_REFERENCE,
    tags=("passwords",),
)
def check_complexity(ctx: RuleContext) -> RuleOutcome:
    """Password complexity is not restricted."""
    return _equals(ctx, "PWD-002", "complexity", {"norestriction"}, "Password complexity is NoRestriction")


@rule(
    id="PWD-003",
    title="Invalid login attempts are not limited",
    category="Password Policy",
    severity=Severity.HIGH,
    requires=("security_settings",),
    fallback_for="HC",
    description="maxLoginAttempts NoLimit. Three, five, and ten attempts pass. A missing key is not evaluated.",
    risk="Unlimited attempts let an attacker guess passwords without locking the user.",
    remediation="Open Setup > Security > Password Policies. Set the maximum invalid login attempts to 10 or fewer.",
    references=_REFERENCE,
    tags=("passwords",),
)
def check_attempts(ctx: RuleContext) -> RuleOutcome:
    """NoLimit is the only failing enum. A numeric zero is treated as no limit."""
    policies, outcome = _ready(ctx)
    if outcome is not None:
        return outcome
    if policies is None:
        return skip("password policies were not collected")
    if "maxLoginAttempts" not in policies:
        return skip("maxLoginAttempts is not in the snapshot")
    value = policies.get("maxLoginAttempts")
    number = as_int(value)
    if number == 0:
        return _fail("PWD-003", "Invalid login attempts are not limited", "maxLoginAttempts", Severity.HIGH)
    key = _compact(value)
    if key in _ATTEMPTS and _ATTEMPTS[key] is None:
        return _fail("PWD-003", "Invalid login attempts are not limited", "maxLoginAttempts", Severity.HIGH)
    if key in _ATTEMPTS or number is not None:
        return done()
    return skip("maxLoginAttempts value is not recognized")


@rule(
    id="PWD-004",
    title="Account lockout is shorter than 15 minutes",
    category="Password Policy",
    severity=Severity.LOW,
    requires=("security_settings",),
    fallback_for="HC",
    description=(
        "lockoutInterval Forever is not a finding. Fifteen minutes and longer pass. "
        "A lockout under 15 minutes fails. Fifteen minutes itself does not."
    ),
    risk="A short lockout lets guessing resume before anyone notices the failed attempts.",
    remediation=(
        "Open Setup > Security > Password Policies. Set the lockout effective period to 15 minutes or Forever."
    ),
    references=_REFERENCE,
    tags=("passwords",),
)
def check_lockout(ctx: RuleContext) -> RuleOutcome:
    """Forever is not a duration. Fifteen minutes is the shortest passing enum."""
    policies, outcome = _ready(ctx)
    if outcome is not None:
        return outcome
    if policies is None:
        return skip("password policies were not collected")
    if "lockoutInterval" not in policies:
        return skip("lockoutInterval is not in the snapshot")
    value = policies.get("lockoutInterval")
    key = _compact(value)
    if key in _LOCKOUT:
        minutes = _LOCKOUT[key]
        if minutes is None or minutes >= 15:
            return done()
        return _fail(
            "PWD-004",
            f"Account lockout is {minutes} minutes",
            "lockoutInterval",
            Severity.LOW,
            {"minutes": minutes},
        )
    number = as_int(value)
    if number is None:
        return skip("lockout interval is not recognized")
    if number >= 15:
        return done()
    return _fail(
        "PWD-004",
        f"Account lockout is {number} minutes",
        "lockoutInterval",
        Severity.LOW,
        {"minutes": number},
    )


@rule(
    id="PWD-005",
    title="Password history is shorter than 3",
    category="Password Policy",
    severity=Severity.LOW,
    requires=("security_settings",),
    fallback_for="HC",
    description="Password history below 3. NoHistory and numeric values below 3 fail. Three or more passes.",
    risk="A short history lets a user rotate back to a password that has already been exposed.",
    remediation="Open Setup > Security > Password Policies. Remember at least the last 3 passwords.",
    references=_REFERENCE,
    tags=("passwords",),
)
def check_history(ctx: RuleContext) -> RuleOutcome:
    """Password history is shorter than 3."""
    policies, outcome = _ready(ctx)
    if outcome is not None:
        return outcome
    if policies is None:
        return skip("password policies were not collected")
    if "historyRestriction" not in policies:
        return skip("historyRestriction is not in the snapshot")
    count = _history_count(policies.get("historyRestriction"))
    if count is None:
        return skip("password history value is not recognized")
    if count >= 3:
        return done()
    return _fail(
        "PWD-005", f"Password history remembers {count}", "historyRestriction", Severity.LOW, {"history": count}
    )


@rule(
    id="PWD-006",
    title="Secret answer is not obscured",
    category="Password Policy",
    severity=Severity.LOW,
    requires=("security_settings",),
    fallback_for="HC",
    description="obscureSecretAnswer is explicitly false. A missing key is not evaluated.",
    risk="An answer that is shown in clear text can be read over a shoulder or from a shared screen.",
    remediation="Open Setup > Security > Password Policies. Obscure the secret answer.",
    references=_REFERENCE,
    tags=("passwords",),
)
def check_obscure(ctx: RuleContext) -> RuleOutcome:
    """Secret answer is not obscured."""
    policies, outcome = _ready(ctx)
    if outcome is not None:
        return outcome
    if policies is None:
        return skip("password policies were not collected")
    if "obscureSecretAnswer" not in policies:
        return skip("obscureSecretAnswer is not in the snapshot")
    if not as_false(policies.get("obscureSecretAnswer")):
        return done()
    return _fail("PWD-006", "The password secret answer is not obscured", "obscureSecretAnswer", Severity.LOW)


@rule(
    id="PWD-007",
    title="Passwords are set to never expire",
    category="Password Policy",
    severity=Severity.INFO,
    requires=("security_settings",),
    fallback_for="HC",
    description=(
        "Password expiration Never is informational. NIST 800-63B supports not forcing rotation when MFA is enforced, "
        "and the finding says so. Any other expiration value passes."
    ),
    risk=(
        "Forced rotation is not required when MFA is enforced, but a never-expire policy without MFA leaves a stolen "
        "password valid indefinitely."
    ),
    remediation=(
        "Open Setup > Security > Password Policies. Prefer MFA over forced rotation. "
        "If MFA is not enforced for these users, set an expiration instead of Never."
    ),
    references=_REFERENCE,
    tags=("passwords",),
)
def check_expiration(ctx: RuleContext) -> RuleOutcome:
    """Never is info, not a high finding. The text points at NIST 800-63B and MFA."""
    policies, outcome = _ready(ctx)
    if outcome is not None:
        return outcome
    if policies is None:
        return skip("password policies were not collected")
    if "expiration" not in policies:
        return skip("expiration is not in the snapshot")
    if _compact(policies.get("expiration")) != "never":
        return done()
    return _fail(
        "PWD-007",
        "Password expiration is Never. NIST 800-63B supports no forced rotation when MFA is enforced.",
        "expiration",
        Severity.INFO,
    )


def _ready(ctx: RuleContext) -> tuple[dict[str, Any] | None, RuleOutcome | None]:
    records = ctx.records("security_settings")
    if not records:
        return None, skip("security settings record is empty")
    policies = password_policies(ctx)
    if policies is None:
        return None, skip("passwordPolicies is missing")
    return policies, None


def _equals(ctx: RuleContext, rule_id: str, key: str, bad: set[str], summary: str) -> RuleOutcome:
    policies, outcome = _ready(ctx)
    if outcome is not None:
        return outcome
    if policies is None:
        return skip("password policies were not collected")
    if key not in policies:
        return skip(f"{key} is not in the snapshot")
    if _compact(policies.get(key)) not in bad:
        return done()
    return _fail(rule_id, summary, key, Severity.MEDIUM)


def _fail(
    rule_id: str,
    summary: str,
    key: str,
    severity: Severity,
    extra: dict[str, object] | None = None,
) -> RuleOutcome:
    evidence: dict[str, object] = {"total": 1, "setting": key}
    if extra:
        evidence.update(extra)
    finding = build_finding(
        registered(rule_id),
        summary=summary,
        severity=severity,
        affected=[AffectedItem(type="SecuritySettings", id="Security", name="Password Policies", detail=key)],
        evidence=evidence,
    )
    return RuleOutcome(Status.FAIL, findings=[finding])


def _compact(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return "".join(character for character in value.lower() if character.isalnum())


def _history_count(value: Any) -> int | None:
    number = as_int(value)
    if number is not None:
        return number
    key = _compact(value)
    if key not in _HISTORY:
        return None
    return _HISTORY[key]
