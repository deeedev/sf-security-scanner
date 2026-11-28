"""User hygiene rules."""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import timedelta
from typing import Any

from sfsec.engine.models import Severity
from sfsec.engine.rule import RuleContext, RuleOutcome, rule
from sfsec.rules.support import (
    PRIVILEGED_USER_PERMS,
    active_users,
    done,
    one,
    user_item,
    user_label,
    within_window,
)
from sfsec.timeutil import parse_datetime

_DEACTIVATE = ("https://help.salesforce.com/s/articleView?id=sf.users_deactivate.htm&type=5",)
_FREEZE = ("https://help.salesforce.com/s/articleView?id=sf.users_freeze.htm&type=5",)
_HISTORY = ("https://help.salesforce.com/s/articleView?id=sf.users_login_history.htm&type=5",)
_GENERIC = re.compile(r"(?i)(?:^|[._-])(?:admin|test|temp|shared|generic|demo|training)(?:$|[._-]|[0-9])")
_TLS_OLD = re.compile(r"(?i)\bTLS\s*v?\s*1\.[01]\b")
_LEGACY_CIPHER = re.compile(r"(?i)RC4|3DES|(?<![A-Z0-9])DES(?![A-Z0-9])|EXPORT|NULL|MD5|ANON")
_SUCCESS = {"success", "success-forced"}


@rule(
    id="USER-001",
    title="Active users with no recent login",
    category="User Hygiene",
    severity=Severity.MEDIUM,
    requires=("users",),
    description=(
        "Active users who have never logged in, or whose last login is older than "
        "inactive_days (default 90), still consume a licence and keep their access."
    ),
    risk=(
        "Dormant active users are unmonitored credentials. A password reset or a "
        "stolen session on one of them is less likely to be noticed."
    ),
    remediation=(
        "Open Setup > Users > Users. Deactivate accounts with no login in the "
        "configured window, or confirm the owner still needs the licence. "
        "Freeze the user first if you need to keep the record for audit."
    ),
    references=_DEACTIVATE,
    tags=("hygiene",),
)
def check_inactive_users(ctx: RuleContext) -> RuleOutcome:
    """A login on the cutoff instant is still recent. Older than that fails."""
    window = ctx.config.thresholds.inactive_days
    cutoff = ctx.now - timedelta(days=window)
    stale = [user for user in active_users(ctx) if _stale(user, cutoff)]
    stale.sort(key=lambda user: str(user["Id"]))
    if not stale:
        return done()
    return one(
        "USER-001",
        summary=f"{len(stale)} active users have not logged in for {window} days",
        affected=[
            user_item(user, "no login within threshold" if user.get("LastLoginDate") else "never logged in")
            for user in stale
        ],
        evidence={"total": len(stale), "inactive_days": window},
    )


@rule(
    id="USER-002",
    title="Privileged users with no recent login",
    category="User Hygiene",
    severity=Severity.HIGH,
    requires=("users", "permission_sets", "permission_set_assignments"),
    description=(
        "Active users with Modify All Data, View All Data, Author Apex, or Manage Users "
        "who have not logged in for privileged_inactive_days (default 30)."
    ),
    risk=(
        "A dormant administrator is a credential nobody is watching, with rights that bypass sharing or change the org."
    ),
    remediation=(
        "Open Setup > Users > Users. Deactivate privileged users with no login in the shorter window, "
        "or remove the powerful permissions if the account must stay active for an integration."
    ),
    references=_DEACTIVATE,
    tags=("hygiene", "privileged"),
)
def check_privileged_inactive(ctx: RuleContext) -> RuleOutcome:
    """The privileged window is separate from the general inactive window."""
    window = ctx.config.thresholds.privileged_inactive_days
    cutoff = ctx.now - timedelta(days=window)
    stale = []
    for user in active_users(ctx):
        if not _privileged(ctx, str(user["Id"])):
            continue
        if _stale(user, cutoff):
            stale.append(user)
    if not stale:
        return done()
    return one(
        "USER-002",
        summary=f"{len(stale)} privileged user(s) have not logged in for {window} days",
        affected=[user_item(user, "privileged and stale") for user in stale],
        evidence={"total": len(stale), "privileged_inactive_days": window},
    )


@rule(
    id="USER-003",
    title="Users created over 30 days ago who never logged in",
    category="User Hygiene",
    severity=Severity.LOW,
    requires=("users",),
    description="Active users created more than 30 days ago whose LastLoginDate is empty.",
    risk=(
        "An account that was never used is often a leftover from testing or a joiner who did not start, and it still "
        "has a password."
    ),
    remediation=(
        "Open Setup > Users > Users. Deactivate users who were created more than 30 days ago and have never signed in."
    ),
    references=_DEACTIVATE,
    tags=("hygiene",),
)
def check_never_logged_in(ctx: RuleContext) -> RuleOutcome:
    """The 30 day age is fixed. A user created more recently is not listed."""
    cutoff = ctx.now - timedelta(days=30)
    stale = []
    for user in active_users(ctx):
        created = parse_datetime(user.get("CreatedDate"))
        if created is None or created >= cutoff:
            continue
        if parse_datetime(user.get("LastLoginDate")) is None:
            stale.append(user)
    if not stale:
        return done()
    return one(
        "USER-003",
        summary=f"{len(stale)} active user(s) were created over 30 days ago and never logged in",
        affected=[user_item(user, "never logged in") for user in stale],
        evidence={"total": len(stale)},
    )


@rule(
    id="USER-004",
    title="Frozen users are still active",
    category="User Hygiene",
    severity=Severity.LOW,
    requires=("users", "user_logins"),
    description="Users whose UserLogin.IsFrozen is true while User.IsActive is still true.",
    risk="A frozen user keeps the licence and the permission assignments. Unfreezing restores that access immediately.",
    remediation=(
        "Open Setup > Users > Users. Deactivate frozen users who should not return, "
        "or unfreeze them only after the access has been reviewed."
    ),
    references=_FREEZE,
    tags=("hygiene",),
)
def check_frozen_active(ctx: RuleContext) -> RuleOutcome:
    """Freeze without an active user record is ignored. Inactive frozen users are not a finding."""
    frozen = {
        row.get("UserId")
        for row in ctx.records("user_logins")
        if row.get("IsFrozen") is True and isinstance(row.get("UserId"), str)
    }
    flagged = [user for user in active_users(ctx) if user["Id"] in frozen]
    if not flagged:
        return done()
    return one(
        "USER-004",
        summary=f"{len(flagged)} frozen user(s) are still active",
        affected=[user_item(user, "frozen") for user in flagged],
        evidence={"total": len(flagged)},
    )


@rule(
    id="USER-005",
    title="Users with many failed logins",
    category="User Hygiene",
    severity=Severity.MEDIUM,
    requires=("users", "login_history"),
    description=(
        "Users with at least failed_login_threshold (default 10) unsuccessful logins in the collected window. "
        "Rows older than 30 days are ignored when LoginTime is present."
    ),
    risk=(
        "Repeated failures are password guessing or a stuck client. Either one is worth locking the user and checking "
        "the source address."
    ),
    remediation=(
        "Open Setup > Users > Users and review Login History. "
        "Freeze the user, reset the password, and confirm MFA before unlocking."
    ),
    references=_HISTORY,
    tags=("logins",),
)
def check_failed_logins(ctx: RuleContext) -> RuleOutcome:
    """A status that starts with Success is not a failure. Empty status is not counted."""
    threshold = ctx.config.thresholds.failed_login_threshold
    counts: dict[str, int] = defaultdict(int)
    for row in _recent_logins(ctx):
        status = str(row.get("Status") or "").strip().lower()
        if not status or status in _SUCCESS or status.startswith("success"):
            continue
        user_id = row.get("UserId")
        if isinstance(user_id, str):
            counts[user_id] += 1
    flagged = [(user_id, count) for user_id, count in sorted(counts.items()) if count >= threshold]
    if not flagged:
        return done()
    users = {user["Id"]: user for user in ctx.records("users") if isinstance(user.get("Id"), str)}
    return one(
        "USER-005",
        summary=f"{len(flagged)} user(s) have at least {threshold} failed logins in 30 days",
        affected=[
            user_item(users[user_id], f"{count} failed")
            if user_id in users
            else user_item({"Id": user_id, "Username": user_id}, f"{count} failed")
            for user_id, count in flagged
        ],
        evidence={"total": len(flagged), "threshold": threshold},
    )


@rule(
    id="USER-006",
    title="Logins negotiated TLS 1.0, TLS 1.1, or a legacy cipher",
    category="User Hygiene",
    severity=Severity.MEDIUM,
    requires=("login_history",),
    description=(
        "Login history rows in the last 30 days whose TLS protocol is 1.0 or 1.1, "
        "or whose cipher suite contains RC4, DES, 3DES, EXPORT, NULL, MD5, or an anonymous suite."
    ),
    risk=(
        "Those negotiations can be read or tampered with on the network. They also mean a client has not moved to a "
        "current TLS stack."
    ),
    remediation=(
        "Open Setup > Security > Session Settings and require TLS 1.2 or higher. "
        "Then open Setup > Users > Users > Login History and upgrade or block the clients still offering "
        "legacy ciphers."
    ),
    references=_HISTORY,
    tags=("tls",),
)
def check_legacy_tls(ctx: RuleContext) -> RuleOutcome:
    """TLS 1.2 and TLS 1.3 are not findings. A cipher name has to contain a legacy token."""
    flagged: dict[str, str] = {}
    for row in _recent_logins(ctx):
        protocol = str(row.get("TlsProtocol") or "")
        cipher = str(row.get("CipherSuite") or "")
        reason = None
        if _TLS_OLD.search(protocol):
            reason = protocol
        elif cipher and _LEGACY_CIPHER.search(cipher):
            reason = cipher
        if reason is None:
            continue
        user_id = str(row.get("UserId") or row.get("Id") or reason)
        flagged.setdefault(user_id, reason)
    if not flagged:
        return done()
    users = {user["Id"]: user for user in ctx.records("users") if isinstance(user.get("Id"), str)}
    affected = []
    for user_id, reason in sorted(flagged.items()):
        user = users.get(user_id, {"Id": user_id, "Username": user_id})
        affected.append(user_item(user, reason))
    return one(
        "USER-006",
        summary=f"{len(flagged)} user(s) logged in with TLS 1.0, TLS 1.1, or a legacy cipher",
        affected=affected,
        evidence={"total": len(flagged)},
    )


@rule(
    id="USER-007",
    title="Shared-looking account logged in interactively",
    category="User Hygiene",
    severity=Severity.LOW,
    requires=("users", "login_history"),
    description=(
        "Active users whose username local-part is admin, test, temp, shared, generic, demo, or training "
        "(or that word plus digits), and who have an Application login in the last 30 days."
    ),
    risk=(
        "A shared username hides who signed in. An interactive login shows the account is in daily use, not a disabled "
        "leftover."
    ),
    remediation=(
        "Open Setup > Users > Users. Replace the shared account with a named user, "
        "or deactivate it if it was only created for a demo."
    ),
    references=_DEACTIVATE,
    tags=("hygiene",),
)
def check_generic_accounts(ctx: RuleContext) -> RuleOutcome:
    """The local-part has to match on a boundary, so 'administrator' is not 'admin'."""
    interactive = {
        row.get("UserId") for row in _recent_logins(ctx) if str(row.get("LoginType") or "").lower() == "application"
    }
    flagged = []
    for user in active_users(ctx):
        username = user.get("Username")
        if not isinstance(username, str) or "@" not in username:
            continue
        local = username.split("@", 1)[0]
        if _GENERIC.search(local) and user["Id"] in interactive:
            flagged.append(user)
    if not flagged:
        return done()
    return one(
        "USER-007",
        summary=f"{len(flagged)} shared-looking account(s) logged in interactively",
        affected=[user_item(user, str(user.get("Username") or "")) for user in flagged],
        evidence={"total": len(flagged)},
    )


def _stale(user: dict[str, Any], cutoff: Any) -> bool:
    last_login = parse_datetime(user.get("LastLoginDate"))
    return last_login is None or last_login < cutoff


def _privileged(ctx: RuleContext, user_id: str) -> bool:
    granted = ctx.effective_permissions(user_id)
    return any(permission in granted for permission in PRIVILEGED_USER_PERMS)


def _recent_logins(ctx: RuleContext) -> list[dict[str, Any]]:
    return [row for row in ctx.records("login_history") if within_window(row.get("LoginTime"), ctx.now, 30)]


def _label(user: dict[str, Any]) -> str | None:
    return user_label(user)
