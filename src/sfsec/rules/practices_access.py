"""Access model, Lightning, and operational checks."""

from __future__ import annotations

from typing import Any

from sfsec.coerce import as_false, as_int, as_true
from sfsec.engine.models import AffectedItem, Finding, Severity
from sfsec.engine.rule import RuleContext, RuleOutcome, build_finding, registered, rule
from sfsec.rules.practices_common import (
    ASYNC,
    ASYNC_JOB,
    CODE_ANALYZER,
    DOMAIN,
    MODULE,
    PERMSETS,
    PROFILES,
    RETIREMENT,
    SKEW_OWNER,
    number,
)
from sfsec.rules.support import INTEGRATION_RE, active_users, done, failed, profile_name, skip

_CRON_OPEN = frozenset({"waiting", "acquired", "executing", "paused", "blocked"})
_TERMINAL = frozenset({"completed", "failed", "aborted"})
_TEST_JOBS = frozenset({"testrequest", "testworker"})
_FAIL_RATIO = 0.10
_FAIL_RATIO_HIGH = 0.25


@rule(
    id="BPU-001",
    title="Many custom profiles",
    category="Access Model",
    severity=Severity.MEDIUM,
    requires=("profiles_metadata",),
    module=MODULE,
    description=(
        "20 or more profiles marked custom. Salesforce's guidance is to avoid dozens or hundreds of profiles and "
        "to grant extra access with permission sets. 20 is our default for the start of dozens."
    ),
    risk="A profile per persona duplicates permissions and makes the Minimum Access model impossible to keep.",
    remediation=(
        "Open Setup > Users > Profiles. Assign Minimum Access - Salesforce, move the extra permissions onto "
        "permission sets and permission set groups, and delete the cloned profiles."
    ),
    references=(PERMSETS, PROFILES),
    tags=("access",),
)
def check_custom_profiles(ctx: RuleContext) -> RuleOutcome:
    """Count profiles whose metadata custom flag is true."""
    names = [
        str(row.get("fullName"))
        for row in ctx.records("profiles_metadata")
        if as_true(row.get("custom")) and isinstance(row.get("fullName"), str)
    ]
    limit = ctx.config.thresholds.max_custom_profiles
    if len(names) < limit:
        return done()
    return failed(
        [
            build_finding(
                registered("BPU-001"),
                summary=f"{len(names)} custom profiles (threshold {limit})",
                affected=[AffectedItem(type="Profile", id=name, name=name) for name in sorted(names)[:50]],
                evidence={"total": len(names), "limit": limit},
            )
        ]
    )


@rule(
    id="BPU-002",
    title="Permission set with no assignments",
    category="Access Model",
    severity=Severity.LOW,
    requires=("permission_sets", "permission_set_assignments"),
    module=MODULE,
    description=(
        "A permission set that is not owned by a profile, is not a permission-set group, and has no assignment. "
        "Sets that are members of a permission set group are not flagged when that object was collected. If the "
        "group object is unavailable, the finding says group membership was not collected."
    ),
    risk="An unassigned permission set is not the persona model, and it still has to be reviewed at every change.",
    remediation=(
        "Open Setup > Users > Permission Sets. Assign the set, add it to a permission set group, or delete it."
    ),
    references=(PERMSETS,),
    tags=("access",),
)
def check_unused_permsets(ctx: RuleContext) -> RuleOutcome:
    """Profile-owned sets and group aggregates are not unused personas."""
    assigned = {
        row["PermissionSetId"]
        for row in ctx.records("permission_set_assignments")
        if isinstance(row.get("PermissionSetId"), str)
    }
    status, _reason = ctx.dataset_status("permission_set_group_components")
    grouped: set[str] = set()
    note = None
    if status == "ok":
        grouped = {
            row["PermissionSetId"]
            for row in ctx.records("permission_set_group_components")
            if isinstance(row.get("PermissionSetId"), str)
        }
    else:
        note = "permission set group membership was not collected"
    findings: list[Finding] = []
    for row in ctx.records("permission_sets"):
        record_id = row.get("Id")
        if not isinstance(record_id, str) or as_true(row.get("IsOwnedByProfile")):
            continue
        if str(row.get("Type") or "").lower() == "group":
            continue
        group_id = row.get("PermissionSetGroupId")
        if isinstance(group_id, str) and group_id:
            continue
        if record_id in assigned or record_id in grouped:
            continue
        name = row.get("Label") if isinstance(row.get("Label"), str) else row.get("Name")
        evidence: dict[str, Any] = {"total": 1}
        if note:
            evidence["note"] = note
        findings.append(
            build_finding(
                registered("BPU-002"),
                summary=f"Permission set {name or record_id} has no assignments",
                severity=Severity.LOW,
                affected=[
                    AffectedItem(type="PermissionSet", id=record_id, name=name if isinstance(name, str) else None)
                ],
                evidence=evidence,
            )
        )
    return failed(findings)


@rule(
    id="BPU-003",
    title="Role hierarchy is very deep",
    category="Access Model",
    severity=Severity.LOW,
    requires=("user_roles",),
    module=MODULE,
    description=(
        "A role chain deeper than max_role_depth (default 10). There is no official maximum. A deep hierarchy "
        "recalculates sharing for every role above a changed owner."
    ),
    risk="Owner changes and sharing recalculation walk the whole chain and time out when the chain is very deep.",
    remediation=("Open Setup > Users > Roles. Flatten the hierarchy so the longest chain is 10 roles or fewer."),
    references=(SKEW_OWNER,),
    tags=("access",),
)
def check_role_depth(ctx: RuleContext) -> RuleOutcome:
    """Depth of the longest parent chain. A cycle stops at the nodes already seen."""
    parents: dict[str, str | None] = {}
    names: dict[str, str] = {}
    for row in ctx.records("user_roles"):
        record_id = row.get("Id")
        if not isinstance(record_id, str):
            continue
        parent = row.get("ParentRoleId")
        parents[record_id] = parent if isinstance(parent, str) and parent else None
        label = row.get("Name")
        names[record_id] = label if isinstance(label, str) and label else record_id
    deepest = 0
    deepest_id = ""
    for record_id in sorted(parents):
        depth = _depth(record_id, parents)
        if depth > deepest:
            deepest = depth
            deepest_id = record_id
    limit = ctx.config.thresholds.max_role_depth
    if deepest <= limit:
        return done()
    return failed(
        [
            build_finding(
                registered("BPU-003"),
                summary=f"Role hierarchy is {deepest} levels deep (threshold {limit})",
                severity=Severity.LOW,
                affected=[
                    AffectedItem(type="UserRole", id=deepest_id, name=names.get(deepest_id), detail=str(deepest))
                ],
                evidence={"total": 1, "depth": deepest, "limit": limit},
            )
        ]
    )


@rule(
    id="BPU-004",
    title="Scheduled job owned by an inactive user",
    category="Access Model",
    severity=Severity.MEDIUM,
    requires=("cron_triggers", "users"),
    module=MODULE,
    description=(
        "A CronTrigger in WAITING, ACQUIRED, EXECUTING, PAUSED, or BLOCKED whose owner is a collected user with "
        "IsActive false. Completed and deleted jobs are ignored. An owner who was not collected is not guessed."
    ),
    risk="The job keeps running after the owner is deactivated, and the failure email has nobody to reach.",
    remediation=(
        "Open Setup > Environments > Jobs > Scheduled Jobs. Change the running user to an active integration user "
        "or delete the job."
    ),
    references=(ASYNC, ASYNC_JOB),
    tags=("jobs",),
)
def check_inactive_job_owners(ctx: RuleContext) -> RuleOutcome:
    """Only jobs still on the schedule, owned by a user we know is inactive."""
    inactive = {
        row["Id"]
        for row in ctx.records("users")
        if isinstance(row.get("Id"), str) and (as_false(row.get("IsActive")) or row.get("IsActive") is False)
    }
    findings: list[Finding] = []
    for row in ctx.records("cron_triggers"):
        state = str(row.get("State") or "").strip().lower()
        owner = row.get("OwnerId")
        record_id = row.get("Id")
        if (
            state not in _CRON_OPEN
            or not isinstance(owner, str)
            or owner not in inactive
            or not isinstance(record_id, str)
        ):
            continue
        detail = row.get("CronJobDetail")
        name = detail.get("Name") if isinstance(detail, dict) else None
        findings.append(
            build_finding(
                registered("BPU-004"),
                summary=f"Scheduled job {name or record_id} is owned by an inactive user",
                affected=[
                    AffectedItem(
                        type="CronTrigger",
                        id=record_id,
                        name=name if isinstance(name, str) else None,
                        detail=state,
                    )
                ],
                evidence={"total": 1, "owner_id": owner, "state": state},
            )
        )
    return failed(findings)


@rule(
    id="BPU-005",
    title="Integration user is a named human",
    category="Access Model",
    severity=Severity.LOW,
    requires=("users", "permission_sets", "permission_set_assignments"),
    module=MODULE,
    description=(
        "An active Standard user whose username, name, or profile matches integration, api, service, etl, sync, "
        "mulesoft, boomi, or informatica, who does not have API Only, and whose profile name does not contain "
        "API Only or Minimum Access. This is a heuristic."
    ),
    risk="A human profile on an integration identity keeps UI permissions the integration does not need.",
    remediation=(
        "Open Setup > Users > Users. Put the integration on the Minimum Access or API Only profile and grant the "
        "extra rights with a permission set."
    ),
    references=(PERMSETS,),
    tags=("access", "integration"),
)
def check_integration_users(ctx: RuleContext) -> RuleOutcome:
    """Named integration identities should not sit on a normal human profile."""
    flagged = []
    for user in active_users(ctx):
        if str(user.get("UserType") or "") != "Standard":
            continue
        profile = profile_name(user)
        blob = " ".join(
            part for part in (str(user.get("Username") or ""), str(user.get("Name") or ""), profile) if part
        )
        if not INTEGRATION_RE.search(blob):
            continue
        if "api only" in profile.lower() or "minimum access" in profile.lower():
            continue
        if "PermissionsApiUserOnly" in ctx.effective_permissions(str(user["Id"])):
            continue
        flagged.append(user)
    if not flagged:
        return done()
    return failed(
        [
            build_finding(
                registered("BPU-005"),
                summary=f"{len(flagged)} integration identity(s) run as a named user",
                severity=Severity.LOW,
                affected=[
                    AffectedItem(
                        type="User", id=str(user["Id"]), name=profile_name(user) or None, detail="integration identity"
                    )
                    for user in flagged
                ],
                evidence={"total": len(flagged)},
            )
        ]
    )


@rule(
    id="BPX-001",
    title="User still on Salesforce Classic",
    category="Experience",
    severity=Severity.LOW,
    requires=("users",),
    module=MODULE,
    description=(
        "An active Standard user with UserPreferencesLightningExperiencePreferred false. If that field is on no "
        "user row, the check is not evaluated."
    ),
    risk="Users left on Classic miss Lightning-only fixes and keep a second interface to secure.",
    remediation=(
        "Open Setup > Users > Users. Switch the user to Lightning Experience, or turn on the org preference that "
        "makes Lightning the default."
    ),
    references=(PROFILES,),
    tags=("lightning",),
)
def check_classic_users(ctx: RuleContext) -> RuleOutcome:
    """The preference bit is the supported Classic-versus-Lightning signal."""
    rows = ctx.records("users")
    if rows and all("UserPreferencesLightningExperiencePreferred" not in row for row in rows):
        return skip("UserPreferencesLightningExperiencePreferred was not collected")
    flagged = [
        user
        for user in active_users(ctx)
        if str(user.get("UserType") or "") == "Standard"
        and (
            as_false(user.get("UserPreferencesLightningExperiencePreferred"))
            or user.get("UserPreferencesLightningExperiencePreferred") is False
        )
    ]
    if not flagged:
        return done()
    return failed(
        [
            build_finding(
                registered("BPX-001"),
                summary=f"{len(flagged)} active user(s) are still on Salesforce Classic",
                severity=Severity.LOW,
                affected=[
                    AffectedItem(type="User", id=str(user["Id"]), name=profile_name(user) or None, detail="Classic")
                    for user in flagged
                ],
                evidence={"total": len(flagged)},
            )
        ]
    )


@rule(
    id="BPX-002",
    title="Visualforce page on an old API version",
    category="Experience",
    severity=Severity.INFO,
    requires=("visualforce_pages",),
    module=MODULE,
    description=(
        "A Visualforce page whose ApiVersion is 0 or below 45. Info, so a page that is still required does not "
        "change the health score. The remediation is to rebuild the page in Lightning Web Components."
    ),
    risk="An old Visualforce page stays on an interface Salesforce is no longer investing in.",
    remediation=(
        "Open Setup > Custom Code > Visualforce Pages. Rebuild the page as a Lightning web component and retire "
        "the Visualforce page when the new one is in use."
    ),
    references=(RETIREMENT,),
    tags=("visualforce",),
)
def check_visualforce_age(ctx: RuleContext) -> RuleOutcome:
    """Old or unknown page API versions. Current pages pass."""
    ceiling = ctx.config.thresholds.old_api_version
    findings: list[Finding] = []
    for row in ctx.records("visualforce_pages"):
        version = number(row.get("ApiVersion"))
        record_id = row.get("Id")
        if version is None or not isinstance(record_id, str):
            continue
        if version != 0 and version >= ceiling:
            continue
        name = row.get("Name") if isinstance(row.get("Name"), str) else record_id
        findings.append(
            build_finding(
                registered("BPX-002"),
                summary=f"Visualforce page {name} is on API version {version:g}",
                severity=Severity.INFO,
                affected=[AffectedItem(type="ApexPage", id=record_id, name=name, detail=f"{version:g}")],
                evidence={"total": 1, "api_version": version},
            )
        )
    return failed(findings)


@rule(
    id="BPX-003",
    title="Aura bundle has no matching LWC",
    category="Experience",
    severity=Severity.INFO,
    requires=("aura_sources", "lwc_sources"),
    module=MODULE,
    description=(
        "An Aura bundle whose developer name has no Lightning web component of the same name. A same-named LWC "
        "counts as already migrated. Info, so the inventory does not change the health score."
    ),
    risk="Aura components are the older component model. New work belongs in Lightning web components.",
    remediation=(
        "Open Setup > Custom Code > Lightning Components. Rebuild the Aura bundle as a Lightning web component "
        "with the same name, then stop referencing the Aura component."
    ),
    references=(CODE_ANALYZER,),
    tags=("aura", "lwc"),
)
def check_aura_without_lwc(ctx: RuleContext) -> RuleOutcome:
    """Compare bundle names case-insensitively."""
    lwc = {_bundle_name(row, "LightningComponentBundle") for row in ctx.records("lwc_sources")}
    lwc.discard("")
    seen: set[str] = set()
    findings: list[Finding] = []
    for row in ctx.records("aura_sources"):
        name = _bundle_name(row, "AuraDefinitionBundle")
        if not name or name in lwc or name in seen:
            continue
        seen.add(name)
        record_id = row.get("Id")
        identity = record_id if isinstance(record_id, str) else name
        findings.append(
            build_finding(
                registered("BPX-003"),
                summary=f"Aura bundle {name} has no Lightning web component of the same name",
                severity=Severity.INFO,
                affected=[AffectedItem(type="AuraDefinitionBundle", id=identity, name=name)],
                evidence={"total": 1},
            )
        )
    return failed(findings)


@rule(
    id="BPX-004",
    title="Experience site is not on an enhanced domain",
    category="Experience",
    severity=Severity.MEDIUM,
    requires=("domains",),
    module=MODULE,
    description=(
        "An active Site or a Live or Active network, and no Domain host ending in .my.site.com. No site and no "
        "network is a pass. The Domain object is a site custom domain, not the org login host, so a missing "
        "my.salesforce.com hostname is not guessed."
    ),
    risk="Experience Cloud sites that are not on an enhanced domain miss the current site hostname model.",
    remediation=(
        "Open Setup > User Interface > Sites and Domains > Domains. Deploy enhanced domains so the site host "
        "ends in .my.site.com."
    ),
    references=(DOMAIN,),
    tags=("experience",),
)
def check_enhanced_domain(ctx: RuleContext) -> RuleOutcome:
    """Only orgs that already have a site or a network are judged."""
    sites_ok = ctx.dataset_status("sites")[0] == "ok"
    networks_ok = ctx.dataset_status("networks")[0] == "ok"
    if not sites_ok and not networks_ok:
        return skip("not evaluated; sites and networks were not collected")
    if not _experience_active(ctx, sites_ok, networks_ok):
        return done()
    for row in ctx.records("domains"):
        host = str(row.get("Domain") or "").lower()
        if host.endswith(".my.site.com"):
            return done()
    return failed(
        [
            build_finding(
                registered("BPX-004"),
                summary="An active site has no enhanced domain host ending in .my.site.com",
                affected=[AffectedItem(type="Domain", id="sites", name="Experience Cloud")],
                evidence={"total": 1},
            )
        ]
    )


@rule(
    id="BPO-001",
    title="High async job failure rate",
    category="Operations",
    severity=Severity.HIGH,
    requires=("async_apex_jobs",),
    module=MODULE,
    description=(
        "Among terminal async jobs in the collected window, Failed plus Aborted is at least 10 percent (medium) "
        "or 25 percent (high), and there are at least 5 terminal jobs. TestRequest and TestWorker jobs are ignored."
    ),
    risk="A high failure rate means scheduled and batch work is not finishing, and the backlog keeps growing.",
    remediation=(
        "Open Setup > Environments > Jobs > Apex Jobs. Open the failed jobs, fix the exception, and rerun them."
    ),
    references=(ASYNC_JOB,),
    tags=("jobs",),
)
def check_async_failure_rate(ctx: RuleContext) -> RuleOutcome:
    """A sample smaller than the minimum does not fire."""
    jobs = _terminal_jobs(ctx)
    minimum = ctx.config.thresholds.async_failure_min_jobs
    if len(jobs) < minimum:
        return done()
    failed_jobs = [job for job in jobs if str(job.get("Status") or "").lower() in {"failed", "aborted"}]
    ratio = len(failed_jobs) / len(jobs)
    if ratio >= _FAIL_RATIO_HIGH:
        severity = Severity.HIGH
    elif ratio >= _FAIL_RATIO:
        severity = Severity.MEDIUM
    else:
        return done()
    return failed(
        [
            build_finding(
                registered("BPO-001"),
                summary=f"{len(failed_jobs)} of {len(jobs)} async jobs failed ({ratio:.0%})",
                severity=severity,
                affected=[_job_item(job) for job in failed_jobs[:20]],
                evidence={"total": len(failed_jobs), "terminal": len(jobs), "ratio": round(ratio, 4)},
            )
        ]
    )


@rule(
    id="BPO-002",
    title="Batch or queueable job failed",
    category="Operations",
    severity=Severity.MEDIUM,
    requires=("async_apex_jobs",),
    module=MODULE,
    description=(
        "A BatchApex or Queueable job in the collected window whose Status is Failed or whose NumberOfErrors is "
        "greater than zero. One failed batch is enough to list."
    ),
    risk="A failed batch leaves the records it did not finish, and the next run may skip or repeat that work.",
    remediation=(
        "Open Setup > Environments > Jobs > Apex Jobs. Open the failed batch or queueable, read the exception, "
        "and rerun the job after the fix."
    ),
    references=(ASYNC_JOB,),
    tags=("jobs",),
)
def check_batch_failures(ctx: RuleContext) -> RuleOutcome:
    """Batch and queueable failures, including a completed job that recorded batch errors."""
    findings: list[Finding] = []
    for job in ctx.records("async_apex_jobs"):
        if _ignored_job(job):
            continue
        kind = str(job.get("JobType") or "")
        if kind not in {"BatchApex", "Queueable"}:
            continue
        errors = as_int(job.get("NumberOfErrors")) or 0
        status = str(job.get("Status") or "")
        if status.lower() != "failed" and errors <= 0:
            continue
        findings.append(
            build_finding(
                registered("BPO-002"),
                summary=f"{kind} job failed ({status or errors} errors)",
                affected=[_job_item(job)],
                evidence={"total": 1, "status": status, "errors": errors, "job_type": kind},
            )
        )
    return failed(findings)


def _depth(record_id: str, parents: dict[str, str | None]) -> int:
    seen: set[str] = set()
    depth = 0
    current: str | None = record_id
    while current and current not in seen:
        seen.add(current)
        depth += 1
        current = parents.get(current)
    return depth


def _experience_active(ctx: RuleContext, sites_ok: bool, networks_ok: bool) -> bool:
    if sites_ok:
        for row in ctx.records("sites"):
            if str(row.get("Status") or "").lower() == "active":
                return True
    if networks_ok:
        for row in ctx.records("networks"):
            if str(row.get("Status") or "").lower() in {"live", "active"}:
                return True
    return False


def _bundle_name(row: dict[str, Any], relation: str) -> str:
    nested = row.get(relation)
    if isinstance(nested, dict):
        name = nested.get("DeveloperName")
        if isinstance(name, str) and name.strip():
            return name.strip().casefold()
    return ""


def _terminal_jobs(ctx: RuleContext) -> list[dict[str, Any]]:
    jobs = []
    for job in ctx.records("async_apex_jobs"):
        if _ignored_job(job):
            continue
        if str(job.get("Status") or "").lower() in _TERMINAL:
            jobs.append(job)
    return jobs


def _ignored_job(job: dict[str, Any]) -> bool:
    return str(job.get("JobType") or "").lower() in _TEST_JOBS


def _job_item(job: dict[str, Any]) -> AffectedItem:
    record_id = job.get("Id")
    identity = record_id if isinstance(record_id, str) else str(job.get("JobType") or "job")
    nested = job.get("ApexClass")
    name = nested.get("Name") if isinstance(nested, dict) else None
    return AffectedItem(
        type="AsyncApexJob",
        id=identity,
        name=name if isinstance(name, str) else None,
        detail=str(job.get("Status") or ""),
    )
