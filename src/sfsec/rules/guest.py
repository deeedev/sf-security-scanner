"""Experience Cloud and Sites guest access."""

from __future__ import annotations

import re
from typing import Any

from sfsec.analyzers.apex import guest_apex_issue
from sfsec.analyzers.source_cleaner import clean_source
from sfsec.coerce import as_true
from sfsec.engine.models import AffectedItem, Severity
from sfsec.engine.rule import RuleContext, RuleOutcome, build_finding, registered, rule
from sfsec.rules.support import done, failed, granted_names, one, permset_label, sensitive_names, skip

_REFERENCE = ("https://help.salesforce.com/s/articleView?id=sf.networks_secure_guest_users.htm&type=5",)
_GUEST_RECORD = (
    "https://help.salesforce.com/s/articleView?id=platform.networks_guest_user_record_best_practices.htm&type=5",
)
_GUEST_PERMS = (
    "https://help.salesforce.com/s/articleView?id=release-notes.rn_experiences_guest_user_license_update.htm"
    "&language=en_US&release=236&type=5",
)
_GUEST_SHARE = ("https://help.salesforce.com/s/articleView?id=platform.security_sharing_rules_guest.htm&type=5",)
_SHARING_KEYWORD = (
    "https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/apex_classes_keywords_sharing.htm",
)
_AURA_NOTE = (
    "Mandiant's public AuraInspector audits that guest context from outside the org. "
    "The Aura endpoint returns records the guest profile and guest sharing rules already allow, "
    "and it can list every record when that access is unbounded. The repository is "
    "https://github.com/google/aura-inspector and the write-up is "
    "https://cloud.google.com/blog/topics/threat-intelligence/auditing-salesforce-aura-data-exposure/. "
    "This check does not call the endpoint."
)
_PAGE_ATTR = re.compile(r"""(?is)\b(controller|extensions)\s*=\s*["']([^"']+)["']""")
_PAGE_COMMENT = re.compile(r"(?s)<!--.*?-->")
_PLATFORM_PAGES = frozenset(
    {
        "bandwidthexceeded",
        "communitieslanding",
        "communitieslogin",
        "communitiesselfreg",
        "communitiesselfregconfirm",
        "communitiestemplate",
        "exception",
        "filenotfound",
        "forgotpassword",
        "forgotpasswordconfirm",
        "inmaintenance",
        "sitelogin",
        "siteregister",
        "siteregisterconfirm",
        "underconstruction",
    }
)
_PII = re.compile(r"(?i)(email|phone|mobilephone|birthdate|ssn|socialsecurity|passport|taxid|nationalid)(__c)?$")
_LOOKUP = re.compile(r"(?i)viewall.*(lookup|foreignkey|recordname)")
_DANGEROUS = {
    "PermissionsViewAllUsers",
    "PermissionsViewAllData",
    "PermissionsModifyAllData",
}
_OPTION_FIELDS = (
    "OptionsSelfRegistrationEnabled",
    "OptionsGuestFileAccessEnabled",
    "OptionsGuestChatterEnabled",
    "OptionsApiAccessEnabled",
)


@rule(
    id="GUEST-001",
    title="Active sites and networks with guest access",
    category="Guest Access",
    severity=Severity.INFO,
    requires=("sites", "networks"),
    description=(
        "Inventory of active sites and live networks. The finding is informational and gives context for the other "
        "guest rules."
    ),
    risk=(
        "An active site is a public entry point. The rest of the guest findings describe what that entry point can "
        "reach."
    ),
    remediation=(
        "Open Setup > Digital Experiences > All Sites. Deactivate sites that are not in use, "
        "and review the guest user profile for every site that stays active."
    ),
    references=_REFERENCE,
    tags=("guest",),
)
def check_guest_inventory(ctx: RuleContext) -> RuleOutcome:
    """Emitted whenever any site is Active or any network is Live or Active."""
    affected = []
    for site in ctx.records("sites"):
        if str(site.get("Status") or "").lower() != "active":
            continue
        item_id = str(site.get("Id") or site.get("Name") or "site")
        affected.append(AffectedItem(type="Site", id=item_id, name=str(site.get("Name") or item_id), detail="active"))
    for network in ctx.records("networks"):
        if str(network.get("Status") or "").lower() not in {"live", "active"}:
            continue
        item_id = str(network.get("Id") or network.get("Name") or "network")
        affected.append(
            AffectedItem(type="Network", id=item_id, name=str(network.get("Name") or item_id), detail="active")
        )
    if not affected:
        return done()
    return one(
        "GUEST-001",
        summary=f"{len(affected)} active site(s) or network(s) expose guest access",
        affected=affected,
        evidence={"total": len(affected)},
    )


@rule(
    id="GUEST-002",
    title="Guest object access is broader than least privilege",
    category="Guest Access",
    severity=Severity.HIGH,
    requires=("object_permissions", "permission_sets", "users", "permission_set_assignments"),
    description=(
        "One finding per guest permission set and object. Read on an object that is not "
        "in sensitive_objects is expected for a public site and is not a finding. Create "
        "on an object that is not sensitive is the allowed public-form permission and is "
        "not a finding. Read or create on a sensitive object is medium. Edit or delete "
        "is high. View All Records or Modify All Records is critical. Salesforce allows "
        "guest users read and create only, and forbids view all, modify all, edit, and "
        "delete. A guest profile counts when any active guest user or any active site or "
        "network exists. Any other permission set counts only when an active guest user holds it. " + _AURA_NOTE
    ),
    risk=(
        "Guest users are unauthenticated and share one profile per site. View All or Modify All "
        "ignores the private guest org-wide default, so a public Aura request can list every "
        "record of that object. Edit and delete are outside the permissions Salesforce allows "
        "on a guest user. Read or create on Account, Contact, or another sensitive object is "
        "broader than a public page usually needs, but it still depends on a guest sharing rule "
        "before a record is visible."
    ),
    remediation=(
        "Open Setup > Digital Experiences > All Sites, then Workspaces > Administration "
        "> Members, and open the guest user profile. Remove View All, Modify All, Edit, and "
        "Delete on every object. Keep Read, and Create where a public form needs it, only on "
        "objects the site must show. Prefer no access on Account, Contact, Lead, Case, "
        "Opportunity, and User unless a criteria-based guest sharing rule is also reviewed."
    ),
    references=(*_REFERENCE, *_GUEST_RECORD, *_GUEST_PERMS, *_GUEST_SHARE),
    tags=("guest", "sharing"),
)
def check_guest_objects(ctx: RuleContext) -> RuleOutcome:
    """Highest severity wins when one object permission trips more than one condition."""
    guests = {permset["Id"]: permset for permset in ctx.guest_permission_sets() if permset.get("Id")}
    if not guests:
        return done()
    sensitive = sensitive_names(ctx)
    findings = []
    for perm in ctx.records("object_permissions"):
        parent = perm.get("ParentId")
        if parent not in guests:
            continue
        sobject = str(perm.get("SobjectType") or "")
        severity = _object_severity(perm, sobject, sensitive)
        if severity is None:
            continue
        permset = guests[parent]
        label = permset_label(permset)
        item_id = str(perm.get("Id") or f"{parent}:{sobject}")
        findings.append(
            build_finding(
                registered("GUEST-002"),
                summary=f"Guest permission set {label} can access {sobject}",
                severity=severity,
                affected=[AffectedItem(type="ObjectPermissions", id=item_id, name=sobject, detail=str(label))],
                evidence={
                    "total": 1,
                    "parent_id": parent,
                    "sobject": sobject,
                    "read": as_true(perm.get("PermissionsRead")),
                    "create": as_true(perm.get("PermissionsCreate")),
                    "edit": as_true(perm.get("PermissionsEdit")),
                    "delete": as_true(perm.get("PermissionsDelete")),
                    "view_all": as_true(perm.get("PermissionsViewAllRecords")),
                    "modify_all": as_true(perm.get("PermissionsModifyAllRecords")),
                },
            )
        )
    return failed(findings)


@rule(
    id="GUEST-003",
    title="Guest profile has API Enabled",
    category="Guest Access",
    severity=Severity.HIGH,
    requires=("permission_sets", "users", "permission_set_assignments"),
    description=(
        "A guest permission set with PermissionsApiEnabled. A guest profile counts when any "
        "active guest user or any active site or network exists. Any other set counts only "
        "when an active guest user holds it."
    ),
    risk="API access lets an unauthenticated caller query the objects the guest profile can read, outside the site UI.",
    remediation=(
        "Open Setup > Digital Experiences > All Sites > Workspaces > Administration > Members and open the guest "
        "profile. "
        "Clear API Enabled under Administrative Permissions."
    ),
    references=_REFERENCE,
    tags=("guest",),
)
def check_guest_api(ctx: RuleContext) -> RuleOutcome:
    """Guest profile has API Enabled."""
    return _guest_permission(ctx, "GUEST-003", "PermissionsApiEnabled", "API Enabled")


@rule(
    id="GUEST-004",
    title="Guest profile holds view-all or lookup-name permissions",
    category="Guest Access",
    severity=Severity.CRITICAL,
    requires=("permission_sets", "users", "permission_set_assignments"),
    description=(
        "Guest permission sets with View All Users, View All Data, Modify All Data, "
        "or a permission whose name matches View All Lookup Record Names. Only fields present on the record "
        "are considered. A guest profile counts when any active guest user or any active site or network "
        "exists. Any other set counts only when an active guest user holds it."
    ),
    risk=(
        "Those permissions let a guest read users or every record, or resolve names the sharing model would have "
        "hidden."
    ),
    remediation=(
        "Open the guest user profile from Setup > Digital Experiences > All Sites and clear View All Users, "
        "View All Data, Modify All Data, and View All Lookup Record Names."
    ),
    references=_REFERENCE,
    tags=("guest",),
)
def check_guest_powerful(ctx: RuleContext) -> RuleOutcome:
    """A permission is reported only when the field exists on the permission set and is true."""
    findings = []
    for permset in ctx.guest_permission_sets():
        if not isinstance(permset.get("Id"), str):
            continue
        matched = [key for key in granted_names(permset) if key in _DANGEROUS or _LOOKUP.search(key)]
        if not matched:
            continue
        label = permset_label(permset)
        findings.append(
            build_finding(
                registered("GUEST-004"),
                summary=f"Guest permission set {label} grants {', '.join(sorted(matched))}",
                affected=[
                    AffectedItem(type="PermissionSet", id=permset["Id"], name=label, detail=", ".join(sorted(matched)))
                ],
                evidence={"total": 1, "permissions": sorted(matched)},
            )
        )
    return failed(findings)


@rule(
    id="GUEST-005",
    title="Guest profile can run insecure Apex",
    category="Guest Access",
    severity=Severity.CRITICAL,
    requires=("setup_entity_access", "apex_classes", "permission_sets", "users", "permission_set_assignments"),
    description=(
        "Apex classes granted to a guest profile. without sharing is critical. "
        "An @AuraEnabled or @RemoteAction method without with sharing or inherited sharing is high. "
        "A class that declares with sharing or inherited sharing is not a finding, including one "
        "the site calls from a Lightning component. A guest profile counts when any active guest "
        "user or any active site or network exists. Any other set counts only when an active guest "
        "user holds it. " + _AURA_NOTE
    ),
    risk=(
        "Guest-callable Apex runs for anyone who can open the site. without sharing ignores the "
        "private guest org-wide default inside that class. Salesforce requires with sharing on an "
        "@AuraEnabled method a guest can run."
    ),
    remediation=(
        "Open the guest profile's Enabled Apex Class Access and remove classes that are without sharing or that expose "
        "Aura and Remote Action methods without a sharing keyword. "
        "Declare the class with sharing in Setup > Custom Code > Apex Classes."
    ),
    references=(*_REFERENCE, *_SHARING_KEYWORD),
    tags=("guest", "apex"),
)
def check_guest_apex(ctx: RuleContext) -> RuleOutcome:
    """The class body is cleaned before the sharing keyword is read, so comments and strings do not count."""
    guests = {permset["Id"] for permset in ctx.guest_permission_sets() if permset.get("Id")}
    classes = {
        record["Id"]: record
        for record in ctx.records("apex_classes")
        if isinstance(record.get("Id"), str) and isinstance(record.get("Body"), str)
    }
    findings = []
    for row in ctx.records("setup_entity_access"):
        if row.get("SetupEntityType") not in {None, "ApexClass"} or row.get("ParentId") not in guests:
            continue
        apex = classes.get(row.get("SetupEntityId"))
        if apex is None:
            continue
        issue = guest_apex_issue(clean_source(str(apex.get("Body") or "")))
        if issue is None:
            continue
        name = str(apex.get("Name") or apex["Id"])
        item_id = str(row.get("Id") or f"{row.get('ParentId')}:{apex['Id']}")
        findings.append(
            build_finding(
                registered("GUEST-005"),
                summary=f"Guest profile can run {name} ({issue})",
                severity=Severity.CRITICAL if issue == "critical" else Severity.HIGH,
                affected=[AffectedItem(type="ApexClass", id=item_id, name=name, detail=issue)],
                evidence={"total": 1, "class_id": apex["Id"], "issue": issue},
            )
        )
    return failed(findings)


@rule(
    id="GUEST-006",
    title="Guest profile can read fields on sensitive objects",
    category="Guest Access",
    severity=Severity.MEDIUM,
    requires=("field_permissions_guest", "permission_sets", "users", "permission_set_assignments"),
    description=(
        "Count of guest-readable fields on sensitive objects, including PII-looking names "
        "(Email, Phone, MobilePhone, Birthdate, and SSN-like custom fields). A guest profile counts "
        "when any active guest user or any active site or network exists. Any other set counts only "
        "when an active guest user holds it."
    ),
    risk=(
        "Readable fields on Account or Contact are returned to anyone who can open the site, including fields that "
        "identify a person."
    ),
    remediation=(
        "Open the guest user profile from Setup > Digital Experiences > All Sites and clear field permissions "
        "on sensitive objects, especially email, phone, and government-identifier fields."
    ),
    references=_REFERENCE,
    tags=("guest", "fls"),
)
def check_guest_fields(ctx: RuleContext) -> RuleOutcome:
    """One finding per guest permission set and sensitive object that has any readable field."""
    guests = {permset["Id"]: permset for permset in ctx.guest_permission_sets() if permset.get("Id")}
    sensitive = sensitive_names(ctx)
    grouped: dict[tuple[str, str], list[str]] = {}
    for row in ctx.records("field_permissions_guest"):
        parent = row.get("ParentId")
        sobject = str(row.get("SobjectType") or "")
        if parent not in guests or sobject.lower() not in sensitive or not as_true(row.get("PermissionsRead")):
            continue
        field = str(row.get("Field") or "")
        grouped.setdefault((str(parent), sobject), []).append(field)
    findings = []
    for (parent, sobject), fields in sorted(grouped.items()):
        pii = [field for field in fields if _PII.search(field.split(".")[-1])]
        label = permset_label(guests[parent])
        findings.append(
            build_finding(
                registered("GUEST-006"),
                summary=f"Guest permission set {label} can read {len(fields)} field(s) on {sobject}",
                affected=[
                    AffectedItem(
                        type="FieldPermissions",
                        id=f"{parent}:{sobject}",
                        name=sobject,
                        detail=f"{len(fields)} readable",
                    )
                ],
                evidence={"total": len(fields), "fields": sorted(fields), "pii_fields": sorted(pii)},
            )
        )
    return failed(findings)


@rule(
    id="GUEST-007",
    title="Network guest settings are permissive",
    category="Guest Access",
    severity=Severity.MEDIUM,
    requires=("networks",),
    description=(
        "On active networks, self-registration is informational, guest file access or guest Chatter is medium, "
        "and guest API access is high. Only fields present on the record are evaluated."
    ),
    risk=(
        "Self-registration creates users. Guest file, Chatter, and API access widen what an unauthenticated "
        "session can do."
    ),
    remediation=(
        "Open Setup > Digital Experiences > All Sites > Workspaces > Administration > Preferences. "
        "Turn off guest file access, guest Chatter, and guest API access unless the site has reviewed each one."
    ),
    references=_REFERENCE,
    tags=("guest",),
)
def check_network_options(ctx: RuleContext) -> RuleOutcome:
    """A network with none of the known option fields does not invent a value."""
    active = [
        network
        for network in ctx.records("networks")
        if str(network.get("Status") or "").lower() in {"live", "active", "underconstruction"}
    ]
    if not active:
        return done()
    if not any(any(field in network for field in _OPTION_FIELDS) for network in active):
        return skip("network option fields were not collected")
    findings = []
    for network in active:
        name = str(network.get("Name") or network.get("Id") or "network")
        item_id = str(network.get("Id") or name)
        if "OptionsSelfRegistrationEnabled" in network and as_true(network.get("OptionsSelfRegistrationEnabled")):
            findings.append(_network_finding(item_id, name, "self-registration enabled", Severity.INFO))
        file_or_chatter = []
        if "OptionsGuestFileAccessEnabled" in network and as_true(network.get("OptionsGuestFileAccessEnabled")):
            file_or_chatter.append("guest file access")
        if "OptionsGuestChatterEnabled" in network and as_true(network.get("OptionsGuestChatterEnabled")):
            file_or_chatter.append("guest Chatter")
        if file_or_chatter:
            findings.append(_network_finding(item_id, name, ", ".join(file_or_chatter), Severity.MEDIUM))
        if "OptionsApiAccessEnabled" in network and as_true(network.get("OptionsApiAccessEnabled")):
            findings.append(_network_finding(item_id, name, "guest API access", Severity.HIGH))
    return failed(findings)


@rule(
    id="GUEST-008",
    title="Flows are runnable by a guest profile",
    category="Guest Access",
    severity=Severity.MEDIUM,
    requires=("setup_entity_access", "permission_sets", "users", "permission_set_assignments"),
    description=(
        "SetupEntityAccess rows of type FlowDefinition whose parent is a guest permission set. "
        "A guest profile counts when any active guest user or any active site or network exists. "
        "Any other set counts only when an active guest user holds it."
    ),
    risk="A flow the guest profile can run may update records or call Apex without another check.",
    remediation=(
        "Open the guest profile from Setup > Digital Experiences > All Sites and remove flows from Enabled "
        "Flow Access. Review each flow in Setup > Process Automation > Flows before granting it again."
    ),
    references=_REFERENCE,
    tags=("guest", "flows"),
)
def check_guest_flows(ctx: RuleContext) -> RuleOutcome:
    """Flows are runnable by a guest profile."""
    guests = {permset["Id"]: permset for permset in ctx.guest_permission_sets() if permset.get("Id")}
    findings = []
    for row in ctx.records("setup_entity_access"):
        if row.get("SetupEntityType") != "FlowDefinition" or row.get("ParentId") not in guests:
            continue
        flow_id = str(row.get("SetupEntityId") or row.get("Id") or "flow")
        label = permset_label(guests[row.get("ParentId")])
        findings.append(
            build_finding(
                registered("GUEST-008"),
                summary=f"Guest permission set {label} can run a flow",
                affected=[AffectedItem(type="FlowDefinition", id=flow_id, name=flow_id, detail=label)],
                evidence={"total": 1, "parent_id": row.get("ParentId")},
            )
        )
    return failed(findings)


@rule(
    id="GUEST-009",
    title="Guest profile can open a Visualforce page with an insecure controller",
    category="Guest Access",
    severity=Severity.CRITICAL,
    requires=(
        "setup_entity_access",
        "visualforce_pages",
        "apex_classes",
        "permission_sets",
        "users",
        "permission_set_assignments",
    ),
    description=(
        "Visualforce pages granted to a guest profile. A controller or extension that is without sharing "
        "is critical. An @AuraEnabled or @RemoteAction method without with sharing or inherited sharing is high. "
        "A class that declares either keyword is not a finding. A page with no controller or extension is not "
        "a finding. The platform pages Salesforce adds for login and errors are ignored. A Visualforce controller "
        "does not need Enabled Apex Class Access, so GUEST-005 does not see it. AuraInspector discovers custom "
        "controllers by reading apex://Class/ACTION$method out of the public page in "
        "src/aura_helper.py get_custom_controllers "
        "(https://github.com/google/aura-inspector/blob/main/src/aura_helper.py). "
        "This check uses the page grant and the class body already in the snapshot. It does not request the site."
    ),
    risk=(
        "A guest who can open the page runs its controller without a separate Apex class grant. without sharing "
        "ignores the private guest org-wide default for that request."
    ),
    remediation=(
        "Open the guest profile from Setup > Digital Experiences > All Sites and remove the page from Enabled "
        "Visualforce Page Access, or declare the controller with sharing in Setup > Custom Code > Apex Classes. "
        "Leave the platform login and error pages in place."
    ),
    references=(*_REFERENCE, *_SHARING_KEYWORD),
    tags=("guest", "visualforce", "apex"),
)
def check_guest_pages(ctx: RuleContext) -> RuleOutcome:
    """A platform page name is ignored. A controller whose body was not collected is skipped."""
    guests = {permset["Id"]: permset for permset in ctx.guest_permission_sets() if permset.get("Id")}
    pages = {
        record["Id"]: record
        for record in ctx.records("visualforce_pages")
        if isinstance(record.get("Id"), str) and isinstance(record.get("Markup"), str)
    }
    classes = {
        str(record.get("Name")).lower(): record
        for record in ctx.records("apex_classes")
        if isinstance(record.get("Name"), str) and isinstance(record.get("Body"), str)
    }
    findings = []
    for row in ctx.records("setup_entity_access"):
        if row.get("SetupEntityType") != "ApexPage" or row.get("ParentId") not in guests:
            continue
        page = pages.get(row.get("SetupEntityId"))
        if page is None or str(page.get("Name") or "").lower() in _PLATFORM_PAGES:
            continue
        found = _page_issue(str(page.get("Markup") or ""), classes)
        if found is None:
            continue
        controller, issue = found
        label = permset_label(guests[row.get("ParentId")])
        name = str(page.get("Name") or page["Id"])
        findings.append(
            build_finding(
                registered("GUEST-009"),
                summary=f"Guest permission set {label} can open {name} ({controller}, {issue})",
                severity=Severity.CRITICAL if issue == "critical" else Severity.HIGH,
                affected=[AffectedItem(type="ApexPage", id=str(page["Id"]), name=name, detail=controller)],
                evidence={"total": 1, "controller": controller, "issue": issue, "parent_id": row.get("ParentId")},
            )
        )
    return failed(findings)


def page_controller_names(markup: str) -> list[str]:
    """Controller and extension class names, ignoring an HTML comment."""
    names: list[str] = []
    for kind, value in _PAGE_ATTR.findall(_PAGE_COMMENT.sub(" ", markup)):
        parts = [value.strip()] if kind.lower() == "controller" else [part.strip() for part in value.split(",")]
        names.extend(part for part in parts if part)
    return names


def _page_issue(markup: str, classes: dict[str, dict[str, Any]]) -> tuple[str, str] | None:
    """The first critical controller, or the first high one when none is critical."""
    chosen: tuple[str, str] | None = None
    for name in page_controller_names(markup):
        apex = classes.get(name.lower())
        if apex is None:
            continue
        issue = guest_apex_issue(clean_source(str(apex.get("Body") or "")))
        if issue is None:
            continue
        controller = str(apex.get("Name") or name)
        if issue == "critical":
            return controller, issue
        chosen = chosen or (controller, issue)
    return chosen


def _object_severity(perm: dict[str, Any], sobject: str, sensitive: set[str]) -> Severity | None:
    """Least-privilege read or create is not a critical finding.

    View All and Modify All ignore guest sharing. Edit and delete are outside the
    permissions Salesforce leaves on a guest user. Read or create on a sensitive
    object is a review finding. Read, and create on any other object, is expected.
    """
    if as_true(perm.get("PermissionsViewAllRecords")) or as_true(perm.get("PermissionsModifyAllRecords")):
        return Severity.CRITICAL
    if any(as_true(perm.get(key)) for key in ("PermissionsEdit", "PermissionsDelete")):
        return Severity.HIGH
    if sobject.lower() in sensitive and (
        as_true(perm.get("PermissionsRead")) or as_true(perm.get("PermissionsCreate"))
    ):
        return Severity.MEDIUM
    return None


def _guest_permission(ctx: RuleContext, rule_id: str, permission: str, label: str) -> RuleOutcome:
    findings = []
    for permset in ctx.guest_permission_sets():
        if permission not in permset or not as_true(permset.get(permission)) or not isinstance(permset.get("Id"), str):
            continue
        name = permset_label(permset)
        findings.append(
            build_finding(
                registered(rule_id),
                summary=f"Guest permission set {name} has {label}",
                affected=[AffectedItem(type="PermissionSet", id=permset["Id"], name=name, detail=permission)],
                evidence={"total": 1},
            )
        )
    return failed(findings)


def _network_finding(item_id: str, name: str, detail: str, severity: Severity) -> Any:
    return build_finding(
        registered("GUEST-007"),
        summary=f"Network {name}: {detail}",
        severity=severity,
        affected=[AffectedItem(type="Network", id=f"{item_id}:{detail}", name=name, detail=detail)],
        evidence={"total": 1, "detail": detail},
    )
