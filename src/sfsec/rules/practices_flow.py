"""Flow, workflow, and Process Builder checks."""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from sfsec.analyzers.flow_graph import RECORD_TRIGGERS
from sfsec.coerce import as_int, as_true
from sfsec.engine.models import AffectedItem, Finding, Severity
from sfsec.engine.rule import RuleContext, RuleOutcome, build_finding, registered, rule
from sfsec.rules.practices_common import (
    FLOW_CONSIDER,
    FLOW_META,
    FLOW_SCANNER,
    FLOW_TOOLING,
    FLOW_TYPE,
    MIGRATE,
    MODULE,
    ORDER,
    RETIREMENT,
    WORKFLOW_EOS,
    WORKFLOW_NEW,
    cost_record,
    data_rows,
    number,
)
from sfsec.rules.support import failed

_NAMESPACE = re.compile(r"^[A-Za-z][A-Za-z0-9]*__")
_INSTALLED = frozenset({"installed", "installedmanaged"})
_OBSOLETE = frozenset({"obsolete", "draft", "invaliddraft"})


@rule(
    id="BPF-001",
    title="Active workflow rule",
    category="Automation",
    severity=Severity.HIGH,
    requires=("workflow_rules",),
    module=MODULE,
    description=(
        "A workflow rule whose active flag is true. Workflow Rules have had no support and no bug fixes since "
        "31 December 2025. They still run."
    ),
    risk="An unsupported automation keeps running after the platform stops fixing it, and new work should be a flow.",
    remediation=(
        "Open Setup > Process Automation > Migrate to Flow. Migrate the rule, test it in a sandbox, then open "
        "Setup > Process Automation > Workflow Rules and deactivate the original."
    ),
    references=(WORKFLOW_EOS, WORKFLOW_NEW, MIGRATE),
    tags=("flow", "workflow"),
)
def check_workflow_rules(ctx: RuleContext) -> RuleOutcome:
    """Each active workflow rule is one finding. Managed names are skipped."""
    rows = ctx.records("workflow_rules")
    cost = cost_record(rows)
    findings: list[Finding] = []
    for row in data_rows(rows):
        name = row.get("fullName")
        if not as_true(row.get("active")) or not isinstance(name, str) or _managed(row):
            continue
        findings.append(
            _item(
                "BPF-001",
                f"Workflow rule {name} is still active",
                "WorkflowRule",
                name,
                name=name,
                evidence=cost,
            )
        )
    return failed(findings)


@rule(
    id="BPF-002",
    title="Active Process Builder process",
    category="Automation",
    severity=Severity.HIGH,
    requires=("flows",),
    module=MODULE,
    description=(
        "An active Flow whose ProcessType is Workflow (a record-change process) or InvocableProcess. Managed "
        "installed flows are skipped. Process Builder support ended on 31 December 2025."
    ),
    risk="Process Builder still runs, in an order that is not guaranteed, without support or bug fixes.",
    remediation=(
        "Open Setup > Process Automation > Migrate to Flow. Migrate the process, then open Setup > Process "
        "Automation > Process Builder and deactivate it."
    ),
    references=(WORKFLOW_EOS, FLOW_META, FLOW_TOOLING, MIGRATE),
    tags=("flow",),
)
def check_process_builder(ctx: RuleContext) -> RuleOutcome:
    """ProcessType Workflow or InvocableProcess, Status Active."""
    findings: list[Finding] = []
    for row in data_rows(ctx.records("flows")):
        process = str(row.get("ProcessType") or "")
        if process not in {"Workflow", "InvocableProcess"} or not _active(row) or _managed(row):
            continue
        name = _flow_name(row)
        findings.append(
            _item(
                "BPF-002",
                f"Process Builder process {name} is still active",
                "Flow",
                _flow_id(row),
                name=name,
                evidence={"process_type": process},
            )
        )
    return failed(findings)


@rule(
    id="BPF-003",
    title="Record-triggered flows have no run order",
    category="Automation",
    severity=Severity.MEDIUM,
    requires=("flows", "flow_metadata"),
    module=MODULE,
    description=(
        "Two or more active record-triggered flows on one object with a missing or duplicate trigger order. "
        "Tooling TriggerType is used when that field was collected. Otherwise the metadata start element is used."
    ),
    risk=(
        "Save order after the trigger is not guaranteed for automations that are not given a trigger order. "
        "Trigger order is how Salesforce says to make that order explicit."
    ),
    remediation=(
        "Open Setup > Process Automation > Flows, open each record-triggered flow on the object, and set Trigger "
        "Order so the numbers are unique and start at 1."
    ),
    references=(ORDER, MIGRATE, FLOW_META),
    tags=("flow",),
)
def check_trigger_order(ctx: RuleContext) -> RuleOutcome:
    """Prefer tooling rows when any of them carries TriggerType."""
    findings: list[Finding] = []
    for obj, rows in sorted(_record_flows(ctx).items()):
        if len(rows) < 2:
            continue
        orders = [_order(row) for row in rows]
        present = [order for order in orders if order is not None]
        missing = any(order is None for order in orders)
        duplicate = len(set(present)) < len(present)
        if not missing and not duplicate:
            continue
        findings.append(
            _item(
                "BPF-003",
                f"{obj} has {len(rows)} record-triggered flows without a unique trigger order",
                "Flow",
                obj,
                name=obj,
                evidence={"orders": orders},
                affected=[
                    AffectedItem(type="Flow", id=_flow_id(row), name=_flow_name(row), detail=obj) for row in rows
                ],
            )
        )
    return failed(findings)


@rule(
    id="BPF-004",
    title="Flow DML or query inside a loop",
    category="Automation",
    severity=Severity.HIGH,
    requires=("flow_metadata",),
    module=MODULE,
    description=(
        "A Create, Update, Delete, or Get Records element reachable from a loop's next-value path before the path "
        "returns to the loop. The path after the loop is not inside it. At most 25 flows are read."
    ),
    risk="Each iteration spends a SOQL or DML statement. A loop over more than 100 or 150 rows fails the transaction.",
    remediation=(
        "Open Setup > Process Automation > Flows. Move the Get or DML element out of the loop and act on a "
        "collection after the loop ends."
    ),
    references=(FLOW_CONSIDER, FLOW_TYPE, FLOW_META, FLOW_SCANNER),
    tags=("flow", "bulk"),
)
def check_flow_loops(ctx: RuleContext) -> RuleOutcome:
    """Use the projection the collector stored. The raw graph is not in the snapshot."""
    return _projected(ctx, "BPF-004", "loops_with_dml", "has a data element inside a loop")


@rule(
    id="BPF-005",
    title="Flow data element has no fault path",
    category="Automation",
    severity=Severity.MEDIUM,
    requires=("flow_metadata",),
    module=MODULE,
    description=(
        "On a flow that is not a before-save record-triggered flow, a create, update, delete, lookup, or action "
        "call with no fault connector. Before-save flows are not judged. Subflows are not judged, because the "
        "metadata type does not list a fault connector on FlowSubflow."
    ),
    risk="A data element that fails with no fault path ends the interview and rolls the transaction back.",
    remediation=(
        "Open Setup > Process Automation > Flows. On each Create, Update, Delete, Get, and Action element, add a "
        "fault connector that tells the user or writes the error."
    ),
    references=(FLOW_CONSIDER, FLOW_META, FLOW_SCANNER),
    tags=("flow",),
)
def check_flow_faults(ctx: RuleContext) -> RuleOutcome:
    """Before-save flows are already filtered by the projection."""
    return _projected(ctx, "BPF-005", "missing_faults", "has a data element with no fault path")


@rule(
    id="BPF-006",
    title="Flow on an old API version",
    category="Automation",
    severity=Severity.LOW,
    requires=("flows", "flow_metadata"),
    module=MODULE,
    description=(
        "A flow whose API version is 0, or greater than 0 and below 45. Version 0 is the placeholder Salesforce "
        "stores for flows created before API 50 until they are resaved. Component versions are not retired when "
        "platform API versions are."
    ),
    risk="An old or unknown flow version is harder to edit and misses current element behaviour.",
    remediation=(
        "Open Setup > Process Automation > Flows, open the flow, and save it so it picks up a current API version."
    ),
    references=(FLOW_META, RETIREMENT),
    tags=("flow", "api"),
)
def check_flow_api(ctx: RuleContext) -> RuleOutcome:
    """Version 0 and versions under old_api_version are low."""
    ceiling = ctx.config.thresholds.old_api_version
    seen: set[str] = set()
    findings: list[Finding] = []
    sources = [*data_rows(ctx.records("flows")), *data_rows(ctx.records("flow_metadata"))]
    for row in sources:
        if _managed(row):
            continue
        raw = row.get("ApiVersion")
        if raw is None:
            raw = row.get("apiVersion")
        version = number(raw)
        if version is None or (version != 0 and version >= ceiling):
            continue
        identity = _flow_id(row)
        if identity in seen:
            continue
        seen.add(identity)
        findings.append(
            _item(
                "BPF-006",
                f"{_flow_name(row)} is on API version {version:g}",
                "Flow",
                identity,
                name=_flow_name(row),
                evidence={"api_version": version},
                severity=Severity.LOW,
            )
        )
    return failed(findings)


@rule(
    id="BPF-007",
    title="Many inactive flow versions",
    category="Automation",
    severity=Severity.LOW,
    requires=("flows",),
    module=MODULE,
    description=(
        "More than obsolete_flow_versions (default 10) non-active versions of one flow definition. Counted "
        "statuses are Obsolete, Draft, and InvalidDraft. Versions are grouped by DefinitionId, or by label when "
        "that id was not collected."
    ),
    risk="A long list of inactive versions hides the active one and makes a rollback hard to choose.",
    remediation=(
        "Open Setup > Process Automation > Flows. Delete obsolete versions of the flow until fewer than the "
        "threshold remain."
    ),
    references=(FLOW_META,),
    tags=("flow",),
)
def check_obsolete_versions(ctx: RuleContext) -> RuleOutcome:
    """Only one version of a flow is active. The rest are clutter past the threshold."""
    limit = ctx.config.thresholds.obsolete_flow_versions
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in data_rows(ctx.records("flows")):
        if _managed(row) or not _obsolete(row):
            continue
        key = row.get("DefinitionId")
        if not isinstance(key, str) or not key:
            key = _flow_name(row)
        groups[key].append(row)
    findings: list[Finding] = []
    for key in sorted(groups):
        rows = groups[key]
        if len(rows) <= limit:
            continue
        findings.append(
            _item(
                "BPF-007",
                f"{_flow_name(rows[0])} has {len(rows)} inactive versions",
                "Flow",
                key,
                name=_flow_name(rows[0]),
                evidence={"versions": len(rows), "limit": limit},
                severity=Severity.LOW,
            )
        )
    return failed(findings)


@rule(
    id="BPF-008",
    title="Object mixes triggers, flows, and workflow",
    category="Automation",
    severity=Severity.MEDIUM,
    requires=("apex_triggers", "flows", "flow_metadata", "workflow_rules"),
    module=MODULE,
    description=(
        "An object that has an active trigger, an active record-triggered flow, and an active workflow rule is "
        "medium. Any two of those three is low. Save order runs them as separate steps."
    ),
    risk="Three automation tools on one object run in a fixed save order that is easy to break and hard to test.",
    remediation=(
        "Open Setup > Process Automation > Flows. Pick one tool for the object. Migrate workflow to flow, and "
        "keep a single trigger that delegates to a handler."
    ),
    references=(ORDER, MIGRATE),
    tags=("flow", "apex"),
)
def check_mixed_automation(ctx: RuleContext) -> RuleOutcome:
    """Count mechanisms per object. One mechanism is a pass."""
    mechanisms: dict[str, set[str]] = defaultdict(set)
    for row in ctx.records("apex_triggers"):
        if not _active_trigger(row):
            continue
        obj = row.get("TableEnumOrId")
        if isinstance(obj, str) and obj:
            mechanisms[obj].add("trigger")
    for row in _all_record_flows(ctx):
        obj = _object_name(row)
        if obj:
            mechanisms[obj].add("flow")
    for row in data_rows(ctx.records("workflow_rules")):
        if not as_true(row.get("active")) or _managed(row):
            continue
        name = row.get("fullName")
        if isinstance(name, str) and "." in name:
            mechanisms[name.split(".", 1)[0]].add("workflow")
    findings: list[Finding] = []
    for obj in sorted(mechanisms):
        kinds = mechanisms[obj]
        if len(kinds) < 2:
            continue
        severity = Severity.MEDIUM if len(kinds) >= 3 else Severity.LOW
        findings.append(
            _item(
                "BPF-008",
                f"{obj} mixes {', '.join(sorted(kinds))}",
                "CustomObject",
                obj,
                name=obj,
                evidence={"mechanisms": sorted(kinds)},
                severity=severity,
            )
        )
    return failed(findings)


def _projected(ctx: RuleContext, rule_id: str, field: str, summary: str) -> RuleOutcome:
    rows = ctx.records("flow_metadata")
    cost = cost_record(rows)
    findings: list[Finding] = []
    for row in data_rows(rows):
        hits = row.get(field)
        if not isinstance(hits, list) or not hits:
            continue
        name = _flow_name(row)
        findings.append(
            _item(
                rule_id,
                f"{name} {summary}",
                "Flow",
                _flow_id(row),
                name=name,
                evidence={"elements": hits[:20], **cost},
            )
        )
    return failed(findings)


def _record_flows(ctx: RuleContext) -> dict[str, list[dict[str, Any]]]:
    tooling = data_rows(ctx.records("flows"))
    use_tooling = any("TriggerType" in row or "triggerType" in row for row in tooling)
    source = tooling if use_tooling else data_rows(ctx.records("flow_metadata"))
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in source:
        if not _active(row) or _managed(row):
            continue
        trigger = str(row.get("TriggerType") or row.get("triggerType") or "")
        obj = _object_name(row)
        if trigger in RECORD_TRIGGERS and obj:
            groups[obj].append(row)
    return groups


def _all_record_flows(ctx: RuleContext) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for row in [*data_rows(ctx.records("flows")), *data_rows(ctx.records("flow_metadata"))]:
        if not _active(row) or _managed(row):
            continue
        trigger = str(row.get("TriggerType") or row.get("triggerType") or "")
        if trigger in RECORD_TRIGGERS:
            rows.append(row)
    return rows


def _item(
    rule_id: str,
    summary: str,
    type_name: str,
    record_id: str,
    *,
    name: str,
    evidence: dict[str, Any],
    severity: Severity | None = None,
    affected: list[AffectedItem] | None = None,
) -> Finding:
    payload = dict(evidence)
    payload.setdefault("total", 1 if affected is None else len(affected))
    return build_finding(
        registered(rule_id),
        summary=summary,
        severity=severity,
        affected=affected or [AffectedItem(type=type_name, id=record_id, name=name)],
        evidence=payload,
    )


def _active(row: dict[str, Any]) -> bool:
    status = row.get("Status")
    if status is None:
        status = row.get("status")
    if status is None:
        return False
    return str(status).strip().lower() == "active"


def _active_trigger(row: dict[str, Any]) -> bool:
    if "Status" not in row or row.get("Status") is None:
        return isinstance(row.get("TableEnumOrId"), str)
    return str(row.get("Status")).strip().lower() == "active"


def _obsolete(row: dict[str, Any]) -> bool:
    status = str(row.get("Status") or row.get("status") or "").replace(" ", "").lower()
    return status in _OBSOLETE


def _order(row: dict[str, Any]) -> int | None:
    value = row.get("TriggerOrder")
    if value is None:
        value = row.get("triggerOrder")
    parsed = as_int(value)
    if parsed is None or parsed <= 0:
        return None
    return parsed


def _managed(row: dict[str, Any]) -> bool:
    state = str(row.get("ManageableState") or row.get("manageableState") or "").replace(" ", "").lower()
    if state in _INSTALLED:
        return True
    name = str(row.get("fullName") or row.get("FullName") or "")
    return bool(_NAMESPACE.match(name))


def _object_name(row: dict[str, Any]) -> str | None:
    value = row.get("object")
    if isinstance(value, str) and value:
        return value
    nested = row.get("TriggerObjectOrEvent")
    if isinstance(nested, dict):
        name = nested.get("QualifiedApiName")
        if isinstance(name, str) and name:
            return name
    return None


def _flow_name(row: dict[str, Any]) -> str:
    for key in ("MasterLabel", "label", "fullName", "Name"):
        value = row.get(key)
        if isinstance(value, str) and value:
            return value
    return _flow_id(row)


def _flow_id(row: dict[str, Any]) -> str:
    for key in ("Id", "fullName", "MasterLabel", "label"):
        value = row.get(key)
        if isinstance(value, str) and value:
            return value
    return "flow"
