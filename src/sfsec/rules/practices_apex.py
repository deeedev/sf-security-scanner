"""Apex quality checks. Pattern rules run on cleaned source and keep original offsets."""

from __future__ import annotations

from typing import Any

from sfsec.analyzers.apex import is_test_class
from sfsec.analyzers.apex_practices import (
    debug_calls,
    dml_in_loops,
    empty_catches,
    future_calls_in_loops,
    methods_without_assert,
    see_all_data_true,
    soql_in_loops,
    trigger_index_zero,
    trigger_inline_logic,
)
from sfsec.analyzers.source_cleaner import clean_source
from sfsec.coerce import as_int
from sfsec.engine.models import AffectedItem, Finding, Severity
from sfsec.engine.rule import RuleContext, RuleOutcome, build_finding, registered, rule
from sfsec.rules.practices_common import (
    APEX_CHARS,
    API_EOL,
    ASYNC,
    CLASS_CHARS,
    CLASS_COVERAGE,
    CODE_ANALYZER,
    GOV,
    LIMITS_TIPS,
    MODULE,
    ORG_APEX_CHARS,
    ORG_COVERAGE,
    PMD,
    RETIREMENT,
    SEEALL,
    SFGE,
    TESTING,
    TRIGGERS,
    number,
)
from sfsec.rules.support import code_finding, done, failed, skip, source_units

_APEX = ("apex_classes", "apex_triggers")


@rule(
    id="BPA-001",
    title="SOQL inside a loop",
    category="Apex Quality",
    severity=Severity.HIGH,
    requires=_APEX,
    module=MODULE,
    description=(
        "SOQL, SOSL, Database.query, Database.countQuery, Database.getQueryLocator, or Search.query inside a "
        "loop body or a loop condition. A SOQL for-loop header is the bulk pattern and is not a finding. "
        "Test classes are excluded."
    ),
    risk=(
        "A query per row consumes the 100 synchronous SOQL limit (200 in async) and fails the transaction once "
        "the org has more than a handful of records."
    ),
    remediation=(
        "Open Setup > Custom Code > Apex Classes. Collect the ids, query once with IN :ids, and loop over the "
        "map. A SOQL for-loop (for (List<SObject> batch : [SELECT ...])) is the bulk form."
    ),
    references=(TRIGGERS, LIMITS_TIPS, GOV, CODE_ANALYZER),
    tags=("apex", "bulk"),
)
def check_soql_in_loops(ctx: RuleContext) -> RuleOutcome:
    """Flag a query in a loop body or condition. A SOQL for-loop header is excluded."""
    return _patterns(
        ctx, "BPA-001", soql_in_loops, "SOQL inside a loop", "soql_in_loop", severity=Severity.HIGH, tests=False
    )


@rule(
    id="BPA-002",
    title="DML inside a loop",
    category="Apex Quality",
    severity=Severity.HIGH,
    requires=_APEX,
    module=MODULE,
    description=(
        "insert, update, upsert, delete, undelete, merge, Database.insert/update/upsert/delete/undelete/merge/"
        "convertLead, or EventBus.publish inside a loop body. FOR UPDATE on a query is not DML. "
        "Test classes are excluded."
    ),
    risk="One DML statement per row hits the 150 DML limit and holds locks longer than a single list DML.",
    remediation=(
        "Open Setup > Custom Code > Apex Classes. Add records to a list inside the loop and run one DML "
        "statement after the loop."
    ),
    references=(TRIGGERS, LIMITS_TIPS, GOV, SFGE),
    tags=("apex", "bulk"),
)
def check_dml_in_loops(ctx: RuleContext) -> RuleOutcome:
    """Flag DML statements inside loop bodies."""
    return _patterns(
        ctx, "BPA-002", dml_in_loops, "DML inside a loop", "dml_in_loop", severity=Severity.HIGH, tests=False
    )


@rule(
    id="BPA-003",
    title="More than one trigger on an object",
    category="Apex Quality",
    severity=Severity.MEDIUM,
    requires=("apex_triggers",),
    module=MODULE,
    description=(
        "More than one active trigger on the same object. A trigger with no Status is counted. Inactive triggers "
        "are not."
    ),
    risk=(
        "Salesforce does not guarantee the order of triggers on one object, so two triggers can overwrite each "
        "other or run validation in an order nobody can read."
    ),
    remediation=(
        "Open Setup > Custom Code > Apex Triggers. Keep one trigger per object and move the work into a handler "
        "class the trigger calls."
    ),
    references=(TRIGGERS,),
    tags=("apex", "triggers"),
)
def check_trigger_count(ctx: RuleContext) -> RuleOutcome:
    """Group active triggers by TableEnumOrId."""
    groups: dict[str, list[dict[str, Any]]] = {}
    for record in ctx.records("apex_triggers"):
        if not _active_trigger(record):
            continue
        obj = record.get("TableEnumOrId")
        record_id = record.get("Id")
        if not isinstance(obj, str) or not obj or not isinstance(record_id, str):
            continue
        groups.setdefault(obj, []).append(record)
    findings: list[Finding] = []
    for obj in sorted(groups):
        rows = groups[obj]
        if len(rows) < 2:
            continue
        findings.append(
            build_finding(
                registered("BPA-003"),
                summary=f"{obj} has {len(rows)} active triggers",
                affected=[
                    AffectedItem(type="ApexTrigger", id=str(row["Id"]), name=_name(row), detail=obj) for row in rows
                ],
                evidence={"total": len(rows), "object": obj},
            )
        )
    return failed(findings)


@rule(
    id="BPA-004",
    title="Business logic inside a trigger",
    category="Apex Quality",
    severity=Severity.MEDIUM,
    requires=("apex_triggers",),
    module=MODULE,
    description=(
        "A trigger body that contains SOQL, DML, a loop, an assignment, Trigger.new[0] or Trigger.old[0], or an "
        "if whose condition is not only Trigger.is* checks. A body that only calls a handler, including "
        "if (Trigger.isBefore && Trigger.isInsert), passes. An empty body passes."
    ),
    risk="Logic in the trigger is hard to test and hard to order once a second trigger appears on the object.",
    remediation=(
        "Open Setup > Custom Code > Apex Triggers. Leave the trigger as a one-line call to a handler class and "
        "put the SOQL, DML, and branching in that class."
    ),
    references=(TRIGGERS,),
    tags=("apex", "triggers"),
)
def check_trigger_logic(ctx: RuleContext) -> RuleOutcome:
    """Delegate-only triggers pass. Anything else in the body fails."""
    findings: list[Finding] = []
    for unit in source_units(ctx, ("apex_triggers",)):
        index = trigger_inline_logic(clean_source(unit["text"], language="apex"))
        if index is None:
            continue
        findings.append(
            code_finding(
                "BPA-004",
                summary=f"{unit['name']}: business logic in the trigger body",
                type_name=unit["type"],
                record_id=unit["id"],
                name=unit["name"],
                source=unit["text"],
                start=index,
                severity=Severity.MEDIUM,
                kind="trigger_logic",
            )
        )
    return failed(findings)


@rule(
    id="BPA-005",
    title="Single-record trigger access",
    category="Apex Quality",
    severity=Severity.MEDIUM,
    requires=_APEX,
    module=MODULE,
    description=(
        "Trigger.new[0] or Trigger.old[0] outside a test class. A Trigger.new.size() == 1 guard does not "
        "suppress the finding, because the other rows are still ignored. Test classes are excluded."
    ),
    risk="A bulk save of more than one row skips every record except the first, so most of the save is unchecked.",
    remediation=(
        "Open Setup > Custom Code > Apex Classes. Loop Trigger.new or Trigger.old, or pass the whole list to a "
        "handler. Do not index the list at 0."
    ),
    references=(TRIGGERS,),
    tags=("apex", "bulk"),
)
def check_trigger_index(ctx: RuleContext) -> RuleOutcome:
    """Flag Trigger.new[0] and Trigger.old[0]. Test classes are not scanned."""
    return _patterns(
        ctx,
        "BPA-005",
        trigger_index_zero,
        "single-record Trigger.new or Trigger.old",
        "trigger_index",
        severity=Severity.MEDIUM,
        tests=False,
    )


@rule(
    id="BPA-006",
    title="Empty catch block",
    category="Apex Quality",
    severity=Severity.MEDIUM,
    requires=_APEX,
    module=MODULE,
    description=(
        "A catch block with no tokens left after comments and string contents are blanked. A comment-only catch "
        "is empty. A catch that rethrows is not empty. Test classes are included."
    ),
    risk="A swallowed exception lets the transaction continue with missing work and no log of the failure.",
    remediation=(
        "Open Setup > Custom Code > Apex Classes. Handle the exception: rethrow, add an error to the record, or "
        "write a durable log. Do not leave the catch body empty."
    ),
    references=(TESTING, PMD),
    tags=("apex",),
)
def check_empty_catch(ctx: RuleContext) -> RuleOutcome:
    """Flag catch bodies that contain no code."""
    return _patterns(
        ctx, "BPA-006", empty_catches, "empty catch block", "empty_catch", severity=Severity.MEDIUM, tests=True
    )


@rule(
    id="BPA-007",
    title="@future called inside a loop",
    category="Apex Quality",
    severity=Severity.HIGH,
    requires=("apex_classes",),
    module=MODULE,
    description=(
        "A method annotated @future in the same class is called from inside a loop. Calls in other classes are "
        "not resolved. Test classes are excluded."
    ),
    risk=(
        "A future call per row hits the 50-future limit, and future methods cannot be called from batch or from "
        "another future. Queueable is the replacement."
    ),
    remediation=(
        "Open Setup > Custom Code > Apex Classes. Pass the whole id list into one Queueable job instead of calling "
        "@future inside the loop."
    ),
    references=(GOV, ASYNC),
    tags=("apex", "async"),
)
def check_future_in_loop(ctx: RuleContext) -> RuleOutcome:
    """Match @future method names only inside the class that declares them."""
    return _patterns(
        ctx,
        "BPA-007",
        future_calls_in_loops,
        "@future called inside a loop",
        "future_in_loop",
        severity=Severity.HIGH,
        tests=False,
        datasets=("apex_classes",),
    )


@rule(
    id="BPA-008",
    title="Apex on an old API version",
    category="Apex Quality",
    severity=Severity.MEDIUM,
    requires=_APEX,
    module=MODULE,
    description=(
        "A class or trigger whose ApiVersion is 30 or lower (medium) or below 45 (low). This is a maintainability "
        "finding. Retiring platform API versions does not retire the version stored on a class or trigger."
    ),
    risk="Old component versions miss language and security fixes and are harder to change safely.",
    remediation=(
        "Open Setup > Custom Code > Apex Classes, edit the class, and save it on a current API version after "
        "running its tests."
    ),
    references=(API_EOL, RETIREMENT),
    tags=("apex", "api"),
)
def check_old_api(ctx: RuleContext) -> RuleOutcome:
    """Version 30 and below is medium. Below the configured old_api_version (45) is low."""
    ceiling = ctx.config.thresholds.old_api_version
    findings: list[Finding] = []
    for dataset, type_name in (("apex_classes", "ApexClass"), ("apex_triggers", "ApexTrigger")):
        for record in ctx.records(dataset):
            version = number(record.get("ApiVersion"))
            record_id = record.get("Id")
            if version is None or not isinstance(record_id, str):
                continue
            if version <= 30:
                severity = Severity.MEDIUM
            elif version < ceiling:
                severity = Severity.LOW
            else:
                continue
            findings.append(
                build_finding(
                    registered("BPA-008"),
                    summary=f"{_name(record)} is on API version {version:g}",
                    severity=severity,
                    affected=[AffectedItem(type=type_name, id=record_id, name=_name(record), detail=f"{version:g}")],
                    evidence={"total": 1, "api_version": version},
                )
            )
    return failed(findings)


@rule(
    id="BPA-009",
    title="Class or trigger near the character limit",
    category="Apex Quality",
    severity=Severity.HIGH,
    requires=_APEX,
    module=MODULE,
    description=(
        "LengthWithoutComments, or the body length when that field is absent, at or above 800,000 characters "
        "(medium) or 950,000 (high). The platform limit is 1,000,000 characters."
    ),
    risk="A class that cannot be saved cannot be patched. The limit is the whole body, not one method.",
    remediation=(
        "Open Setup > Custom Code > Apex Classes. Split the class before it reaches 1,000,000 characters. "
        "Setup shows the size on the class."
    ),
    references=(GOV,),
    tags=("apex", "limits"),
)
def check_class_size(ctx: RuleContext) -> RuleOutcome:
    """800,000 is medium and 950,000 is high, under the 1,000,000 character cap."""
    findings: list[Finding] = []
    for dataset, type_name in (("apex_classes", "ApexClass"), ("apex_triggers", "ApexTrigger")):
        for record in ctx.records(dataset):
            length = _length(record)
            record_id = record.get("Id")
            if length is None or not isinstance(record_id, str):
                continue
            if length >= 950_000:
                severity = Severity.HIGH
            elif length >= 800_000:
                severity = Severity.MEDIUM
            else:
                continue
            findings.append(
                build_finding(
                    registered("BPA-009"),
                    summary=f"{_name(record)} is {length} characters (limit {CLASS_CHARS})",
                    severity=severity,
                    affected=[AffectedItem(type=type_name, id=record_id, name=_name(record))],
                    evidence={"total": 1, "characters": length, "limit": CLASS_CHARS},
                )
            )
    return failed(findings)


@rule(
    id="BPA-010",
    title="Test uses SeeAllData=true",
    category="Apex Quality",
    severity=Severity.MEDIUM,
    requires=("apex_classes",),
    module=MODULE,
    description=(
        "@IsTest(SeeAllData=true) on a class or a method. SeeAllData=false passes. A class-level true applies to "
        "methods that do not set the keyword."
    ),
    risk="Tests that read org data fail in other orgs and can pass or fail because of records nobody inserted.",
    remediation=(
        "Open Setup > Custom Code > Apex Classes. Remove SeeAllData=true and create the rows the test needs, "
        "or set SeeAllData=false."
    ),
    references=(SEEALL,),
    tags=("apex", "tests"),
)
def check_see_all_data(ctx: RuleContext) -> RuleOutcome:
    """Flag SeeAllData=true. SeeAllData=false is not a match."""
    return _patterns(
        ctx,
        "BPA-010",
        see_all_data_true,
        "SeeAllData=true",
        "see_all_data",
        severity=Severity.MEDIUM,
        tests=True,
        datasets=("apex_classes",),
    )


@rule(
    id="BPA-011",
    title="Test method has no assertion",
    category="Apex Quality",
    severity=Severity.MEDIUM,
    requires=("apex_classes",),
    module=MODULE,
    description=(
        "A method marked @IsTest or testmethod whose body has no assertion. An assertion is Assert.<method>, "
        "System.assert*, or a call whose name starts with assert. A helper that is not itself a test method "
        "is not flagged."
    ),
    risk="A test without an assertion can pass while the code under test does nothing.",
    remediation=(
        "Open Setup > Custom Code > Apex Classes. Add Assert.areEqual, System.assert, or a helper whose name "
        "starts with assert to every test method."
    ),
    references=(TESTING,),
    tags=("apex", "tests"),
)
def check_assertions(ctx: RuleContext) -> RuleOutcome:
    """Only methods that carry their own test annotation are checked."""
    return _patterns(
        ctx,
        "BPA-011",
        methods_without_assert,
        "test method has no assertion",
        "no_assert",
        severity=Severity.MEDIUM,
        tests=True,
        datasets=("apex_classes",),
    )


@rule(
    id="BPA-012",
    title="Org-wide Apex coverage below 75%",
    category="Apex Quality",
    severity=Severity.HIGH,
    requires=("apex_org_wide_coverage",),
    module=MODULE,
    description=(
        "ApexOrgWideCoverage.PercentCovered is below 75, the coverage required to deploy Apex to production. "
        "No row is not evaluated."
    ),
    risk="A production deploy is rejected until org-wide coverage is at least 75 percent and the tests pass.",
    remediation=(
        "Open Setup > Custom Code > Apex Test Execution. Run the suite and add tests until Apex Classes shows "
        "at least 75 percent org-wide coverage."
    ),
    references=(TESTING, ORG_COVERAGE),
    tags=("apex", "tests"),
)
def check_org_coverage(ctx: RuleContext) -> RuleOutcome:
    """The lowest PercentCovered is the figure that blocks a deploy."""
    rows = ctx.records("apex_org_wide_coverage")
    if not rows:
        return skip("ApexOrgWideCoverage returned no rows")
    percents = [value for value in (number(row.get("PercentCovered")) for row in rows) if value is not None]
    if not percents:
        return skip("PercentCovered was not collected")
    worst = min(percents)
    minimum = ctx.config.thresholds.min_apex_coverage
    if worst >= minimum:
        return done()
    return failed(
        [
            build_finding(
                registered("BPA-012"),
                summary=f"Org-wide Apex coverage is {worst:g}% (minimum {minimum}%)",
                affected=[AffectedItem(type="ApexOrgWideCoverage", id="org", name="org-wide coverage")],
                evidence={"total": 1, "percent": worst, "minimum": minimum},
            )
        ]
    )


@rule(
    id="BPA-013",
    title="Trigger or class coverage is thin",
    category="Apex Quality",
    severity=Severity.HIGH,
    requires=("apex_code_coverage",),
    module=MODULE,
    description=(
        "A trigger with zero covered lines and at least one uncovered line is high, because every trigger needs "
        "some coverage. A class under 75 percent is low. The 75 percent class figure is our default; the deploy "
        "gate is org-wide."
    ),
    risk="An uncovered trigger cannot be deployed, and uncovered classes pull the org toward that gate.",
    remediation=(
        "Open Setup > Custom Code > Apex Test Execution. Add a test that performs the trigger's DML, and cover "
        "the branches of classes that sit under 75 percent."
    ),
    references=(TESTING, CLASS_COVERAGE),
    tags=("apex", "tests"),
)
def check_class_coverage(ctx: RuleContext) -> RuleOutcome:
    """Triggers at zero coverage are high. Other bodies under 75 percent are low."""
    triggers = _ids(ctx, "apex_triggers")
    classes = _ids(ctx, "apex_classes")
    minimum = ctx.config.thresholds.min_apex_coverage
    findings: list[Finding] = []
    for row in ctx.records("apex_code_coverage"):
        record_id = row.get("ApexClassOrTriggerId")
        covered = as_int(row.get("NumLinesCovered"))
        uncovered = as_int(row.get("NumLinesUncovered"))
        if not isinstance(record_id, str) or covered is None or uncovered is None:
            continue
        total = covered + uncovered
        if total <= 0:
            continue
        percent = covered * 100 / total
        is_trigger = record_id in triggers or (record_id not in classes and record_id in triggers)
        if record_id in triggers and covered == 0 and uncovered > 0:
            severity = Severity.HIGH
            summary = f"{_label(record_id, ctx)} has no trigger coverage"
        elif percent < minimum and record_id not in triggers:
            severity = Severity.LOW
            is_trigger = False
            summary = f"{_label(record_id, ctx)} coverage is {percent:.0f}%"
        else:
            continue
        type_name = "ApexTrigger" if is_trigger else "ApexClass"
        findings.append(
            build_finding(
                registered("BPA-013"),
                summary=summary,
                severity=severity,
                affected=[AffectedItem(type=type_name, id=record_id, name=_label(record_id, ctx))],
                evidence={"total": 1, "covered": covered, "uncovered": uncovered, "percent": round(percent, 1)},
            )
        )
    return failed(findings)


@rule(
    id="BPA-014",
    title="Latest Apex test run has failures",
    category="Apex Quality",
    severity=Severity.HIGH,
    requires=("apex_test_results",),
    module=MODULE,
    description=(
        "The latest ApexTestRunResult has MethodsFailed greater than zero, or a method result whose Outcome is "
        "Fail or CompileFail. No retained run is a pass, because Tooling does not keep every historical run."
    ),
    risk="A deploy to production is rejected when tests do not complete successfully.",
    remediation=(
        "Open Setup > Custom Code > Apex Test Execution. Open the latest run, fix the failing methods, and run "
        "the suite again."
    ),
    references=(TESTING,),
    tags=("apex", "tests"),
)
def check_test_failures(ctx: RuleContext) -> RuleOutcome:
    """A missing run is a pass. MethodsFailed or a Fail outcome is a failure."""
    rows = ctx.records("apex_test_results")
    runs = [row for row in rows if row.get("kind") == "run"]
    if not runs:
        return done()
    failed_count = as_int(runs[0].get("MethodsFailed")) or 0
    bad = [
        row
        for row in rows
        if row.get("kind") == "result" and str(row.get("Outcome") or "").lower() in {"fail", "compilefail"}
    ]
    if failed_count <= 0 and not bad:
        return done()
    affected = [
        AffectedItem(
            type="ApexTestResult",
            id=str(row.get("Id") or row.get("MethodName") or "result"),
            name=_text(row.get("MethodName")),
            detail=_text(row.get("Outcome")),
        )
        for row in bad
        if isinstance(row.get("Id"), str) or isinstance(row.get("MethodName"), str)
    ]
    if not affected:
        run_id = runs[0].get("Id")
        affected = [
            AffectedItem(
                type="ApexTestRunResult",
                id=run_id if isinstance(run_id, str) else "latest",
                name="latest test run",
                detail=f"{failed_count} failed",
            )
        ]
    return failed(
        [
            build_finding(
                registered("BPA-014"),
                summary=f"Latest Apex test run failed {failed_count} method(s)",
                affected=affected,
                evidence={"total": max(failed_count, len(bad)), "methods_failed": failed_count},
            )
        ]
    )


@rule(
    id="BPA-015",
    title="Org Apex character usage is high",
    category="Apex Quality",
    severity=Severity.HIGH,
    requires=_APEX,
    module=MODULE,
    description=(
        "The sum of non-test LengthWithoutComments divided by 6,000,000. 80 percent is medium and 90 percent is "
        "high. Test classes are omitted when a body is present. Scratch orgs allow 10 MB, but a sandbox is not "
        "distinguishable from a scratch org, so the denominator stays 6 MB."
    ),
    risk="At the character limit, new Apex cannot be saved until code is deleted or Salesforce raises the limit.",
    remediation=(
        "Open Setup > Custom Code > Apex Classes and read Percent of Apex Used. Delete unused classes before the "
        "org reaches 6,000,000 characters. A limit increase also requires 75 percent coverage."
    ),
    references=(GOV, APEX_CHARS),
    tags=("apex", "limits"),
)
def check_org_characters(ctx: RuleContext) -> RuleOutcome:
    """Sum production class and trigger lengths against the 6 MB org limit."""
    total = 0
    counted = 0
    for dataset in _APEX:
        for record in ctx.records(dataset):
            body = record.get("Body")
            if isinstance(body, str) and body.strip() and is_test_class(body):
                continue
            length = _length(record)
            if length is None:
                continue
            total += length
            counted += 1
    if counted == 0:
        return done()
    percent = total * 100 / ORG_APEX_CHARS
    thresholds = ctx.config.thresholds
    if percent >= thresholds.apex_chars_high_percent:
        severity = Severity.HIGH
    elif percent >= thresholds.apex_chars_warn_percent:
        severity = Severity.MEDIUM
    else:
        return done()
    return failed(
        [
            build_finding(
                registered("BPA-015"),
                summary=f"Apex character usage is {percent:.0f}% of {ORG_APEX_CHARS}",
                severity=severity,
                affected=[AffectedItem(type="ApexClass", id="org", name="Apex character usage")],
                evidence={"total": 1, "characters": total, "limit": ORG_APEX_CHARS, "percent": round(percent, 1)},
            )
        ]
    )


@rule(
    id="BPA-016",
    title="Excessive System.debug in production code",
    category="Apex Quality",
    severity=Severity.LOW,
    requires=("apex_classes",),
    module=MODULE,
    description=(
        "More than max_system_debug (default 10) System.debug calls in one non-test class. Debug statements are "
        "not coverage and they fill production logs."
    ),
    risk="Debug left in production logs customer data and makes a real exception harder to see.",
    remediation=(
        "Open Setup > Custom Code > Apex Classes. Remove System.debug from production classes, or guard it so it "
        "does not run for every transaction."
    ),
    references=(TESTING,),
    tags=("apex",),
)
def check_debug(ctx: RuleContext) -> RuleOutcome:
    """Count System.debug( in each non-test class."""
    limit = ctx.config.thresholds.max_system_debug
    findings: list[Finding] = []
    for unit in _units(ctx, ("apex_classes",), tests=False):
        count = len(debug_calls(clean_source(unit["text"], language="apex")))
        if count <= limit:
            continue
        findings.append(
            code_finding(
                "BPA-016",
                summary=f"{unit['name']} has {count} System.debug calls",
                type_name=unit["type"],
                record_id=unit["id"],
                name=unit["name"],
                source=unit["text"],
                start=debug_calls(clean_source(unit["text"], language="apex"))[0],
                severity=Severity.LOW,
                kind="system_debug",
            )
        )
        findings[-1].evidence["count"] = count
        findings[-1].evidence["limit"] = limit
    return failed(findings)


def _patterns(
    ctx: RuleContext,
    rule_id: str,
    finder: Any,
    summary: str,
    kind: str,
    *,
    severity: Severity,
    tests: bool,
    datasets: tuple[str, ...] = _APEX,
) -> RuleOutcome:
    findings: list[Finding] = []
    for unit in _units(ctx, datasets, tests=tests):
        cleaned = clean_source(unit["text"], language="apex")
        for index in finder(cleaned):
            findings.append(
                code_finding(
                    rule_id,
                    summary=f"{unit['name']}: {summary}",
                    type_name=unit["type"],
                    record_id=unit["id"],
                    name=unit["name"],
                    source=unit["text"],
                    start=index,
                    severity=severity,
                    kind=kind,
                )
            )
    return failed(findings)


def _units(ctx: RuleContext, datasets: tuple[str, ...], *, tests: bool) -> list[dict[str, Any]]:
    units = source_units(ctx, datasets)
    if tests:
        return units
    return [unit for unit in units if unit["type"] != "ApexClass" or not is_test_class(unit["text"])]


def _active_trigger(record: dict[str, Any]) -> bool:
    if "Status" not in record or record.get("Status") is None:
        return True
    return str(record.get("Status")).strip().lower() == "active"


def _length(record: dict[str, Any]) -> int | None:
    length = as_int(record.get("LengthWithoutComments"))
    if length is not None:
        return length
    body = record.get("Body")
    if isinstance(body, str):
        return len(body)
    return None


def _name(record: dict[str, Any]) -> str:
    name = record.get("Name")
    if isinstance(name, str) and name:
        return name
    record_id = record.get("Id")
    return record_id if isinstance(record_id, str) else "Apex"


def _ids(ctx: RuleContext, dataset: str) -> set[str]:
    status, _reason = ctx.dataset_status(dataset)
    if status != "ok":
        return set()
    return {row["Id"] for row in ctx.records(dataset) if isinstance(row.get("Id"), str)}


def _label(record_id: str, ctx: RuleContext) -> str:
    for dataset in _APEX:
        for row in ctx.records(dataset):
            if row.get("Id") == record_id:
                return _name(row)
    return record_id


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None
