"""Fixed reports for golden files and renderer tests. No wall clock."""

from __future__ import annotations

from sfsec.engine.models import (
    AffectedItem,
    Diff,
    DiffItem,
    Finding,
    ModuleScore,
    Report,
    ReportMeta,
    RuleResult,
    Score,
    Severity,
    Status,
)


def _finding(**overrides: object) -> Finding:
    base: dict[str, object] = {
        "rule_id": "CODE-001",
        "title": "Apex sharing keywords on entry points",
        "severity": Severity.HIGH,
        "category": "Custom Code",
        "status": Status.FAIL,
        "summary": "Leak: without sharing class exposes an entry point",
        "description": "Classes declared without sharing that also expose an entry point run in system mode.",
        "risk": "Callers inherit the class sharing mode.",
        "remediation": "Setup > Custom Code > Apex Classes. Declare the class with sharing.",
        "references": [
            "https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/apex_classes_keywords_sharing.htm"
        ],
        "affected": [
            AffectedItem(type="ApexClass", id="01pLEAK00000001", name="Leak", detail="line 1"),
        ],
        "evidence": {"kind": "without_entry", "line": 1, "snippet": "public without sharing class Leak {", "total": 1},
        "fingerprint": "2222222222222222",
    }
    base.update(overrides)
    return Finding(**base)  # type: ignore[arg-type]


def sample_report() -> Report:
    """One report that exercises every section the writers render."""
    critical = _finding(
        rule_id="PRIV-001",
        title="Too many | admins",
        severity=Severity.CRITICAL,
        category="Privileged Access",
        summary="first line\nsecond line",
        description="More active users hold Modify All Data than the threshold.",
        risk="A stolen admin session can change the whole org.",
        remediation="Setup > Users > Permission Sets. Remove Modify All Data.",
        references=["https://help.salesforce.com/s/articleView?id=sf.users_profiles_about.htm&type=5"],
        affected=[
            AffectedItem(type="User", id="005USER00000001", name="ada", detail="Modify All Data"),
            AffectedItem(type="User", id="005USER00000002", name="bea", detail=None),
        ],
        evidence={"total": 2, "threshold": 3},
        fingerprint="1111111111111111",
    )
    code = _finding()
    medium = _finding(
        rule_id="NET-003",
        title="Remote site allows cleartext",
        severity=Severity.MEDIUM,
        category="Network",
        summary="Unsafe calls http://plain.example.test",
        description="An active remote site uses http.",
        risk="Traffic can be read on the network.",
        remediation="Setup > Security > Remote Site Settings. Use https.",
        references=[],
        affected=[
            AffectedItem(
                type="RemoteSite",
                id="0rpUNSAFE000001",
                name="Unsafe",
                detail="http://plain.example.test",
            ),
            AffectedItem(type="RemoteSite", id="0rpHTTP00000001", name=None, detail=None),
        ],
        evidence={"total": 2},
        fingerprint="3333333333333333",
    )
    low = _finding(
        rule_id="PWD-009",
        title="Password hint is weak",
        severity=Severity.LOW,
        category="Password Policy",
        summary="The history length is short.",
        description="Users can reuse a recent password.",
        risk="",
        remediation="",
        references=[],
        affected=[],
        evidence={"total": 0},
        fingerprint="4444444444444444",
    )
    info = _finding(
        rule_id="ZZZ-001",
        title="Inventory of connected apps",
        severity=Severity.INFO,
        category="Integrations",
        summary="One connected app is installed.",
        description="Informational inventory.",
        risk="None beyond visibility.",
        remediation="Review Setup > Apps > Connected Apps.",
        references=[
            "Salesforce Security Guide",
            "https://help.salesforce.com/s/articleView?id=sf.connected_app_overview.htm&type=5",
        ],
        affected=[AffectedItem(type="ConnectedApp", id="0H4000000000001", name="Loose App", detail=None)],
        evidence={"total": 1},
        fingerprint="5555555555555555",
    )
    suppressed = _finding(
        rule_id="USER-001",
        title="Inactive user still enabled",
        severity=Severity.HIGH,
        category="User Hygiene",
        summary="ada has not logged in.",
        description="The account is still active.",
        risk="An old account can be reused.",
        remediation="Setup > Users. Deactivate the user.",
        references=["https://help.salesforce.com/s/articleView?id=sf.users_deactivate.htm&type=5"],
        affected=[AffectedItem(type="User", id="005USER00000001", name="ada", detail="last login missing")],
        evidence={"total": 1},
        fingerprint="6666666666666666",
        suppressed=True,
        suppression_reason="break-glass admin, reviewed quarterly",
    )
    security = Score(
        overall=49,
        grade="F",
        by_category={"Custom Code": 80, "Privileged Access": 40},
        coverage=0.5,
    )
    health = Score(overall=72, grade="C", by_category={"Apex Quality": 70}, coverage=0.8)
    counts = {
        "findings": {"critical": 1, "high": 1, "medium": 1, "low": 1, "info": 1},
        "rules": {"FAIL": 6, "PASS": 0, "NOT_EVALUATED": 1, "ERROR": 1},
        "suppressed": 1,
    }
    return Report(
        meta=ReportMeta(
            tool_version="0.1.0",
            generated_at="2026-11-28T12:00:00Z",
            collected_at="2026-11-28T10:00:00Z",
            api_version="62.0",
            org_id="00DFAKEORG001",
            org_name="Example Org",
            org_edition="Developer Edition",
            org_is_sandbox=True,
            scanning_user="ada@example.test",
            scanning_profile="System | Administrator",
        ),
        score=security,
        summary=counts,
        modules={
            "security": ModuleScore(label="Security", score=security, summary=counts),
            "practices": ModuleScore(
                label="Platform Health",
                score=health,
                summary={"findings": {"high": 1}, "rules": {"FAIL": 1, "PASS": 4}, "suppressed": 0},
            ),
        },
        results=[
            RuleResult(rule_id="PRIV-001", status=Status.FAIL, findings=[critical]),
            RuleResult(rule_id="CODE-001", status=Status.FAIL, findings=[code]),
            RuleResult(rule_id="NET-003", status=Status.FAIL, findings=[medium]),
            RuleResult(rule_id="PWD-009", status=Status.FAIL, findings=[low]),
            RuleResult(rule_id="ZZZ-001", status=Status.FAIL, findings=[info]),
            RuleResult(rule_id="USER-001", status=Status.FAIL, findings=[suppressed]),
            RuleResult(rule_id="HC-001", status=Status.NOT_EVALUATED, reason="dataset missing from snapshot"),
            RuleResult(rule_id="CODE-099", status=Status.ERROR, reason="ValueError: boom"),
        ],
        warnings=["coverage 50% is below 70%\nstill partial"],
        diff=Diff(
            new=[
                DiffItem(
                    fingerprint="1111111111111111",
                    rule_id="PRIV-001",
                    title="Too many | admins",
                    severity=Severity.CRITICAL,
                )
            ],
            resolved=[
                DiffItem(
                    fingerprint="0000000000000000",
                    rule_id="SESS-001",
                    title="Session timeout was long",
                    severity=Severity.MEDIUM,
                )
            ],
            unchanged_count=2,
        ),
    )


def empty_report(*, sandbox: bool | None) -> Report:
    """A report with no findings, used for the empty and sandbox branches."""
    return Report(
        meta=ReportMeta(
            tool_version="0.1.0",
            generated_at="2026-11-28T12:00:00Z",
            collected_at=None,
            api_version=None,
            org_id=None,
            org_name=None,
            org_edition=None,
            org_is_sandbox=sandbox,
            scanning_user=None,
            scanning_profile=None,
        ),
        score=Score(overall=100, grade="A", by_category={}, coverage=1.0),
        summary={
            "findings": {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0},
            "rules": {},
            "suppressed": 0,
        },
        results=[RuleResult(rule_id="HC-001", status=Status.PASS)],
        warnings=[],
        diff=None,
    )
