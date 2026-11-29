"""Engine: scoring, suppressions, permissions, errors, and determinism."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from sfsec.config import Config, RuleSettings, Suppression, Thresholds
from sfsec.engine.context import RuleContext
from sfsec.engine.models import AffectedItem, Finding, RuleResult, Severity, Status, finding_fingerprint
from sfsec.engine.registry import get_rule, register_rule, rule_ids
from sfsec.engine.rule import Rule
from sfsec.engine.runner import HC_FALLBACK_REASON, analyze
from sfsec.engine.scoring import grade_for, score_report
from sfsec.report.json_report import report_to_json
from sfsec.rules import load_rules
from sfsec.snapshot import DatasetSnapshot, OrgInfo, ScanningUserInfo, Snapshot, SnapshotMeta, SnapshotOptions
from tests.org_factory import COLLECTED_AT, USER_A, build_snapshot

WHEN = datetime(2026, 11, 28, 10, 0, tzinfo=timezone.utc)
GENERATED = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)


def test_grade_boundaries() -> None:
    assert [grade_for(score) for score in (100, 90, 89, 80, 79, 70, 69, 60, 59, 0)] == [
        "A",
        "A",
        "B",
        "B",
        "C",
        "C",
        "D",
        "D",
        "F",
        "F",
    ]


def test_per_rule_cap_limits_three_high_findings() -> None:
    findings = [_finding("PRIV-001", f"005USER0000000{index}", Severity.HIGH) for index in range(1, 4)]
    results = [RuleResult(rule_id="PRIV-001", status=Status.FAIL, findings=findings)]
    score = score_report(results, {"PRIV-001": 8}, {"PRIV-001": "Privileged Access"})
    assert score.by_category["Privileged Access"] == 84
    assert score.overall == 69
    assert score.grade == "D"


def test_overall_is_the_mean_of_evaluated_categories() -> None:
    lows = [_finding("PWD-005", f"005PWD000000{index:02d}", Severity.LOW) for index in range(10)]
    results = [
        RuleResult(rule_id="PWD-005", status=Status.FAIL, findings=lows),
        RuleResult(rule_id="HC-001", status=Status.NOT_EVALUATED, reason="missing"),
    ]
    score = score_report(
        results,
        {"PWD-005": 5, "HC-001": 8},
        {"PWD-005": "Password Policy", "HC-001": "Health Check"},
    )
    assert score.by_category == {"Health Check": 100, "Password Policy": 90}
    assert score.overall == 90
    assert score.grade == "A"


def test_overall_rounds_half_to_even() -> None:
    password = [_finding("PWD-005", f"005PWD0000000{index}", Severity.LOW) for index in range(10)]
    session = [_finding("PWD-006", f"005SESS000000{index}", Severity.LOW) for index in range(9)]
    results = [
        RuleResult(rule_id="PWD-005", status=Status.FAIL, findings=password),
        RuleResult(rule_id="PWD-006", status=Status.FAIL, findings=session),
    ]
    score = score_report(
        results,
        {"PWD-005": 5, "PWD-006": 5},
        {"PWD-005": "Password Policy", "PWD-006": "Session Security"},
    )
    assert score.by_category == {"Password Policy": 90, "Session Security": 91}
    assert score.overall == 90
    assert score.grade == "A"


def test_critical_and_high_caps_do_not_raise_a_lower_score() -> None:
    critical = _finding("AUTH-002", "005USER000000001", Severity.CRITICAL)
    high = _finding("PRIV-001", "005USER000000002", Severity.HIGH)
    results = [
        RuleResult(rule_id="AUTH-002", status=Status.FAIL, findings=[critical]),
        RuleResult(rule_id="PRIV-001", status=Status.FAIL, findings=[high]),
        RuleResult(rule_id="SESS-001", status=Status.PASS),
    ]
    capped = score_report(
        results,
        {"AUTH-002": 15, "PRIV-001": 8, "SESS-001": 3},
        {"AUTH-002": "Authentication", "PRIV-001": "Privileged Access", "SESS-001": "Session Security"},
    )
    assert capped.by_category["Authentication"] == 85
    assert capped.by_category["Privileged Access"] == 92
    assert capped.overall == 49
    assert capped.grade == "F"
    high_only = score_report(
        [results[1], results[2]],
        {"PRIV-001": 8, "SESS-001": 3},
        {"PRIV-001": "Privileged Access", "SESS-001": "Session Security"},
    )
    assert high_only.by_category["Privileged Access"] == 92
    assert high_only.overall == 69
    assert high_only.grade == "D"
    wiped = []
    weights = {}
    categories = {}
    for index in range(7):
        rule_id = f"X-{index}"
        findings = [_finding(rule_id, f"005X{index}{slot}", Severity.HIGH) for slot in range(2)]
        wiped.append(RuleResult(rule_id=rule_id, status=Status.FAIL, findings=findings))
        weights[rule_id] = 8
        categories[rule_id] = "Privileged Access"
    floor = score_report(wiped, weights, categories)
    assert floor.by_category["Privileged Access"] == 0
    assert floor.overall == 0
    assert floor.grade == "F"


def test_suppressed_critical_does_not_cap_or_deduct() -> None:
    critical = _finding("AUTH-002", "005USER000000001", Severity.CRITICAL)
    critical.suppressed = True
    medium = _finding("PRIV-009", "005USER000000002", Severity.MEDIUM)
    results = [
        RuleResult(rule_id="AUTH-002", status=Status.FAIL, findings=[critical]),
        RuleResult(rule_id="PRIV-009", status=Status.FAIL, findings=[medium]),
    ]
    score = score_report(
        results,
        {"AUTH-002": 15, "PRIV-009": 3},
        {"AUTH-002": "Authentication", "PRIV-009": "Privileged Access"},
    )
    assert score.by_category == {"Authentication": 100, "Privileged Access": 97}
    assert score.overall == 98
    assert score.grade == "A"


def test_no_evaluated_category_scores_100() -> None:
    results = [RuleResult(rule_id="HC-001", status=Status.NOT_EVALUATED, reason="missing")]
    score = score_report(results, {"HC-001": 8}, {"HC-001": "Health Check"})
    assert score.overall == 100
    assert score.grade == "A"
    assert score.by_category == {"Health Check": 100}


def test_registry_lists_the_full_catalogue() -> None:
    load_rules()
    counts: dict[str, int] = {}
    for rule_id in rule_ids():
        prefix = rule_id.split("-", 1)[0]
        counts[prefix] = counts.get(prefix, 0) + 1
    assert counts == {
        "HC": 3,
        "PRIV": 11,
        "USER": 7,
        "AUTH": 6,
        "SESS": 11,
        "PWD": 7,
        "NET": 6,
        "SHARE": 4,
        "GUEST": 8,
        "INTEG": 8,
        "CODE": 12,
        "MON": 5,
        "DATA": 3,
        "BPA": 16,
        "BPF": 8,
        "BPL": 9,
        "BPD": 6,
        "BPU": 5,
        "BPX": 4,
        "BPO": 2,
    }
    assert len(rule_ids()) == 141
    with pytest.raises(RuntimeError, match="duplicate rule"):
        register_rule(get_rule("HC-001"))


def test_missing_dataset_is_not_evaluated_and_errors_do_not_stop_the_run() -> None:
    snapshot = build_snapshot("hardened_org")
    snapshot.datasets["health_check"] = DatasetSnapshot(
        status="unavailable",
        reason="not visible",
        source="tooling",
    )

    def boom(_ctx: RuleContext) -> None:
        raise RuntimeError("kaboom")

    broken = Rule(
        id="ZZ-001",
        title="Broken",
        category="Custom",
        severity=Severity.LOW,
        requires=(),
        fallback_for=None,
        references=("https://developer.salesforce.com/",),
        tags=(),
        description="d",
        risk="r",
        remediation="m",
        module="security",
        fn=boom,
    )
    report = analyze(snapshot, rules=[get_rule("HC-001"), broken], now=WHEN, generated_at=GENERATED)
    by_id = {result.rule_id: result for result in report.results}
    assert by_id["HC-001"].status == Status.NOT_EVALUATED
    assert "health_check" in (by_id["HC-001"].reason or "")
    assert by_id["ZZ-001"].status == Status.ERROR
    assert "RuntimeError" in (by_id["ZZ-001"].reason or "")
    assert "kaboom" in (by_id["ZZ-001"].reason or "")


def test_health_check_fallback_is_excluded_from_coverage() -> None:
    snapshot = build_snapshot("hardened_org")
    fallback = Rule(
        id="SESS-001",
        title="Fallback",
        category="Session Security",
        severity=Severity.HIGH,
        requires=("security_settings",),
        fallback_for="HC",
        references=("https://help.salesforce.com/s/articleView?id=sf.admin_sessions.htm&type=5",),
        tags=(),
        description="d",
        risk="r",
        remediation="m",
        module="security",
        fn=lambda _ctx: [],
    )
    report = analyze(snapshot, rules=[fallback], now=WHEN, generated_at=GENERATED)
    assert report.results[0].status == Status.NOT_EVALUATED
    assert report.results[0].reason == HC_FALLBACK_REASON
    assert report.score.coverage == 1.0


def test_permission_set_group_is_included_in_effective_permissions() -> None:
    snapshot = _mini()
    snapshot.datasets["users"] = _ok(
        "rest",
        [
            {
                "Id": USER_A,
                "IsActive": True,
                "UserType": "Standard",
                "ProfileId": "00eSTD000000001",
                "Username": "ada@example.test",
            }
        ],
    )
    snapshot.datasets["permission_sets"] = _ok(
        "rest",
        [
            {
                "Id": "0PSSTD000000001",
                "IsOwnedByProfile": True,
                "ProfileId": "00eSTD000000001",
                "PermissionsModifyAllData": False,
            },
            {
                "Id": "0PSGRP000000001",
                "Type": "Group",
                "PermissionSetGroupId": "0PG000000000001",
                "PermissionsModifyAllData": True,
            },
        ],
    )
    snapshot.datasets["permission_set_assignments"] = _ok(
        "rest",
        [{"AssigneeId": USER_A, "PermissionSetId": "0Pa000000000099", "PermissionSetGroupId": "0PG000000000001"}],
    )
    ctx = RuleContext(snapshot, Config(), WHEN)
    assert "PermissionsModifyAllData" in ctx.effective_permissions(USER_A)
    assert ctx.users_with_permission("PermissionsModifyAllData")[0]["Id"] == USER_A


def test_suppression_expiry_is_inclusive_and_partial() -> None:
    snapshot = build_snapshot("insecure_org")
    active = Config(
        suppressions=[Suppression(rule="PRIV-001", entity=USER_A, reason="break glass", expires=WHEN.date())]
    )
    report = analyze(snapshot, active, now=WHEN, generated_at=GENERATED)
    priv = next(result for result in report.results if result.rule_id == "PRIV-001")
    assert priv.status == Status.FAIL
    ids = [item.id for item in priv.findings[0].affected]
    assert USER_A not in ids
    assert not priv.findings[0].suppressed
    expired = Config(
        suppressions=[
            Suppression(rule="PRIV-001", reason="old", expires=WHEN.date() - timedelta(days=1)),
        ]
    )
    report = analyze(snapshot, expired, now=WHEN, generated_at=GENERATED)
    assert any("expired" in warning for warning in report.warnings)
    priv = next(result for result in report.results if result.rule_id == "PRIV-001")
    assert priv.findings[0].suppressed is False
    whole = Config(suppressions=[Suppression(rule="NET-003", reason="accepted")])
    report = analyze(snapshot, whole, now=WHEN, generated_at=GENERATED)
    net = next(result for result in report.results if result.rule_id == "NET-003")
    assert all(finding.suppressed for finding in net.findings)


def test_same_snapshot_is_byte_identical() -> None:
    snapshot = build_snapshot("hardened_org")
    first = report_to_json(analyze(snapshot, now=WHEN, generated_at=GENERATED))
    second = report_to_json(analyze(snapshot, now=WHEN, generated_at=GENERATED))
    assert first == second
    assert '"duration_ms": 0' in first


def test_disabled_rule_and_unknown_config_warnings() -> None:
    snapshot = build_snapshot("hardened_org")
    config = Config(rules=RuleSettings(disable=["USER-001", "NO-SUCH"], severity_overrides={"NO-SUCH": Severity.LOW}))
    report = analyze(snapshot, config, now=WHEN, generated_at=GENERATED)
    user = next(result for result in report.results if result.rule_id == "USER-001")
    assert user.status == Status.NOT_EVALUATED
    assert user.reason == "disabled by configuration"
    assert any("unknown rule" in warning for warning in report.warnings)


def test_cutoff_login_is_not_stale() -> None:
    snapshot = _mini()
    cutoff = (WHEN - timedelta(days=90)).strftime("%Y-%m-%dT%H:%M:%SZ")
    snapshot.datasets["users"] = _ok(
        "rest",
        [
            {
                "Id": USER_A,
                "IsActive": True,
                "UserType": "Standard",
                "LastLoginDate": cutoff,
                "Username": "ada@example.test",
            }
        ],
    )
    report = analyze(snapshot, rules=[get_rule("USER-001")], now=WHEN, generated_at=GENERATED)
    assert report.results[0].status == Status.PASS


def _finding(rule_id: str, entity: str, severity: Severity) -> Finding:
    return Finding(
        rule_id=rule_id,
        title="t",
        severity=severity,
        category="Privileged Access",
        status=Status.FAIL,
        summary="s",
        description="d",
        risk="r",
        remediation="m",
        references=["https://help.salesforce.com/"],
        affected=[AffectedItem(type="User", id=entity)],
        evidence={"total": 1},
        fingerprint=finding_fingerprint(rule_id, [entity]),
    )


def _ok(source: str, records: list[dict[str, object]]) -> DatasetSnapshot:
    return DatasetSnapshot(status="ok", source=source, records=records)  # type: ignore[arg-type]


def _mini() -> Snapshot:
    load_rules()
    from sfsec.collect.datasets import load_datasets
    from sfsec.collect.registry import all_datasets

    load_datasets()
    datasets = {
        dataset.name: DatasetSnapshot(status="unavailable", reason="not in this test", source=dataset.source)  # type: ignore[arg-type]
        for dataset in all_datasets()
    }
    return Snapshot(
        schema_version=1,
        meta=SnapshotMeta(
            tool_version="0.1.0",
            api_version="62.0",
            collected_at=COLLECTED_AT,
            org=OrgInfo(id="00DFAKEORG001", name="Example"),
            scanning_user=ScanningUserInfo(),
            options=SnapshotOptions(),
        ),
        datasets=datasets,
    )


def test_threshold_override_is_used() -> None:
    snapshot = build_snapshot("hardened_org")
    config = Config(thresholds=Thresholds(max_modify_all_data_users=1))
    report = analyze(snapshot, config, now=WHEN, generated_at=GENERATED)
    priv = next(result for result in report.results if result.rule_id == "PRIV-001")
    assert priv.status == Status.FAIL
