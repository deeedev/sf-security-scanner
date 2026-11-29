"""Positive, negative, boundary, and missing-dataset cases for BPA rules."""

from __future__ import annotations

import pytest

from sfsec.engine.models import Status
from tests.rules.practices_support import (
    EDGE,
    TRIGGER,
    assert_each_dataset_unavailable,
    assert_fail,
    assert_pass,
    assert_skipped,
    base,
    cls,
    code_snapshot,
    evaluate,
    overlay,
    set_edition,
    trig,
)

POSITIVE: dict[str, list[tuple[str, tuple[str, ...]]]] = {
    "BPA-001": [("high", ("01pBULK00000001",))],
    "BPA-002": [("high", ("01pBULK00000001",))],
    "BPA-003": [("medium", ("01q000000000002", "01q000000000003"))],
    "BPA-004": [("medium", ("01q000000000002",))],
    "BPA-005": [("medium", ("01q000000000002",))],
    "BPA-006": [("medium", ("01pCATCH0000001",))],
    "BPA-007": [("high", ("01pFUTURE000001",))],
    "BPA-008": [("low", ("01pLEAK00000001",)), ("medium", ("01pHUGE00000001",))],
    "BPA-009": [("high", ("01pHUGE00000001",))],
    "BPA-010": [("medium", ("01pTEST00000001",))],
    "BPA-011": [("medium", ("01pTEST00000001",))],
    "BPA-012": [("high", ("org",))],
    "BPA-013": [("high", ("01q000000000002",)), ("low", ("01pBULK00000001",))],
    "BPA-014": [("high", ("07M000000000002",))],
    "BPA-015": [("high", ("org",))],
    "BPA-016": [("low", ("01pDEBUG0000001",))],
}


@pytest.mark.parametrize("rule_id", list(POSITIVE))
def test_positive_fails_with_severity_and_ids(rule_id: str) -> None:
    assert_fail(rule_id, base("insecure_org"), POSITIVE[rule_id])


@pytest.mark.parametrize("rule_id", list(POSITIVE))
def test_negative_passes(rule_id: str) -> None:
    assert_pass(rule_id, base("hardened_org"))


@pytest.mark.parametrize("rule_id", list(POSITIVE))
def test_unavailable_dataset(rule_id: str) -> None:
    assert_each_dataset_unavailable(rule_id)


def test_bpa_001_soql_for_loop_passes_and_body_query_fails() -> None:
    soql_for = "public class Edge { void run() { for (Account row : [SELECT Id FROM Account]) { } } }"
    in_body = "public class Edge { void run(List<Account> rows) { for (Account row : rows) { Account hit = [SELECT Id FROM Account LIMIT 1]; } } }"
    assert_pass("BPA-001", code_snapshot([cls(soql_for)]))
    assert_fail("BPA-001", code_snapshot([cls(in_body)]), [("high", (EDGE,))])


def test_bpa_002_dml_after_the_loop_passes() -> None:
    inside = "public class Edge { void run(List<Account> rows) { for (Account row : rows) { insert row; } } }"
    after = "public class Edge { void run(List<Account> rows) { for (Account row : rows) { row.Name = 'x'; } update rows; } }"
    assert_fail("BPA-002", code_snapshot([cls(inside)]), [("high", (EDGE,))])
    assert_pass("BPA-002", code_snapshot([cls(after)]))


def test_bpa_003_two_triggers_fail_and_one_passes() -> None:
    body = "trigger EdgeTrigger on Account (before insert) { Edge.run(); }"
    one = code_snapshot([], [trig(body)])
    two = code_snapshot([], [trig(body, "01qEDGE0000001"), trig(body, "01qEDGE0000002")])
    assert_pass("BPA-003", one)
    assert_fail("BPA-003", two, [("medium", ("01qEDGE0000001", "01qEDGE0000002"))])


def test_bpa_004_handler_only_passes_and_an_assignment_fails() -> None:
    handler = "trigger EdgeTrigger on Account (before insert) { Edge.run(Trigger.new); }"
    logic = "trigger EdgeTrigger on Account (before insert) { Account row = Trigger.new[0]; }"
    assert_pass("BPA-004", code_snapshot([], [trig(handler)]))
    assert_fail("BPA-004", code_snapshot([], [trig(logic)]), [("medium", (TRIGGER,))])


def test_bpa_005_index_zero_fails_and_a_full_list_passes() -> None:
    indexed = "public class Edge { void run() { Account row = Trigger.new[0]; } }"
    listed = "public class Edge { void run() { for (Account row : Trigger.new) { row.Name = 'x'; } } }"
    assert_fail("BPA-005", code_snapshot([cls(indexed)]), [("medium", (EDGE,))])
    assert_pass("BPA-005", code_snapshot([cls(listed)]))


def test_bpa_006_comment_only_catch_fails_and_a_rethrow_passes() -> None:
    empty = "public class Edge { void run() { try { Integer n = 1; } catch (Exception ex) { /* ignored */ } } }"
    rethrow = "public class Edge { void run() { try { Integer n = 1; } catch (Exception ex) { throw ex; } } }"
    assert_fail("BPA-006", code_snapshot([cls(empty)]), [("medium", (EDGE,))])
    assert_pass("BPA-006", code_snapshot([cls(rethrow)]))


def test_bpa_007_future_inside_a_loop_fails_and_outside_passes() -> None:
    inside = (
        "public class Edge { @future static void ping(Id i) {} "
        "void run(List<Id> ids) { for (Id i : ids) { ping(i); } } }"
    )
    outside = "public class Edge { @future static void ping(Id i) {} void run(List<Id> ids) { ping(ids[0]); } }"
    assert_fail("BPA-007", code_snapshot([cls(inside)]), [("high", (EDGE,))])
    assert_pass("BPA-007", code_snapshot([cls(outside)]))


@pytest.mark.parametrize(
    ("version", "status", "severity"),
    [
        ("30.0", Status.FAIL, "medium"),
        ("31.0", Status.FAIL, "low"),
        ("44.9", Status.FAIL, "low"),
        ("45.0", Status.PASS, None),
    ],
)
def test_bpa_008_version_cutoffs(version: str, status: Status, severity: str | None) -> None:
    """30.0 is the retired platform generation. 45.0 is the maintainability ceiling."""
    result = evaluate("BPA-008", code_snapshot([cls(ApiVersion=version)]))
    assert result.status == status
    if severity is None:
        assert not result.findings
    else:
        assert_fail("BPA-008", code_snapshot([cls(ApiVersion=version)]), [(severity, (EDGE,))])


@pytest.mark.parametrize(
    ("length", "status", "severity"),
    [
        (799_999, Status.PASS, None),
        (800_000, Status.FAIL, "medium"),
        (949_999, Status.FAIL, "medium"),
        (950_000, Status.FAIL, "high"),
    ],
)
def test_bpa_009_character_cutoffs(length: int, status: Status, severity: str | None) -> None:
    result = evaluate("BPA-009", code_snapshot([cls(LengthWithoutComments=length)]))
    assert result.status == status
    if severity is not None:
        assert_fail("BPA-009", code_snapshot([cls(LengthWithoutComments=length)]), [(severity, (EDGE,))])


def test_bpa_010_see_all_data_true_fails_and_false_passes() -> None:
    enabled = "@IsTest(SeeAllData=true) private class Edge { @IsTest static void run() {} }"
    disabled = "@IsTest(SeeAllData=false) private class Edge { @IsTest static void run() { System.assert(true); } }"
    assert_fail("BPA-010", code_snapshot([cls(enabled)]), [("medium", (EDGE,))])
    assert_pass("BPA-010", code_snapshot([cls(disabled)]))


def test_bpa_011_a_test_without_an_assertion_fails() -> None:
    bare = "@IsTest private class Edge { @IsTest static void run() { Integer n = 1; } }"
    checked = "@IsTest private class Edge { @IsTest static void run() { System.assertEquals(1, 1); } }"
    assert_fail("BPA-011", code_snapshot([cls(bare)]), [("medium", (EDGE,))])
    assert_pass("BPA-011", code_snapshot([cls(checked)]))


def test_bpa_012_coverage_cutoff_is_75() -> None:
    def snap(percent: float | None) -> object:
        row: dict[str, object] = {"Id": "000COV000000001"}
        if percent is not None:
            row["PercentCovered"] = percent
        return overlay("hardened_org", apex_org_wide_coverage=[row])

    assert_pass("BPA-012", snap(75))  # type: ignore[arg-type]
    assert_fail("BPA-012", snap(74.99), [("high", ("org",))])  # type: ignore[arg-type]
    assert_skipped(
        "BPA-012", overlay("hardened_org", apex_org_wide_coverage=[]), "ApexOrgWideCoverage returned no rows"
    )
    assert_skipped(
        "BPA-012",
        overlay("hardened_org", apex_org_wide_coverage=[{"Id": "000COV000000001"}]),
        "PercentCovered was not collected",
    )


def test_bpa_013_trigger_zero_and_class_75_percent() -> None:
    classes = [cls("public class Edge {}")]
    triggers = [trig("trigger EdgeTrigger on Account (before insert) { }")]

    def snap(rows: list[dict[str, object]]) -> object:
        return overlay("hardened_org", apex_classes=classes, apex_triggers=triggers, apex_code_coverage=rows)

    assert_fail(
        "BPA-013",
        snap([{"ApexClassOrTriggerId": TRIGGER, "NumLinesCovered": 0, "NumLinesUncovered": 1}]),  # type: ignore[arg-type]
        [("high", (TRIGGER,))],
    )
    assert_pass(
        "BPA-013",
        snap([{"ApexClassOrTriggerId": TRIGGER, "NumLinesCovered": 1, "NumLinesUncovered": 100}]),  # type: ignore[arg-type]
    )
    assert_pass(
        "BPA-013",
        snap([{"ApexClassOrTriggerId": EDGE, "NumLinesCovered": 75, "NumLinesUncovered": 25}]),  # type: ignore[arg-type]
    )
    assert_fail(
        "BPA-013",
        snap([{"ApexClassOrTriggerId": EDGE, "NumLinesCovered": 7499, "NumLinesUncovered": 2501}]),  # type: ignore[arg-type]
        [("low", (EDGE,))],
    )


def test_bpa_014_a_failed_method_fails_and_no_run_passes() -> None:
    failed = overlay(
        "hardened_org",
        apex_test_results=[
            {"kind": "run", "Id": "07M000000000001", "MethodsFailed": 1, "MethodsCompleted": 1},
            {"kind": "result", "Id": "07M000000000002", "Outcome": "Fail", "MethodName": "run"},
        ],
    )
    clean = overlay(
        "hardened_org",
        apex_test_results=[
            {"kind": "run", "Id": "07M000000000001", "MethodsFailed": 0, "MethodsCompleted": 1},
            {"kind": "result", "Id": "07M000000000002", "Outcome": "Pass", "MethodName": "run"},
        ],
    )
    assert_fail("BPA-014", failed, [("high", ("07M000000000002",))])
    assert_pass("BPA-014", clean)
    assert_pass("BPA-014", overlay("hardened_org", apex_test_results=[]))


@pytest.mark.parametrize(
    ("length", "status", "severity"),
    [
        (4_799_999, Status.PASS, None),
        (4_800_000, Status.FAIL, "medium"),
        (5_399_999, Status.FAIL, "medium"),
        (5_400_000, Status.FAIL, "high"),
    ],
)
def test_bpa_015_org_character_cutoffs(length: int, status: Status, severity: str | None) -> None:
    """80 percent of 6,000,000 is medium and 90 percent is high."""
    snapshot = code_snapshot([cls(LengthWithoutComments=length)])
    result = evaluate("BPA-015", snapshot)
    assert result.status == status
    if severity is not None:
        assert_fail("BPA-015", snapshot, [(severity, ("org",))])


def test_bpa_016_debug_cutoff_is_ten() -> None:
    def body(count: int) -> str:
        calls = " ".join(f"System.debug({index});" for index in range(count))
        return f"public class Edge {{ void run() {{ {calls} }} }}"

    assert_pass("BPA-016", code_snapshot([cls(body(10))]))
    assert_fail("BPA-016", code_snapshot([cls(body(11))]), [("low", (EDGE,))])


def test_bpa_008_negative_keeps_enterprise_classes_current() -> None:
    """The hardened org is Developer and still passes because its class is on 62.0."""
    assert_pass("BPA-008", set_edition(base("hardened_org"), "Enterprise Edition"))
