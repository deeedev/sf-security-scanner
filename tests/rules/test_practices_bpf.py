"""Positive, negative, boundary, and missing-dataset cases for BPF rules."""

from __future__ import annotations

import pytest

from sfsec.engine.models import Status
from tests.rules.practices_support import (
    assert_each_dataset_unavailable,
    assert_fail,
    assert_pass,
    base,
    evaluate,
    overlay,
)

POSITIVE: dict[str, list[tuple[str, tuple[str, ...]]]] = {
    "BPF-001": [("high", ("Account.SFSEC_Old_Rule",))],
    "BPF-002": [("high", ("301000000000003",))],
    "BPF-003": [("medium", ("301000000000001", "301000000000002"))],
    "BPF-004": [("high", ("Account_Loop",))],
    "BPF-005": [("medium", ("Account_Loop",))],
    "BPF-006": [("low", ("301000000000004",))],
    "BPF-007": [("low", ("300def000000099",))],
    "BPF-008": [("medium", ("Account",))],
}

_COST = {"kind": "cost", "listed": 0, "read": 0, "cap": 25}


@pytest.mark.parametrize("rule_id", list(POSITIVE))
def test_positive_fails_with_severity_and_ids(rule_id: str) -> None:
    assert_fail(rule_id, base("insecure_org"), POSITIVE[rule_id])


@pytest.mark.parametrize("rule_id", list(POSITIVE))
def test_negative_passes(rule_id: str) -> None:
    assert_pass(rule_id, base("hardened_org"))


@pytest.mark.parametrize("rule_id", list(POSITIVE))
def test_unavailable_dataset(rule_id: str) -> None:
    assert_each_dataset_unavailable(rule_id)


def test_bpf_001_active_workflow_fails_and_a_managed_name_passes() -> None:
    active = overlay("hardened_org", workflow_rules=[{"fullName": "Account.Keep", "active": True}, _COST])
    inactive = overlay("hardened_org", workflow_rules=[{"fullName": "Account.Keep", "active": False}, _COST])
    managed = overlay("hardened_org", workflow_rules=[{"fullName": "Acme__Account.Keep", "active": True}, _COST])
    assert_fail("BPF-001", active, [("high", ("Account.Keep",))])
    assert_pass("BPF-001", inactive)
    assert_pass("BPF-001", managed)


def test_bpf_002_process_builder_types() -> None:
    def flow(process: str, status: str = "Active") -> list[dict[str, object]]:
        return [
            {
                "Id": "301EDGE0000001",
                "MasterLabel": "Process",
                "Status": status,
                "ProcessType": process,
                "ApiVersion": 62,
            }
        ]

    assert_fail("BPF-002", overlay("hardened_org", flows=flow("Workflow")), [("high", ("301EDGE0000001",))])
    assert_fail("BPF-002", overlay("hardened_org", flows=flow("InvocableProcess")), [("high", ("301EDGE0000001",))])
    assert_pass("BPF-002", overlay("hardened_org", flows=flow("AutoLaunchedFlow")))
    assert_pass("BPF-002", overlay("hardened_org", flows=flow("Workflow", "Obsolete")))


def _record_flow(record_id: str, order: int | None) -> dict[str, object]:
    row: dict[str, object] = {
        "Id": record_id,
        "MasterLabel": record_id,
        "Status": "Active",
        "ProcessType": "AutoLaunchedFlow",
        "ApiVersion": 62,
        "TriggerType": "RecordAfterSave",
        "object": "Account",
    }
    if order is not None:
        row["TriggerOrder"] = order
    return row


def test_bpf_003_trigger_order_must_be_present_and_unique() -> None:
    def snap(*orders: int | None):
        rows = [_record_flow(f"301EDGE000000{index}", order) for index, order in enumerate(orders, start=1)]
        return overlay("hardened_org", flows=rows, flow_metadata=[_COST])

    assert_pass("BPF-003", snap(1, 2))
    assert_fail("BPF-003", snap(None, None), [("medium", ("301EDGE0000001", "301EDGE0000002"))])
    assert_fail("BPF-003", snap(1, 1), [("medium", ("301EDGE0000001", "301EDGE0000002"))])
    assert_pass("BPF-003", snap(1))


def test_bpf_004_and_005_projection_boundaries() -> None:
    hit = {
        "fullName": "Account_Loop",
        "label": "Account Loop",
        "status": "Active",
        "loops_with_dml": [{"loop": "Each", "element": "Create", "kind": "recordCreates"}],
        "missing_faults": [{"element": "Create", "kind": "recordCreates"}],
    }
    quiet = {
        "fullName": "Account_Loop",
        "label": "Account Loop",
        "status": "Active",
        "loops_with_dml": [],
        "missing_faults": [],
    }
    assert_fail("BPF-004", overlay("hardened_org", flow_metadata=[hit, _COST]), [("high", ("Account_Loop",))])
    assert_pass("BPF-004", overlay("hardened_org", flow_metadata=[quiet, _COST]))
    assert_fail("BPF-005", overlay("hardened_org", flow_metadata=[hit, _COST]), [("medium", ("Account_Loop",))])
    assert_pass("BPF-005", overlay("hardened_org", flow_metadata=[quiet, _COST]))


@pytest.mark.parametrize(
    ("version", "status"),
    [(0, Status.FAIL), (44.9, Status.FAIL), (45, Status.PASS)],
)
def test_bpf_006_api_version_cutoffs(version: float, status: Status) -> None:
    row = {
        "Id": "301EDGE0000001",
        "MasterLabel": "Aged",
        "Status": "Active",
        "ProcessType": "AutoLaunchedFlow",
        "ApiVersion": version,
    }
    result = evaluate("BPF-006", overlay("hardened_org", flows=[row], flow_metadata=[_COST]))
    assert result.status == status
    if status == Status.FAIL:
        assert_fail(
            "BPF-006",
            overlay("hardened_org", flows=[row], flow_metadata=[_COST]),
            [("low", ("301EDGE0000001",))],
        )


def test_bpf_007_obsolete_version_cutoff_is_ten() -> None:
    def versions(count: int) -> list[dict[str, object]]:
        return [
            {
                "Id": f"301{index:012d}",
                "MasterLabel": "Clutter",
                "DefinitionId": "300def000000099",
                "Status": "Obsolete",
                "ProcessType": "AutoLaunchedFlow",
                "ApiVersion": 62,
            }
            for index in range(count)
        ]

    assert_pass("BPF-007", overlay("hardened_org", flows=versions(10)))
    assert_fail("BPF-007", overlay("hardened_org", flows=versions(11)), [("low", ("300def000000099",))])


def test_bpf_008_two_mechanisms_are_low_and_three_are_medium() -> None:
    trigger = [{"Id": "01qEDGE0000001", "TableEnumOrId": "Account", "Status": "Active"}]
    flow = [_record_flow("301EDGE0000001", 1)]
    workflow = [{"fullName": "Account.Keep", "active": True}]

    def snap(*, use_trigger: bool, use_flow: bool, use_workflow: bool):
        return overlay(
            "hardened_org",
            apex_triggers=trigger if use_trigger else [],
            flows=flow if use_flow else [],
            flow_metadata=[_COST],
            workflow_rules=workflow if use_workflow else [],
        )

    assert_pass("BPF-008", snap(use_trigger=True, use_flow=False, use_workflow=False))
    assert_fail(
        "BPF-008",
        snap(use_trigger=True, use_flow=True, use_workflow=False),
        [("low", ("Account",))],
    )
    assert_fail(
        "BPF-008",
        snap(use_trigger=True, use_flow=True, use_workflow=True),
        [("medium", ("Account",))],
    )
