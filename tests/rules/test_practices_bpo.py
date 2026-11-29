"""Positive, negative, boundary, and missing-dataset cases for BPO rules."""

from __future__ import annotations

import pytest

from tests.rules.practices_support import (
    assert_each_dataset_unavailable,
    assert_fail,
    assert_pass,
    base,
    overlay,
)

POSITIVE: dict[str, list[tuple[str, tuple[str, ...]]]] = {
    "BPO-001": [("high", ("707000000000006", "707000000000007", "707000000000008", "707000000000009"))],
    "BPO-002": [
        ("medium", ("707000000000006",)),
        ("medium", ("707000000000007",)),
        ("medium", ("707000000000009",)),
    ],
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


def _jobs(total: int, failed: int) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for index in range(total):
        status = "Failed" if index < failed else "Completed"
        rows.append(
            {
                "Id": f"707{index:012d}",
                "Status": status,
                "JobType": "Queueable",
                "NumberOfErrors": 1 if status == "Failed" else 0,
            }
        )
    return rows


def test_bpo_001_ratio_and_sample_size_cutoffs() -> None:
    def snap(rows: list[dict[str, object]]):
        return overlay("hardened_org", async_apex_jobs=rows)

    assert_pass("BPO-001", snap(_jobs(4, 4)))
    assert_pass("BPO-001", snap(_jobs(11, 1)))
    ten = _jobs(10, 1)
    assert_fail("BPO-001", snap(ten), [("medium", (str(ten[0]["Id"]),))])
    twenty = _jobs(20, 4)
    assert_fail("BPO-001", snap(twenty), [("medium", tuple(str(row["Id"]) for row in twenty[:4]))])
    quarter = _jobs(20, 5)
    assert_fail("BPO-001", snap(quarter), [("high", tuple(str(row["Id"]) for row in quarter[:5]))])


def test_bpo_002_one_batch_error_fails_and_a_future_does_not() -> None:
    clean = [{"Id": "707000000000001", "Status": "Completed", "JobType": "BatchApex", "NumberOfErrors": 0}]
    errors = [{"Id": "707000000000002", "Status": "Completed", "JobType": "Queueable", "NumberOfErrors": 1}]
    failed = [{"Id": "707000000000003", "Status": "Failed", "JobType": "BatchApex", "NumberOfErrors": 0}]
    future = [{"Id": "707000000000004", "Status": "Failed", "JobType": "Future", "NumberOfErrors": 3}]
    assert_pass("BPO-002", overlay("hardened_org", async_apex_jobs=clean))
    assert_fail("BPO-002", overlay("hardened_org", async_apex_jobs=errors), [("medium", ("707000000000002",))])
    assert_fail("BPO-002", overlay("hardened_org", async_apex_jobs=failed), [("medium", ("707000000000003",))])
    assert_pass("BPO-002", overlay("hardened_org", async_apex_jobs=future))
