"""Positive and negative cases for PRIV rules."""

from __future__ import annotations

import pytest

from sfsec.engine.models import Status
from sfsec.engine.runner import analyze
from tests.org_factory import build_snapshot
from tests.rules.harness import GENERATED, WHEN, assert_negative, assert_positive, ids

RULES = ids("PRIV")


@pytest.mark.parametrize("rule_id", RULES)
def test_positive(rule_id: str) -> None:
    assert_positive(rule_id)


@pytest.mark.parametrize("rule_id", RULES)
def test_negative(rule_id: str) -> None:
    assert_negative(rule_id)


def test_missing_bypass_permission_names_the_edition() -> None:
    snapshot = build_snapshot("hardened_org")
    for row in snapshot.datasets["permission_sets"].records:
        row.pop("PermissionsBypassMFAForUiLogins", None)
    report = analyze(snapshot, only=("PRIV-010",), now=WHEN, generated_at=GENERATED)
    result = report.results[0]
    assert result.status == Status.NOT_EVALUATED
    assert result.reason == "permission not present in this org's API version/edition"
