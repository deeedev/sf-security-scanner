"""Positive and negative cases for INTEG rules."""

from __future__ import annotations

import pytest

from tests.rules.harness import assert_negative, assert_positive, ids

RULES = ids("INTEG")


@pytest.mark.parametrize("rule_id", RULES)
def test_positive(rule_id: str) -> None:
    assert_positive(rule_id)


@pytest.mark.parametrize("rule_id", RULES)
def test_negative(rule_id: str) -> None:
    assert_negative(rule_id)
