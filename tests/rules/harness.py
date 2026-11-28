"""Shared snapshot analysis for per-rule positive and negative cases."""

from __future__ import annotations

from datetime import datetime, timezone

from sfsec.engine.models import RuleResult, Status
from sfsec.engine.registry import get_rule
from sfsec.engine.runner import analyze
from sfsec.rules import load_rules
from sfsec.snapshot import Snapshot
from tests.org_factory import build_snapshot

WHEN = datetime(2026, 11, 28, 10, 0, tzinfo=timezone.utc)
GENERATED = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)
_REPORTS: dict[tuple[str, bool], dict[str, RuleResult]] = {}


def ids(prefix: str) -> list[str]:
    """Rule ids in one category, in registry order."""
    load_rules()
    from sfsec.engine.registry import rule_ids

    return [rule_id for rule_id in rule_ids() if rule_id.startswith(prefix + "-")]


def fallback(rule_id: str) -> bool:
    load_rules()
    rule = get_rule(rule_id)
    assert rule is not None
    return rule.fallback_for == "HC"


def hide_dataset(snapshot: Snapshot, name: str, reason: str = "hidden for test") -> Snapshot:
    """Return a copy whose named dataset is unavailable."""
    clone = snapshot.model_copy(deep=True)
    current = clone.datasets[name]
    clone.datasets[name] = current.model_copy(update={"status": "unavailable", "reason": reason, "records": []})
    return clone


def results(kind: str, *, hide_hc: bool = False) -> dict[str, RuleResult]:
    key = (kind, hide_hc)
    if key not in _REPORTS:
        snapshot = build_snapshot(kind)
        if hide_hc:
            snapshot = hide_dataset(snapshot, "health_check_risks")
        report = analyze(snapshot, now=WHEN, generated_at=GENERATED)
        _REPORTS[key] = {item.rule_id: item for item in report.results}
    return _REPORTS[key]


def _result(kind: str, rule_id: str) -> RuleResult:
    return results(kind, hide_hc=fallback(rule_id))[rule_id]


def assert_positive(rule_id: str) -> None:
    """The rule fails on insecure data. Health Check fallbacks fail once that dataset is hidden."""
    found = _result("insecure_org", rule_id)
    assert found.status == Status.FAIL, rule_id
    assert found.findings


def assert_negative(rule_id: str) -> None:
    """The rule passes on hardened data. Fallbacks are run by hiding Health Check risks."""
    found = _result("hardened_org", rule_id)
    assert found.status == Status.PASS, (rule_id, found.status, found.reason)
    assert not found.findings
