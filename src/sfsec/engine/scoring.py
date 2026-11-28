"""Deterministic scoring. Per-rule deductions are capped at twice that rule's weight."""

from __future__ import annotations

from collections import defaultdict

from sfsec.engine.models import Finding, RuleResult, Score, Severity, Status

_GRADE_FLOORS = ((90, "A"), (80, "B"), (70, "C"), (60, "D"))


def grade_for(score: int) -> str:
    """A >= 90, B >= 80, C >= 70, D >= 60, otherwise F."""
    for floor, grade in _GRADE_FLOORS:
        if score >= floor:
            return grade
    return "F"


def score_report(
    results: list[RuleResult],
    rule_weights: dict[str, int],
    categories: dict[str, str],
) -> Score:
    """Score unsuppressed FAIL findings. NOT_EVALUATED and suppressed findings deduct nothing."""
    by_rule: dict[str, list[Finding]] = defaultdict(list)
    for result in results:
        if result.status != Status.FAIL:
            continue
        for finding in result.findings:
            if finding.suppressed:
                continue
            by_rule[result.rule_id].append(finding)
    penalty = 0
    category_penalty: dict[str, int] = defaultdict(int)
    for rule_id, findings in by_rule.items():
        weight = rule_weights.get(rule_id, 0)
        deduction = _capped(findings, weight)
        penalty += deduction
        category = categories.get(rule_id, "")
        if category:
            category_penalty[category] += deduction
    overall = max(0, round(100 - penalty))
    present = {categories[result.rule_id] for result in results if result.rule_id in categories}
    by_category = {category: max(0, round(100 - category_penalty.get(category, 0))) for category in sorted(present)}
    return Score(
        overall=overall,
        grade=grade_for(overall),
        by_category=by_category,
        coverage=0.0,
    )


def _capped(findings: list[Finding], rule_weight: int) -> int:
    deduction = sum(Severity(finding.severity).weight for finding in findings)
    cap = rule_weight * 2
    if cap <= 0:
        return 0
    return min(deduction, cap)


def coverage_ratio(
    results: list[RuleResult],
    *,
    disabled_ids: set[str],
) -> float:
    """Evaluated rules divided by applicable rules.

    Disabled rules and Health Check fallback skips are not applicable, so an org
    that has Health Check is not penalised for the fallback session rules.
    """
    applicable = 0
    evaluated = 0
    for result in results:
        if result.rule_id in disabled_ids:
            continue
        reason = result.reason or ""
        if result.status == Status.NOT_EVALUATED and reason.startswith("covered by Salesforce Health Check"):
            continue
        applicable += 1
        if result.status in {Status.PASS, Status.FAIL}:
            evaluated += 1
    if applicable == 0:
        return 1.0
    return evaluated / applicable
