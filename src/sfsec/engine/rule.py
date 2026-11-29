"""Rule decorator and finding builder."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass

from sfsec.engine.context import RuleContext as RuleContext  # noqa: PLC0414
from sfsec.engine.models import (
    AffectedItem,
    Finding,
    Severity,
    Status,
    finding_fingerprint,
)
from sfsec.engine.registry import get_rule, register_rule

AFFECTED_LIMIT = 200


@dataclass(frozen=True)
class Rule:
    """A registered check. ids are permanent."""

    id: str
    title: str
    category: str
    severity: Severity
    requires: tuple[str, ...]
    fallback_for: str | None
    references: tuple[str, ...]
    tags: tuple[str, ...]
    description: str
    risk: str
    remediation: str
    module: str
    fn: RuleFn


class RuleOutcome:
    """Explicit status. An empty finding list with FAIL is treated as PASS by the runner."""

    def __init__(
        self,
        status: Status,
        findings: list[Finding] | None = None,
        reason: str | None = None,
    ) -> None:
        self.status = status
        self.findings = list(findings or [])
        self.reason = reason


RuleFn = Callable[[RuleContext], RuleOutcome | Iterable[Finding]]


def rule(
    *,
    id: str,
    title: str,
    category: str,
    severity: Severity,
    requires: tuple[str, ...],
    description: str,
    risk: str,
    remediation: str,
    references: tuple[str, ...],
    tags: tuple[str, ...] = (),
    fallback_for: str | None = None,
    module: str = "security",
) -> Callable[[RuleFn], RuleFn]:
    """Register a rule at import time. Duplicate ids raise."""

    def decorate(fn: RuleFn) -> RuleFn:
        """Register the wrapped function as a rule and return it."""
        register_rule(
            Rule(
                id=id,
                title=title,
                category=category,
                severity=severity,
                requires=requires,
                fallback_for=fallback_for,
                references=references,
                tags=tags,
                description=description,
                risk=risk,
                remediation=remediation,
                module=module,
                fn=fn,
            )
        )
        return fn

    return decorate


def registered(rule_id: str) -> Rule:
    """Return a rule that was registered by its decorator."""
    item = get_rule(rule_id)
    if item is None:
        raise RuntimeError(f"{rule_id} is not registered")
    return item


def build_finding(
    rule_def: Rule,
    *,
    summary: str,
    affected: list[AffectedItem],
    evidence: dict[str, object] | None = None,
    severity: Severity | None = None,
    title: str | None = None,
    description: str | None = None,
    risk: str | None = None,
    remediation: str | None = None,
) -> Finding:
    """Build a FAIL finding. The fingerprint covers every affected id; the list stored is capped."""
    payload = dict(evidence or {})
    total = payload.get("total", len(affected))
    payload["total"] = total
    shown = affected[:AFFECTED_LIMIT]
    return Finding(
        rule_id=rule_def.id,
        title=title or rule_def.title,
        severity=severity or rule_def.severity,
        category=rule_def.category,
        status=Status.FAIL,
        summary=summary,
        description=description or rule_def.description,
        risk=risk or rule_def.risk,
        remediation=remediation or rule_def.remediation,
        references=list(rule_def.references),
        module=rule_def.module,
        affected=shown,
        evidence=payload,
        fingerprint=finding_fingerprint(rule_def.id, [item.id for item in affected]),
    )
