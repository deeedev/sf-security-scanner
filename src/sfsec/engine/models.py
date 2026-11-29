"""Report and rule models. Field order is the canonical report order."""

from __future__ import annotations

import hashlib
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class Severity(str, Enum):
    """Finding severity. Weights are the scoring deductions."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def weight(self) -> int:
        """Points this severity deducts from a category score."""
        return SEVERITY_WEIGHTS[self]

    @property
    def rank(self) -> int:
        """Higher is more severe. Used for fail-on comparisons."""
        return SEVERITY_RANK[self]


SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 15,
    Severity.HIGH: 8,
    Severity.MEDIUM: 3,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

# Sort key: lower number prints first (critical before info).
SEVERITY_SORT: dict[str, int] = {
    Severity.CRITICAL.value: 0,
    Severity.HIGH.value: 1,
    Severity.MEDIUM.value: 2,
    Severity.LOW.value: 3,
    Severity.INFO.value: 4,
}

SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


class Status(str, Enum):
    """Outcome of one rule."""

    FAIL = "FAIL"
    PASS = "PASS"  # noqa: S105
    NOT_EVALUATED = "NOT_EVALUATED"
    ERROR = "ERROR"


class AffectedItem(BaseModel):
    """One entity a finding points at."""

    model_config = ConfigDict(extra="forbid")

    type: str
    id: str
    name: str | None = None
    detail: str | None = None


class Finding(BaseModel):
    """One issue. fingerprint is stable for baseline diffs."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str
    title: str
    severity: Severity
    category: str
    module: str = "security"
    status: Status = Status.FAIL
    summary: str
    description: str
    risk: str
    remediation: str
    references: list[str]
    affected: list[AffectedItem]
    evidence: dict[str, Any]
    fingerprint: str
    suppressed: bool = False
    suppression_reason: str | None = None


class RuleResult(BaseModel):
    """One rule's outcome. duration_ms is 0 so reports stay byte-stable."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str
    status: Status
    findings: list[Finding] = Field(default_factory=list)
    reason: str | None = None
    duration_ms: int = 0


class Score(BaseModel):
    """Overall and per-category scores. coverage is evaluated / applicable."""

    model_config = ConfigDict(extra="forbid")

    overall: int
    grade: str
    by_category: dict[str, int]
    coverage: float


class DiffItem(BaseModel):
    """A fingerprint that appeared or disappeared relative to a baseline."""

    model_config = ConfigDict(extra="forbid")

    fingerprint: str
    rule_id: str
    title: str
    severity: Severity


class Diff(BaseModel):
    """Baseline comparison. Lists are sorted by fingerprint."""

    model_config = ConfigDict(extra="forbid")

    new: list[DiffItem]
    resolved: list[DiffItem]
    unchanged_count: int


class ReportMeta(BaseModel):
    """Report header. generated_at is the only field that changes between runs."""

    model_config = ConfigDict(extra="forbid")

    tool_version: str
    generated_at: str
    collected_at: str | None = None
    api_version: str | None = None
    org_id: str | None = None
    org_name: str | None = None
    org_edition: str | None = None
    org_is_sandbox: bool | None = None
    scanning_user: str | None = None
    scanning_profile: str | None = None


class ModuleScore(BaseModel):
    """One module's score. Report.score repeats the security score when that module ran."""

    model_config = ConfigDict(extra="forbid")

    label: str
    score: Score
    summary: dict[str, Any]


class Report(BaseModel):
    """Canonical analysis result. Other reporters read this model."""

    model_config = ConfigDict(extra="forbid")

    meta: ReportMeta
    score: Score | None = None
    summary: dict[str, Any] | None = None
    results: list[RuleResult]
    warnings: list[str] = Field(default_factory=list)
    diff: Diff | None = None
    modules: dict[str, ModuleScore] = Field(default_factory=dict)

    def active_summary(self) -> dict[str, Any]:
        """Security counts when security ran. The practices counts when it did not."""
        if self.summary is not None:
            return self.summary
        health = self.modules.get("practices")
        if health is not None:
            return health.summary
        return {}


def finding_fingerprint(rule_id: str, affected_ids: list[str]) -> str:
    """sha256(rule_id + '|' + sorted ids)[:16]. The full id list is hashed, not the capped list."""
    body = rule_id + "|" + "|".join(sorted(affected_ids))
    return hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]


def severity_at_least(finding: Severity | str, threshold: Severity | str) -> bool:
    """True when finding severity is at least threshold (critical is above high)."""
    left = Severity(finding)
    right = Severity(threshold)
    return left.rank >= right.rank
