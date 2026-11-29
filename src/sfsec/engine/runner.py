"""Run rules over a snapshot. Analysis does not touch the network."""

from __future__ import annotations

import logging
import time
import traceback
from collections.abc import Iterable, Sequence
from datetime import datetime, timezone

from sfsec.config import Config
from sfsec.engine.baseline import diff_reports
from sfsec.engine.context import RuleContext
from sfsec.engine.models import (
    SEVERITY_SORT,
    Finding,
    ModuleScore,
    Report,
    ReportMeta,
    RuleResult,
    Score,
    Severity,
    Status,
    severity_at_least,
)
from sfsec.engine.registry import all_rules
from sfsec.engine.rule import Rule, RuleOutcome
from sfsec.engine.scoring import coverage_ratio, score_report
from sfsec.engine.suppressions import apply_suppressions
from sfsec.scrub import scrub_text
from sfsec.snapshot import Snapshot
from sfsec.timeutil import format_z, parse_datetime
from sfsec.version import __version__

logger = logging.getLogger("sfsec.engine")

HC_FALLBACK_REASON = "covered by Salesforce Health Check (HC-002/HC-003)"

_FEATURE_HINTS = {
    "networks": "Experience Cloud is not enabled, or this user cannot read Network",
    "sites": "Salesforce Sites is not enabled, or this user cannot read Site",
    "encryption_secrets": "Shield Platform Encryption is not licensed, or this user cannot read TenantSecret",
    "event_log_files": "Event Monitoring is not licensed, or this user cannot read EventLogFile",
    "health_check": "Health Check requires Modify All Data",
    "health_check_risks": "Health Check requires Modify All Data",
    "mfa_methods": "Manage Multi-Factor Authentication in API is required to read TwoFactorMethodsInfo",
}


def analyze(
    snapshot: Snapshot,
    config: Config | None = None,
    *,
    now: datetime | None = None,
    generated_at: datetime | None = None,
    rules: Sequence[Rule] | None = None,
    only: Sequence[str] = (),
    skip: Sequence[str] = (),
    debug: bool = False,
    dataset_permissions: dict[str, str] | None = None,
    baseline: Report | None = None,
    modules: Sequence[str] | None = None,
) -> Report:
    """Pure analysis. The default clock is the snapshot's collected_at.

    Top-level score and summary are the security module when security rules
    ran. When they did not, both are null. ``report.modules`` holds each
    module that ran.
    """
    from sfsec.rules import load_rules

    load_rules()
    active_config = config or Config()
    clock = now or parse_datetime(snapshot.meta.collected_at) or datetime.now(timezone.utc)
    stamped = generated_at or datetime.now(timezone.utc)
    selected = select_rules(list(rules) if rules is not None else list(all_rules()), only, skip)
    if modules is not None:
        allowed = {item.strip().lower() for item in modules}
        selected = [rule for rule in selected if rule.module in allowed]
    context = RuleContext(snapshot, active_config, clock)
    disabled = set(active_config.rules.disable)
    permissions = dataset_permissions or {}
    warnings = [
        f"config disables unknown rule {rule_id}"
        for rule_id in disabled
        if rules is None and rule_id not in {rule.id for rule in all_rules()}
    ]
    for rule_id in active_config.rules.severity_overrides:
        known = {rule.id for rule in (rules if rules is not None else all_rules())}
        if rule_id not in known:
            warnings.append(f"severity override for unknown rule {rule_id} was ignored")
    results: list[RuleResult] = []
    for rule in selected:
        results.append(
            _run_rule(
                rule,
                context,
                disabled=disabled,
                permissions=permissions,
                debug=debug,
                overrides=active_config.rules.severity_overrides,
            )
        )
    findings = [finding for result in results for finding in result.findings]
    warnings.extend(apply_suppressions(findings, active_config.suppressions, clock))
    grouped = _by_module(results, selected)
    present = {rule.module for rule in selected}
    score, security_summary = _module_score(grouped.get("security", []), selected, active_config, disabled)
    practices_score, practices_summary = _module_score(grouped.get("practices", []), selected, active_config, disabled)
    if "security" in present and score.coverage < 0.70:
        warnings.append(f"coverage {score.coverage:.0%} is below 70%; some rules were not evaluated")
    if "practices" in present and practices_score.coverage < 0.70:
        warnings.append(
            f"platform health coverage {practices_score.coverage:.0%} is below 70%; "
            "some practices rules were not evaluated"
        )
    known_ids = {rule.id for rule in (rules if rules is not None else all_rules())}
    for suppression in active_config.suppressions:
        if suppression.rule not in known_ids:
            warnings.append(f"suppression for unknown rule {suppression.rule} was ignored")
    if baseline is not None:
        warnings.extend(_baseline_warnings(snapshot, baseline))
    module_scores: dict[str, ModuleScore] = {}
    if "security" in present:
        module_scores["security"] = ModuleScore(label="Security", score=score, summary=security_summary)
    if "practices" in present:
        module_scores["practices"] = ModuleScore(
            label="Platform Health",
            score=practices_score,
            summary=practices_summary,
        )
    report = Report(
        meta=_meta(snapshot, stamped),
        score=score if "security" in present else None,
        summary=security_summary if "security" in present else None,
        results=_sort_results(results),
        warnings=warnings,
        modules=module_scores,
    )
    if baseline is not None:
        report.diff = diff_reports(report, baseline)
    return report


def select_rules(rules: Sequence[Rule], only: Sequence[str], skip: Sequence[str]) -> list[Rule]:
    """Filter by rule id or category. --only is applied before --skip."""
    chosen = list(rules)
    if only:
        tokens = {token.lower() for token in only}
        chosen = [rule for rule in chosen if _matches(rule, tokens)]
    if skip:
        tokens = {token.lower() for token in skip}
        chosen = [rule for rule in chosen if not _matches(rule, tokens)]
    return chosen


def exit_code_for(
    report: Report,
    *,
    fail_on: Severity | None,
    fail_on_new: bool,
    fail_on_practices: Severity | None = None,
) -> int:
    """1 when an unsuppressed finding at or above fail_on should fail CI.

    fail_on None disables the check. The caller uses high when neither the
    flag nor the config sets a threshold.
    """
    new_ids: set[str] | None = None
    if fail_on_new:
        if report.diff is None:
            raise ValueError("--fail-on-new requires a baseline")
        new_ids = {item.fingerprint for item in report.diff.new}
    findings = _unsuppressed(report)
    if new_ids is not None:
        findings = [finding for finding in findings if finding.fingerprint in new_ids]
    security = [finding for finding in findings if finding.module != "practices"]
    practices = [finding for finding in findings if finding.module == "practices"]
    if fail_on is not None and any(severity_at_least(finding.severity, fail_on) for finding in security):
        return 1
    if fail_on_practices is not None and any(
        severity_at_least(finding.severity, fail_on_practices) for finding in practices
    ):
        return 1
    return 0


def _run_rule(
    rule: Rule,
    context: RuleContext,
    *,
    disabled: set[str],
    permissions: dict[str, str],
    debug: bool,
    overrides: dict[str, Severity],
) -> RuleResult:
    if rule.id in disabled:
        return RuleResult(
            rule_id=rule.id,
            status=Status.NOT_EVALUATED,
            reason="disabled by configuration",
        )
    if rule.fallback_for == "HC":
        status, _reason = context.dataset_status("health_check_risks")
        if status == "ok":
            return RuleResult(
                rule_id=rule.id,
                status=Status.NOT_EVALUATED,
                reason=HC_FALLBACK_REASON,
            )
    missing = _missing_datasets(rule, context, permissions)
    if missing:
        return RuleResult(rule_id=rule.id, status=Status.NOT_EVALUATED, reason=missing)
    started = time.perf_counter()
    try:
        outcome = _coerce(rule.fn(context))
    except Exception as exc:
        message = scrub_text(f"{type(exc).__name__}: {exc}")
        if debug:
            logger.debug("rule %s raised", rule.id, exc_info=True)
            message = scrub_text(f"{message}\n{traceback.format_exc()}")
        logger.debug("rule %s failed after %.2f ms", rule.id, (time.perf_counter() - started) * 1000)
        return RuleResult(rule_id=rule.id, status=Status.ERROR, reason=message)
    elapsed = (time.perf_counter() - started) * 1000
    logger.debug("rule %s status %s in %.2f ms", rule.id, outcome.status.value, elapsed)
    findings = _with_override(outcome.findings, overrides.get(rule.id))
    status = outcome.status
    if status == Status.FAIL and not findings:
        status = Status.PASS
    if findings and status == Status.PASS:
        status = Status.FAIL
    _note_partial(findings, rule, context)
    return RuleResult(
        rule_id=rule.id,
        status=status,
        findings=findings,
        reason=outcome.reason,
        duration_ms=0,
    )


def _note_partial(findings: list[Finding], rule: Rule, context: RuleContext) -> None:
    """Tell a reader when a finding was computed from a truncated dataset."""
    partial = [
        name
        for name in rule.requires
        if (dataset := context.snapshot.datasets.get(name)) is not None and dataset.truncated
    ]
    if not partial or not findings:
        return
    note = "partial data: " + ", ".join(partial)
    for finding in findings:
        evidence = dict(finding.evidence)
        evidence["partial_data"] = note
        finding.evidence = evidence


def _baseline_warnings(snapshot: Snapshot, baseline: Report) -> list[str]:
    """Warn when the baseline org or tool major version differs. The diff still runs.

    Org ids are not included in the warning.
    """
    warnings: list[str] = []
    current_org = snapshot.meta.org.id
    previous_org = baseline.meta.org_id
    if current_org and previous_org and current_org != previous_org:
        warnings.append("baseline is from a different org; the diff is still shown")
    current = _major(snapshot.meta.tool_version)
    previous = _major(baseline.meta.tool_version)
    if current and previous and current != previous:
        warnings.append(
            f"baseline was produced by sfsec {previous}.x and this run is {current}.x; the diff is still shown"
        )
    return warnings


def _major(version: str) -> str:
    return version.split(".", 1)[0] if version else ""


def _missing_datasets(rule: Rule, context: RuleContext, permissions: dict[str, str]) -> str | None:
    parts: list[str] = []
    for name in rule.requires:
        status, reason = context.dataset_status(name)
        if status == "ok":
            continue
        why = reason or status
        permission = permissions.get(name)
        if name == "encryption_secrets" and _shield_unlicensed(why):
            hint = f" (needs {permission})" if permission else ""
            parts.append(f"encryption_secrets: Shield Platform Encryption not licensed{hint}")
            continue
        hint = f" (needs {permission})" if permission else ""
        feature = _FEATURE_HINTS.get(name, "")
        if feature and feature not in why:
            hint = f"{hint}. {feature}"
        parts.append(f"{name}: {why}{hint}")
    if not parts:
        return None
    return "not evaluated; missing dataset " + "; ".join(parts)


def _shield_unlicensed(reason: str) -> bool:
    """NOT_FOUND on TenantSecret means Shield is not licensed, not a generic miss."""
    upper = reason.upper()
    if "INSUFFICIENT_ACCESS" in upper:
        return False
    return any(token in upper for token in ("NOT_FOUND", "FUNCTIONALITY_NOT_ENABLED", "INVALID_TYPE", "NOT LICENSED"))


def _coerce(value: RuleOutcome | Iterable[Finding] | None) -> RuleOutcome:
    if isinstance(value, RuleOutcome):
        return value
    if value is None:
        return RuleOutcome(Status.ERROR, reason="rule returned None")
    findings = [item for item in value if isinstance(item, Finding)]
    if not findings:
        return RuleOutcome(Status.PASS)
    return RuleOutcome(Status.FAIL, findings=findings)


def _with_override(findings: list[Finding], override: Severity | None) -> list[Finding]:
    if override is None:
        return findings
    for finding in findings:
        finding.severity = override
    return findings


def _rule_weight(rule: Rule, overrides: dict[str, Severity]) -> int:
    severity = overrides.get(rule.id, rule.severity)
    return Severity(severity).weight


def _matches(rule: Rule, tokens: set[str]) -> bool:
    return rule.id.lower() in tokens or rule.category.lower() in tokens


def _sort_results(results: list[RuleResult]) -> list[RuleResult]:
    def result_key(result: RuleResult) -> tuple[int, str]:
        """Sort by the worst finding severity, then by rule id."""
        if result.findings:
            rank = min(SEVERITY_SORT.get(finding.severity.value, 9) for finding in result.findings)
        else:
            rank = 9
        return (rank, result.rule_id)

    ordered = sorted(results, key=result_key)
    for result in ordered:
        result.findings = sorted(
            result.findings,
            key=lambda finding: (SEVERITY_SORT.get(finding.severity.value, 9), finding.fingerprint),
        )
    return ordered


def _by_module(results: list[RuleResult], selected: Sequence[Rule]) -> dict[str, list[RuleResult]]:
    modules = {rule.id: rule.module for rule in selected}
    grouped: dict[str, list[RuleResult]] = {"security": [], "practices": []}
    for result in results:
        grouped.setdefault(modules.get(result.rule_id, "security"), []).append(result)
    return grouped


def _module_score(
    results: list[RuleResult],
    selected: Sequence[Rule],
    config: Config,
    disabled: set[str],
) -> tuple[Score, dict[str, object]]:
    """Score one module. An empty result list is 100 with full coverage."""
    weights = {rule.id: _rule_weight(rule, config.rules.severity_overrides) for rule in selected}
    categories = {rule.id: rule.category for rule in selected}
    score = score_report(results, weights, categories)
    disabled_in_run = {rule.id for rule in selected if rule.id in disabled}
    score.coverage = round(coverage_ratio(results, disabled_ids=disabled_in_run), 4)
    return score, _summary(results)


def _summary(results: list[RuleResult]) -> dict[str, object]:
    by_severity = {severity.value: 0 for severity in Severity}
    by_status = {status.value: 0 for status in Status}
    suppressed = 0
    for result in results:
        by_status[result.status.value] = by_status.get(result.status.value, 0) + 1
        for finding in result.findings:
            if finding.suppressed:
                suppressed += 1
                continue
            if result.status == Status.FAIL:
                by_severity[finding.severity.value] = by_severity.get(finding.severity.value, 0) + 1
    return {
        "findings": by_severity,
        "rules": by_status,
        "suppressed": suppressed,
    }


def _unsuppressed(report: Report) -> list[Finding]:
    findings: list[Finding] = []
    for result in report.results:
        if result.status != Status.FAIL:
            continue
        findings.extend(finding for finding in result.findings if not finding.suppressed)
    return findings


def _meta(snapshot: Snapshot, generated_at: datetime) -> ReportMeta:
    profile = snapshot.meta.scanning_user.profile
    return ReportMeta(
        tool_version=__version__,
        generated_at=format_z(generated_at),
        collected_at=snapshot.meta.collected_at,
        api_version=snapshot.meta.api_version,
        org_id=snapshot.meta.org.id,
        org_name=snapshot.meta.org.name,
        org_edition=snapshot.meta.org.edition,
        org_is_sandbox=snapshot.meta.org.is_sandbox,
        scanning_user=snapshot.meta.scanning_user.username,
        scanning_profile=profile,
    )
