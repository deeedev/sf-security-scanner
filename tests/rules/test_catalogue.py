"""Catalogue-wide behaviour: every rule fires, fixtures, and the generated markdown."""

from __future__ import annotations

from pathlib import Path

from click.testing import CliRunner

from sfsec.cli import cli
from sfsec.engine.models import Severity, Status
from sfsec.engine.registry import all_rules, rule_ids
from sfsec.engine.runner import HC_FALLBACK_REASON, analyze
from sfsec.rules import load_rules
from sfsec.rules.catalogue import render_rules_markdown
from sfsec.snapshot import load_snapshot
from tests.rules.harness import GENERATED, WHEN, fallback, hide_dataset, results

ROOT = Path(__file__).resolve().parents[1] / "fixtures" / "snapshots"
RULES_MD = Path(__file__).resolve().parents[2] / "docs" / "RULES.md"
_DOC_HOSTS = ("https://help.salesforce.com/", "https://developer.salesforce.com/")


def test_every_rule_fires_on_insecure_org() -> None:
    """Health Check fallbacks fail when health_check_risks is unavailable, and otherwise are skipped."""
    load_rules()
    default = results("insecure_org")
    hidden = results("insecure_org", hide_hc=True)
    for rule_id in rule_ids():
        if fallback(rule_id):
            assert default[rule_id].status == Status.NOT_EVALUATED
            assert default[rule_id].reason == HC_FALLBACK_REASON
            assert hidden[rule_id].status == Status.FAIL
        else:
            assert default[rule_id].status == Status.FAIL
            assert default[rule_id].findings


def test_hardened_org_has_no_fail_above_info() -> None:
    snapshot = load_snapshot(ROOT / "hardened_org.json")
    report = analyze(snapshot, now=WHEN, generated_at=GENERATED)
    for result in report.results:
        assert result.status in {Status.PASS, Status.NOT_EVALUATED}
        for finding in result.findings:
            assert finding.severity == Severity.INFO
    assert report.score.overall == 100
    assert report.score.grade == "A"


def test_low_privilege_marks_datasets_and_still_runs_fallbacks() -> None:
    snapshot = load_snapshot(ROOT / "low_privilege_user.json")
    report = analyze(snapshot, now=WHEN, generated_at=GENERATED)
    by_id = {result.rule_id: result for result in report.results}
    assert by_id["HC-001"].status == Status.NOT_EVALUATED
    assert "health_check" in (by_id["HC-001"].reason or "")
    assert by_id["SESS-006"].status == Status.PASS
    assert by_id["SESS-005"].status == Status.PASS
    assert by_id["SESS-008"].status == Status.PASS
    assert by_id["NET-001"].status == Status.PASS
    assert by_id["SESS-001"].status == Status.FAIL
    assert by_id["PWD-001"].status == Status.FAIL
    assert HC_FALLBACK_REASON not in (by_id["SESS-001"].reason or "")
    assert not report.warnings or all("error" not in warning.lower() for warning in report.warnings)


def test_hiding_health_check_on_a_hardened_org_lets_fallbacks_pass() -> None:
    snapshot = hide_dataset(load_snapshot(ROOT / "hardened_org.json"), "health_check_risks")
    report = analyze(snapshot, now=WHEN, generated_at=GENERATED)
    for result in report.results:
        if fallback(result.rule_id):
            assert result.status == Status.PASS


def test_every_rule_documents_setup_and_a_salesforce_url() -> None:
    load_rules()
    for rule in all_rules():
        assert rule.description.strip()
        assert rule.risk.strip()
        assert "Setup" in rule.remediation
        assert rule.references
        assert all(reference.startswith(_DOC_HOSTS) for reference in rule.references)


def test_committed_rules_md_matches_the_generator() -> None:
    load_rules()
    rendered = render_rules_markdown(list(all_rules()))
    assert RULES_MD.read_text(encoding="utf-8") == rendered
    listed = CliRunner().invoke(cli, ["rules", "list", "--format", "md"])
    assert listed.exit_code == 0
    assert listed.output == rendered
