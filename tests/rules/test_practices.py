"""Platform Health is scored apart from security and fails CI only on its own flag."""

from __future__ import annotations

from sfsec.engine.models import Severity, Status
from sfsec.engine.runner import analyze, exit_code_for
from sfsec.rules import load_rules
from tests.org_factory import build_snapshot
from tests.rules.harness import GENERATED, WHEN

_PREFIXES = ("BPA", "BPF", "BPL", "BPD", "BPU", "BPX", "BPO")


def test_practices_score_does_not_change_the_security_score() -> None:
    load_rules()
    snapshot = build_snapshot("insecure_org")
    both = analyze(snapshot, now=WHEN, generated_at=GENERATED)
    security = analyze(snapshot, now=WHEN, generated_at=GENERATED, modules=["security"])
    practices = analyze(snapshot, now=WHEN, generated_at=GENERATED, modules=["practices"])
    assert both.score is not None and security.score is not None
    assert both.score.overall == security.score.overall
    assert both.modules["security"].score.overall == security.score.overall
    assert both.modules["practices"].label == "Platform Health"
    assert practices.score is None
    assert practices.summary is None
    assert practices.modules["practices"].score.overall < 100
    assert "practices" not in security.modules
    assert all(result.rule_id.split("-", 1)[0] in _PREFIXES for result in practices.results)
    assert all(result.status == Status.FAIL for result in practices.results)


def test_fail_on_ignores_practices_findings() -> None:
    snapshot = build_snapshot("hardened_org")
    report = analyze(snapshot, now=WHEN, generated_at=GENERATED, modules=["practices"])
    assert exit_code_for(report, fail_on=Severity.INFO, fail_on_new=False) == 0
    insecure = analyze(build_snapshot("insecure_org"), now=WHEN, generated_at=GENERATED, modules=["practices"])
    assert exit_code_for(insecure, fail_on=Severity.INFO, fail_on_new=False) == 0
    assert exit_code_for(insecure, fail_on=None, fail_on_new=False, fail_on_practices=Severity.LOW) == 1
