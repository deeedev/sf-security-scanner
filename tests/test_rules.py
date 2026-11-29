"""Seed rules on the three snapshot fixtures."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from sfsec.analyzers.apex import sharing_kind
from sfsec.analyzers.source_cleaner import clean_source
from sfsec.config import Config
from sfsec.engine.models import Status
from sfsec.engine.runner import analyze
from sfsec.report.json_report import report_to_json
from sfsec.snapshot import load_snapshot
from tests.org_factory import build_snapshot, write_fixtures

ROOT = Path(__file__).parent / "fixtures" / "snapshots"
WHEN = datetime(2026, 11, 28, 10, 0, tzinfo=timezone.utc)
GENERATED = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)
RAW_SECRET = "AKIAEXAMPLEKEY000000"
RAW_PASSWORD = "hunter2secret"


def test_fixtures_cover_every_dataset_and_match_the_builder(tmp_path: Path) -> None:
    write_fixtures(ROOT)
    for kind in ("insecure_org", "hardened_org", "low_privilege_user"):
        loaded = load_snapshot(ROOT / f"{kind}.json")
        built = build_snapshot(kind)
        assert set(loaded.datasets) == set(built.datasets)
        assert loaded.schema_version == 1
        assert loaded.meta.collected_at == "2026-11-28T10:00:00Z"
        assert loaded.model_dump() == built.model_dump()


def test_insecure_org_fails_rules_health_check_does_not_cover() -> None:
    report = analyze(load_snapshot(ROOT / "insecure_org.json"), now=WHEN, generated_at=GENERATED)
    failed = {result.rule_id for result in report.results if result.status == Status.FAIL}
    skipped = {result.rule_id for result in report.results if result.status == Status.NOT_EVALUATED}
    assert failed
    assert skipped
    assert report.score.overall == 49
    assert report.score.grade == "F"
    assert max(report.score.by_category.values()) > report.score.overall
    text = report_to_json(report)
    assert RAW_SECRET not in text
    assert RAW_PASSWORD not in text
    code = next(result for result in report.results if result.rule_id == "CODE-004")
    masked = json.dumps(code.findings[0].evidence)
    assert "AKIA***" in masked
    assert RAW_SECRET not in masked


def test_hardened_org_passes() -> None:
    report = analyze(load_snapshot(ROOT / "hardened_org.json"), now=WHEN, generated_at=GENERATED)
    assert {result.status for result in report.results} <= {Status.PASS, Status.NOT_EVALUATED}
    assert not any(result.findings for result in report.results)
    assert report.score.overall == 100
    assert report.score.grade == "A"
    assert report.score.coverage == 1.0


def test_low_privilege_degrades() -> None:
    report = analyze(load_snapshot(ROOT / "low_privilege_user.json"), Config(), now=WHEN, generated_at=GENERATED)
    by_id = {result.rule_id: result for result in report.results}
    assert by_id["HC-001"].status == Status.NOT_EVALUATED
    assert "health_check" in (by_id["HC-001"].reason or "")
    assert by_id["SESS-006"].status == Status.PASS
    assert by_id["CODE-001"].status == Status.NOT_EVALUATED
    assert by_id["CODE-004"].status == Status.NOT_EVALUATED
    assert by_id["AUTH-001"].status == Status.NOT_EVALUATED
    assert "mfa_methods" in (by_id["AUTH-001"].reason or "")
    assert by_id["MON-001"].status == Status.NOT_EVALUATED
    assert by_id["SESS-001"].status == Status.FAIL
    assert by_id["PWD-001"].status == Status.FAIL
    assert by_id["SESS-001"].reason != "covered by Salesforce Health Check (HC-002/HC-003)"
    assert report.score.overall == 69
    assert report.score.grade == "D"


def test_comments_do_not_count_as_sharing_keywords() -> None:
    source = "public with sharing class Ok { /* without sharing */ String password = 'ignored'; }"
    cleaned = clean_source(source)
    assert "without sharing" not in cleaned
    assert sharing_kind(cleaned) is None
