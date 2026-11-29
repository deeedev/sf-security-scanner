"""Redaction covers every report, and logs do not keep emails."""

from __future__ import annotations

import io
import json
import logging
from datetime import datetime, timezone

from sfsec.collect.redact import redact_datasets
from sfsec.engine.models import Severity
from sfsec.engine.rule import Rule
from sfsec.engine.runner import analyze
from sfsec.logging import ScrubFormatter
from sfsec.report.console import render_console
from sfsec.report.csv_report import report_to_csv
from sfsec.report.html_report import report_to_html
from sfsec.report.json_report import report_to_json
from sfsec.report.markdown_report import report_to_markdown
from sfsec.report.sarif_report import report_to_sarif
from sfsec.scrub import scrub_text
from sfsec.snapshot import DatasetSnapshot, load_snapshot
from tests.conftest import INSTANCE
from tests.fake_org import FakeOrg
from tests.test_collect import _collect

ROOT_USERNAME = "ada@example.test"
WHEN = datetime(2026, 11, 28, 10, 0, tzinfo=timezone.utc)


def test_redact_covers_federation_ids_and_audit_display() -> None:
    users = DatasetSnapshot(
        status="ok",
        source="rest",
        records=[
            {
                "Id": "005USER00000001",
                "Username": ROOT_USERNAME,
                "Email": ROOT_USERNAME,
                "Name": "Ada Example",
                "FederationIdentifier": "ada-fed@example.test",
            }
        ],
    )
    audit = DatasetSnapshot(
        status="ok",
        source="rest",
        records=[
            {
                "Id": "0At000000000001",
                "CreatedById": "005USER00000001",
                "CreatedBy": {"Username": ROOT_USERNAME},
                "Display": "Changed password for ada@example.test from 203.0.113.55",
                "DelegateUser": "Ada Example",
            }
        ],
    )
    datasets = {"users": users, "setup_audit_trail": audit}
    redact_datasets(datasets, "00DFAKEORG001")
    blob = json.dumps({name: item.model_dump(mode="json") for name, item in datasets.items()})
    assert ROOT_USERNAME not in blob
    assert "Ada Example" not in blob
    assert "ada-fed@example.test" not in blob
    assert "203.0.113.55" not in blob
    assert users.records[0]["FederationIdentifier"].startswith("user-")
    assert "[redacted-email]" in audit.records[0]["Display"]
    assert "203.0.113.0/24" in audit.records[0]["Display"]


def test_redact_scrubs_stored_query_text_and_reasons() -> None:
    scanning = DatasetSnapshot(
        status="ok",
        source="rest",
        query=f"SELECT Id, Username FROM User WHERE Username = '{ROOT_USERNAME}'",
        records=[{"Id": "005USER00000001", "Username": ROOT_USERNAME}],
    )
    failed = DatasetSnapshot(
        status="error",
        source="rest",
        reason=f"INSUFFICIENT_ACCESS for {ROOT_USERNAME}",
    )
    datasets = {"scanning_user": scanning, "mfa_methods": failed}
    redact_datasets(datasets, "00DFAKEORG001")
    blob = json.dumps({name: item.model_dump(mode="json") for name, item in datasets.items()})
    assert ROOT_USERNAME not in blob
    assert "[redacted" in (scanning.query or "")


def test_redacted_snapshot_is_absent_from_every_report_format() -> None:
    snapshot, _org = _collect(FakeOrg(), redact_pii=True)
    blob = json.dumps(snapshot.model_dump(mode="json"))
    assert ROOT_USERNAME not in blob
    assert "Ada Example" not in blob
    assert "guest@example.test" not in blob
    report = analyze(snapshot, now=WHEN, generated_at=WHEN)
    buffer = io.StringIO()
    render_console(report, stream=buffer)
    rendered = [
        blob,
        report_to_json(report),
        report_to_html(report),
        report_to_csv(report),
        report_to_markdown(report),
        report_to_sarif(report),
        buffer.getvalue(),
    ]
    for text in rendered:
        assert ROOT_USERNAME not in text
        assert "Ada Example" not in text
        assert "guest@example.test" not in text
    assert INSTANCE.startswith("https://")


def test_logs_and_rule_errors_scrub_emails() -> None:
    assert "ada@example.test" not in scrub_text("failed for ada@example.test")
    record = logging.LogRecord("sfsec.collect", logging.INFO, __file__, 1, "row ada@example.test", (), None)
    line = ScrubFormatter("%(message)s").format(record)
    assert "ada@example.test" not in line
    assert "[redacted-email]" in line

    def boom(_ctx: object) -> None:
        raise RuntimeError("lookup failed for ada@example.test")

    rule = Rule(
        id="ZZZ-999",
        title="Boom",
        category="Test",
        severity=Severity.INFO,
        requires=(),
        fallback_for=None,
        references=(),
        tags=(),
        description="d",
        risk="r",
        remediation="m",
        module="security",
        fn=boom,
    )
    snapshot = load_snapshot("tests/fixtures/snapshots/hardened_org.json")
    report = analyze(snapshot, rules=[rule], debug=True, now=WHEN, generated_at=WHEN)
    reason = report.results[0].reason or ""
    assert report.results[0].status.value == "ERROR"
    assert "ada@example.test" not in reason
    assert "[redacted-email]" in reason
