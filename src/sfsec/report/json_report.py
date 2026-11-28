"""Canonical JSON report. Key order is alphabetical and stable."""

from __future__ import annotations

import json

from sfsec.engine.models import Report


def report_to_json(report: Report) -> str:
    """Serialize a report. generated_at is the only field that depends on the wall clock."""
    payload = report.model_dump(mode="json")
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def load_report(path: str) -> Report:
    """Load a report produced by report_to_json."""
    from pathlib import Path

    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return Report.model_validate(data)
