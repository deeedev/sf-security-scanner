"""Canonical JSON report. Key order is alphabetical and stable."""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import ValidationError

from sfsec.engine.models import Report
from sfsec.errors import ConfigError


def report_to_json(report: Report) -> str:
    """Serialize a report. generated_at is the only field that depends on the wall clock."""
    payload = report.model_dump(mode="json")
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def load_report(path: str) -> Report:
    """Load a report produced by report_to_json. A bad file is a config error (exit 2)."""
    file_path = Path(path)
    try:
        raw = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read report {file_path}: {exc.strerror or exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"report {file_path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"report {file_path} is not an sfsec report")
    try:
        return Report.model_validate(data)
    except ValidationError as exc:
        first = exc.errors()[0]
        loc = ".".join(str(part) for part in first.get("loc", ())) or "report"
        message = str(first.get("msg", "invalid"))
        raise ConfigError(f"report {file_path} is not an sfsec report ({loc}: {message})") from exc
