"""Text and JSON renderings of a fingerprint diff."""

from __future__ import annotations

import json

from sfsec.engine.models import Diff, DiffItem
from sfsec.textsafe import plain_text


def diff_to_json(diff: Diff) -> str:
    """Stable JSON for `sfsec diff --format json`."""
    payload = diff.model_dump(mode="json")
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def render_diff_console(diff: Diff) -> str:
    """Human diff. Lists are already sorted by fingerprint."""
    lines = [
        f"new: {len(diff.new)}",
        f"resolved: {len(diff.resolved)}",
        f"unchanged: {diff.unchanged_count}",
    ]
    if diff.new:
        lines.extend(["", "New findings:"])
        lines.extend(_row(item) for item in diff.new)
    if diff.resolved:
        lines.extend(["", "Resolved findings:"])
        lines.extend(_row(item) for item in diff.resolved)
    return "\n".join(lines) + "\n"


def _row(item: DiffItem) -> str:
    title = plain_text(item.title)
    return f"  {item.severity.value:8} {item.rule_id:10} {item.fingerprint}  {title}"
