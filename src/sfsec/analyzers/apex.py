"""Sharing keyword and entry-point detection for Apex, run on cleaned source."""

from __future__ import annotations

import re

SHARING_RE = re.compile(r"\b(without\s+sharing|with\s+sharing|inherited\s+sharing)\b", re.IGNORECASE)
ENTRY_PATTERNS = (
    re.compile(r"@AuraEnabled\b"),
    re.compile(r"@RestResource\b"),
    re.compile(r"@RemoteAction\b"),
    re.compile(r"@InvocableMethod\b"),
    re.compile(r"\bwebservice\s+static\b", re.IGNORECASE),
    re.compile(
        r"\bglobal\s+(?:(?:static|override|virtual|abstract)\s+)*[\w.<>,\[\] ]+\s+\w+\s*\(",
        re.IGNORECASE,
    ),
)


def sharing_kind(cleaned: str) -> str | None:
    """Classify one class body.

    without_entry: without sharing and an entry point (high).
    no_sharing_entry: an entry point and no sharing keyword (medium).
    without_plain: without sharing and no entry point (info).
    """
    match = SHARING_RE.search(cleaned)
    entry = _entry_index(cleaned)
    without = match is not None and match.group(1).lower().startswith("without")
    if without and entry is not None:
        return "without_entry"
    if match is None and entry is not None:
        return "no_sharing_entry"
    if without and entry is None:
        return "without_plain"
    return None


def issue_index(cleaned: str, kind: str) -> int:
    """Index of the sharing keyword, or of the entry point when sharing is absent."""
    if kind == "no_sharing_entry":
        found = _entry_index(cleaned)
        return found if found is not None else 0
    match = SHARING_RE.search(cleaned)
    if match is not None:
        return match.start()
    return 0


def _entry_index(cleaned: str) -> int | None:
    indexes = [match.start() for pattern in ENTRY_PATTERNS if (match := pattern.search(cleaned))]
    if not indexes:
        return None
    return min(indexes)
