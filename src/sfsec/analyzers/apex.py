"""Sharing keyword and entry-point detection for Apex, run on cleaned source."""

from __future__ import annotations

import re

from sfsec.analyzers.source_cleaner import clean_source

SHARING_RE = re.compile(r"\b(without\s+sharing|with\s+sharing|inherited\s+sharing)\b", re.IGNORECASE)
_TEST_CLASS = re.compile(r"@istest\b|\btestmethod\b", re.IGNORECASE)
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


def is_test_class(source: str) -> bool:
    """True when @IsTest or testmethod appears outside comments and string literals."""
    if not source:
        return False
    return _TEST_CLASS.search(clean_source(source, language="apex")) is not None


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


def has_entry_point(cleaned: str) -> bool:
    """True when the class exposes an Aura, REST, invocable, remote, or global method."""
    return _entry_index(cleaned) is not None


def guest_apex_issue(cleaned: str) -> str | None:
    """Severity for a class granted to a guest profile.

    ``without sharing`` is critical. An ``@AuraEnabled`` or ``@RemoteAction`` method
    with neither ``with sharing`` nor ``inherited sharing`` is high.
    """
    if re.search(r"\bwithout\s+sharing\b", cleaned, re.IGNORECASE):
        return "critical"
    exposed = re.search(r"@AuraEnabled\b|@RemoteAction\b", cleaned) is not None
    declared = re.search(r"\b(?:with|inherited)\s+sharing\b", cleaned, re.IGNORECASE) is not None
    if exposed and not declared:
        return "high"
    return None


def _entry_index(cleaned: str) -> int | None:
    indexes = [match.start() for pattern in ENTRY_PATTERNS if (match := pattern.search(cleaned))]
    if not indexes:
        return None
    return min(indexes)
