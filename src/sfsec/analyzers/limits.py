"""Bounds for untrusted source that the analyzers will scan."""

from __future__ import annotations

# One file. Larger bodies are not scanned: a false negative is safer than a hang.
MAX_SOURCE_CHARS = 1_000_000


def over_source_limit(source: str) -> bool:
    """True when the body is too large to scan."""
    return len(source) > MAX_SOURCE_CHARS
