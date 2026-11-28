"""Small coercions shared by collection and rules.

Metadata XML yields strings. REST JSON yields native bools and numbers. Rules accept both.
"""

from __future__ import annotations

from typing import Any


def as_true(value: Any) -> bool:
    """True only for an explicit true value. Missing values are not true."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value == 1
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "yes"}
    return False


def as_false(value: Any) -> bool:
    """True only when the value is explicitly false. Missing values are not false."""
    if isinstance(value, bool):
        return value is False
    if isinstance(value, str):
        return value.strip().lower() in {"false", "0", "no"}
    return False


def as_int(value: Any) -> int | None:
    """Parse an int from JSON numbers or numeric strings. Anything else is None."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        digits = text[1:] if text.startswith("-") else text
        if digits.isdigit():
            return int(text)
    return None
