"""UTC timestamps. Snapshots and reports use a trailing Z and no microseconds."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any


def utc_now(dt: datetime | None = None) -> datetime:
    """Return an aware UTC datetime. Naive values are treated as UTC."""
    current = dt or datetime.now(timezone.utc)
    if current.tzinfo is None:
        return current.replace(tzinfo=timezone.utc)
    return current.astimezone(timezone.utc)


def format_z(dt: datetime | None = None) -> str:
    """Format as YYYY-MM-DDTHH:MM:SSZ."""
    current = utc_now(dt).replace(microsecond=0)
    return current.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_datetime(value: Any) -> datetime | None:
    """Parse a Salesforce date or datetime. Date-only values are UTC midnight."""
    if isinstance(value, datetime):
        return utc_now(value)
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    text = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text)
    # Python 3.10 fromisoformat rejects fractional seconds on some builds.
    text = re.sub(r"\.\d+", "", text)
    try:
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
            parsed = datetime.fromisoformat(text).replace(tzinfo=timezone.utc)
        else:
            parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return utc_now(parsed)
