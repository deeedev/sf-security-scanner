"""Daily API request budget used before collection starts."""

from __future__ import annotations

from typing import Any

from sfsec.errors import CollectionError

MIN_DAILY_API_REQUESTS = 500


def daily_remaining(limits: dict[str, Any]) -> int | None:
    """Return DailyApiRequests.Remaining when it is an int."""
    block = limits.get("DailyApiRequests")
    if not isinstance(block, dict):
        return None
    remaining = block.get("Remaining")
    if isinstance(remaining, bool):
        return None
    if isinstance(remaining, int):
        return remaining
    return None


def assert_api_budget(limits: dict[str, Any], *, force: bool) -> None:
    """Abort when fewer than 500 daily requests remain, unless --force is set.

    Exactly 500 remaining is allowed. A missing DailyApiRequests block does not abort;
    the org may not report it, and collection will stop later if a daily-limit error arrives.
    """
    remaining = daily_remaining(limits)
    if remaining is None:
        return
    if remaining < MIN_DAILY_API_REQUESTS and not force:
        raise CollectionError(
            f"DailyApiRequests remaining {remaining} is below {MIN_DAILY_API_REQUESTS}; "
            "rerun with --force to collect anyway"
        )
