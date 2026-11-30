"""Secret patterns. CODE-004 runs these on raw source because secrets live in strings."""

from __future__ import annotations

import re
from bisect import bisect_right
from typing import TypedDict

from sfsec.analyzers.limits import over_source_limit

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("private_key", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----")),
    ("bearer", re.compile(r"Bearer [A-Za-z0-9._-]{20,}")),
    ("slack", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("github", re.compile(r"ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}")),
    ("stripe", re.compile(r"sk_live_[A-Za-z0-9]{16,}")),
    ("salesforce_session", re.compile(r"00D[A-Za-z0-9]{12,15}![A-Za-z0-9._]+")),
    (
        "assignment",
        re.compile(r"(?i)\b(?:password|passwd|secret|api_?key|token|client_secret)\s*=\s*'([^']{6,})'"),
    ),
    # camelCase and compound names such as clientSecret, accessToken, or DB_PASSWORD_VALUE.
    # Longer, whitespace-free values only, and URLs are skipped, so tokenEndpoint = 'https://...'
    # and tokenType = 'Bearer' are not reported. Name parts are bounded so a huge identifier
    # cannot backtrack quadratically.
    (
        "assignment",
        re.compile(r"(?i)\b\w{0,40}(?:password|passwd|secret|api_?key|token)\w{0,40}\s*=\s*'(?![^']*://)([^'\s]{8,})'"),
    ),
    # key=value pairs inside a string, for example an OAuth password-grant request body.
    (
        "form_param",
        re.compile(
            r"(?i)(?:^|[?&'\"])(?:client_secret|password|passwd|api_?key|access_token|refresh_token)"
            r"=([^&'\"\s]{6,})"
        ),
    ),
    ("basic_auth", re.compile(r"\bBasic\s+([A-Za-z0-9+/]{12,}={0,2})")),
)


def mask_secret(value: str) -> str:
    """Keep the first four characters and hide the rest."""
    if len(value) <= 4:
        return "***"
    return value[:4] + "***"


class SecretHit(TypedDict):
    """One masked secret. The raw value stays in memory only long enough to mask the line."""

    pattern: str
    start: int
    secret: str
    masked: str


def find_secrets(source: str) -> list[SecretHit]:
    """Non-overlapping hits. A pattern with a capture group masks that group, not the keyword.

    Bodies over the source cap return no hits.
    """
    if over_source_limit(source):
        return []
    # Accepted spans never overlap, so starts and ends are both sorted and one bisect
    # finds the only span that could overlap. A linear scan was quadratic in hit count.
    starts: list[int] = []
    ends: list[int] = []
    found: list[SecretHit] = []
    for name, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(source):
            begin, finish = match.span()
            index = bisect_right(ends, begin)
            if index < len(starts) and starts[index] < finish:
                continue
            starts.insert(index, begin)
            ends.insert(index, finish)
            span = (begin, finish)
            secret = match.group(1) if match.lastindex else match.group(0)
            found.append(
                {
                    "pattern": name,
                    "start": span[0],
                    "secret": secret,
                    "masked": mask_secret(secret),
                }
            )
    found.sort(key=lambda item: item["start"])
    return found


def mask_line(line: str, secrets: list[str]) -> str:
    """Replace each raw secret in a snippet. Longer secrets are replaced first."""
    masked = line
    for secret in sorted(secrets, key=len, reverse=True):
        if secret and secret in masked:
            masked = masked.replace(secret, mask_secret(secret))
    return masked
