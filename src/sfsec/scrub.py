"""Remove access tokens and session ids from text that might be logged or stored."""

from __future__ import annotations

import re

# Salesforce session ids look like 00D<org>!<secret>. Bearer tokens are separate.
SESSION_ID_RE = re.compile(r"00D[A-Za-z0-9]{12,15}![A-Za-z0-9._]+")
BEARER_RE = re.compile(r"Bearer\s+[A-Za-z0-9._\-]+", re.IGNORECASE)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")


def scrub_text(text: str, secrets: tuple[str, ...] = ()) -> str:
    """Replace known secret values, session ids, and bearer tokens."""
    if not text:
        return text
    for secret in secrets:
        if secret and len(secret) >= 8:
            text = text.replace(secret, "***")
    text = SESSION_ID_RE.sub("***SESSION***", text)
    text = BEARER_RE.sub("Bearer ***", text)
    text = EMAIL_RE.sub("[redacted-email]", text)
    return text
