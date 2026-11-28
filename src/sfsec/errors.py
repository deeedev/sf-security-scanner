"""Typed errors. Messages are scrubbed at the point they are built."""

from __future__ import annotations

from sfsec.scrub import scrub_text


class SfsecError(Exception):
    """Base error for expected scanner failures."""


class ReadOnlyViolation(SfsecError):
    """A request would create, update, or delete org data."""


class AuthError(SfsecError):
    """Authentication or connection setup failed."""


class ConfigError(SfsecError):
    """Configuration or CLI usage is invalid."""


class SnapshotError(SfsecError):
    """A snapshot file is missing, unreadable, or an unsupported schema."""


class CollectionError(SfsecError):
    """Collection cannot start (limits, connectivity). Partial dataset errors are not this."""


class SalesforceApiError(SfsecError):
    """A Salesforce HTTP or SOAP error. The message never contains a raw token."""

    def __init__(self, status: int, error_code: str, message: str) -> None:
        self.status = status
        self.error_code = error_code
        self.message = scrub_text(message)
        super().__init__(f"Salesforce API error {status} {error_code}: {self.message}")


class DailyApiLimitExceeded(SalesforceApiError):
    """The org's daily API request allowance is exhausted. Do not retry."""

    def __init__(self, message: str) -> None:
        super().__init__(403, "REQUEST_LIMIT_EXCEEDED", message)
