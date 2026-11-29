"""Shared builders. Tokens are assembled in the test that needs a session-shaped value."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import SecretStr

from sfsec.auth import Credentials

INSTANCE = "https://example.test"


def make_credentials(
    *,
    token: str = "test-token-value",
    user_id: str | None = "005USER00000001",
    username: str | None = "ada@example.test",
    org_id: str | None = "00DFAKEORG001",
) -> Credentials:
    return Credentials(
        access_token=SecretStr(token),
        instance_url=INSTANCE,
        api_version="62.0",
        username=username,
        user_id=user_id,
        org_id=org_id,
    )


@pytest.fixture(scope="session", autouse=True)
def _write_snapshot_fixtures() -> None:
    from tests.org_factory import write_fixtures

    write_fixtures(Path(__file__).parent / "fixtures" / "snapshots")


def session_token() -> str:
    """A session-shaped token that is not written as one literal in this file."""
    return "00D" + ("B" * 12) + "!runtimeSecretValue"


@pytest.fixture(autouse=True)
def opened_reports(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Record browser opens and do not launch a real browser from the suite."""
    opened: list[str] = []

    def fake_open(url: str, new: int = 0, autoraise: bool = True) -> bool:
        del new, autoraise
        opened.append(url)
        return True

    monkeypatch.setattr("sfsec.cli.webbrowser.open", fake_open)
    return opened
