"""Authentication resolution. The sf CLI is replaced with a fake runner."""

from __future__ import annotations

import json
import subprocess

import pytest

from sfsec.auth import credentials_from_cli, refresh_credentials, resolve_credentials
from sfsec.errors import AuthError, ConfigError
from tests.conftest import session_token


def _completed(stdout: str, returncode: int = 0) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=["sf"], returncode=returncode, stdout=stdout, stderr="")


def _display(**extra: object) -> str:
    token = session_token()
    result = {
        "accessToken": token,
        "instanceUrl": "https://example.test",
        "username": "ada@example.test",
        "id": "00DFAKEORG001",
        "userId": "005USER00000001",
        "apiVersion": "59.0",
    }
    result.update(extra)
    return json.dumps({"status": 0, "result": result})


def test_target_org_uses_requested_api_version_and_hides_the_token() -> None:
    seen: list[list[str]] = []

    def runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        seen.append(argv)
        return _completed(_display())

    creds = resolve_credentials(target_org="scratch", instance_url=None, api_version="62.0", runner=runner)
    assert creds.api_version == "62.0"
    assert creds.user_id == "005USER00000001"
    assert creds.org_id == "00DFAKEORG001"
    assert session_token() not in str(creds)
    assert seen[0][:3] == ["sf", "org", "display"]


def test_sfdx_is_used_only_when_sf_is_missing() -> None:
    def runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        if argv[0] == "sf":
            raise FileNotFoundError(argv[0])
        return _completed(_display(id="005USER00000001", userId=None))

    creds = credentials_from_cli("scratch", api_version="62.0", runner=runner)
    assert creds.user_id == "005USER00000001"

    def failing(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        if argv[0] == "sf":
            return _completed(json.dumps({"status": 1, "message": "no such org", "result": {}}), returncode=1)
        raise AssertionError("sfdx should not run after sf exits")

    with pytest.raises(AuthError, match="no such org"):
        credentials_from_cli("scratch", api_version="62.0", runner=failing)


def test_neither_binary_and_timeout() -> None:
    def missing(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError(argv[0])

    with pytest.raises(AuthError, match="neither sf nor sfdx"):
        credentials_from_cli("scratch", api_version="62.0", runner=missing)

    def slow(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(argv, 60)

    with pytest.raises(AuthError, match="timed out"):
        credentials_from_cli("scratch", api_version="62.0", runner=slow)


def test_token_inputs_and_mutual_exclusion() -> None:
    with pytest.raises(ConfigError, match="not both"):
        resolve_credentials(target_org="scratch", instance_url="https://example.test", api_version="62.0")
    with pytest.raises(ConfigError, match="https"):
        resolve_credentials(target_org=None, instance_url="http://example.test", env={"SFSEC_ACCESS_TOKEN": "x"})
    with pytest.raises(AuthError, match="SFSEC_ACCESS_TOKEN"):
        resolve_credentials(target_org=None, instance_url="https://example.test", env={})
    creds = resolve_credentials(
        target_org=None,
        instance_url="https://example.test/extra",
        env={"SFSEC_ACCESS_TOKEN": session_token()},
    )
    assert creds.instance_url == "https://example.test"
    assert creds.reveal_token() == session_token()
    stdin = resolve_credentials(
        target_org=None,
        instance_url="https://example.test",
        access_token_stdin=True,
        stdin=_Text(session_token()),
        env={},
    )
    assert stdin.reveal_token() == session_token()
    with pytest.raises(AuthError, match="authentication required"):
        resolve_credentials(target_org=None, instance_url=None)
    with pytest.raises(ConfigError, match="API version"):
        resolve_credentials(target_org=None, instance_url="https://example.test", api_version="62")


def test_refresh_requires_a_target_org() -> None:
    creds = resolve_credentials(
        target_org=None,
        instance_url="https://example.test",
        env={"SFSEC_ACCESS_TOKEN": session_token()},
    )
    with pytest.raises(AuthError, match="cannot refresh"):
        refresh_credentials(creds, target_org=None)


class _Text:
    def __init__(self, text: str) -> None:
        self._text = text

    def read(self) -> str:
        return self._text
