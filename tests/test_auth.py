"""Authentication resolution. The sf CLI is replaced with a fake runner."""

from __future__ import annotations

import json
import subprocess

import pytest

from sfsec.auth import credentials_from_cli, refresh_credentials, resolve_credentials, validate_instance_url
from sfsec.errors import AuthError, ConfigError
from tests.conftest import session_token


def _which(name: str) -> str:
    """Keep argv[0] as the bare program name. CI does not have the sf binary."""
    return name


def _completed(stdout: str, returncode: int = 0) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=["sf"], returncode=returncode, stdout=stdout, stderr="")


def _display(**extra: object) -> str:
    token = session_token()
    result = {
        "accessToken": token,
        "instanceUrl": "https://example.my.salesforce.com",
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

    creds = resolve_credentials(
        target_org="scratch",
        instance_url=None,
        api_version="62.0",
        runner=runner,
        which=_which,
    )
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

    creds = credentials_from_cli("scratch", api_version="62.0", runner=runner, which=_which)
    assert creds.user_id == "005USER00000001"

    def failing(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        if argv[0] == "sf":
            return _completed(json.dumps({"status": 1, "message": "no such org", "result": {}}), returncode=1)
        raise AssertionError("sfdx should not run after sf exits")

    with pytest.raises(AuthError, match="no such org"):
        credentials_from_cli("scratch", api_version="62.0", runner=failing, which=_which)


def test_neither_binary_and_timeout() -> None:
    def missing(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError(argv[0])

    with pytest.raises(AuthError, match="neither sf nor sfdx"):
        credentials_from_cli("scratch", api_version="62.0", runner=missing, which=_which)

    def slow(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(argv, 60)

    with pytest.raises(AuthError, match="timed out"):
        credentials_from_cli("scratch", api_version="62.0", runner=slow, which=_which)


def test_token_inputs_and_mutual_exclusion() -> None:
    with pytest.raises(ConfigError, match="not both"):
        resolve_credentials(target_org="scratch", instance_url="https://example.test", api_version="62.0")
    with pytest.raises(ConfigError, match="https"):
        resolve_credentials(target_org=None, instance_url="http://example.test", env={"SFSEC_ACCESS_TOKEN": "x"})
    with pytest.raises(AuthError, match="SFSEC_ACCESS_TOKEN"):
        resolve_credentials(target_org=None, instance_url="https://example.test", env={})
    creds = resolve_credentials(
        target_org=None,
        instance_url="https://example.my.salesforce.com/extra",
        env={"SFSEC_ACCESS_TOKEN": session_token()},
    )
    assert creds.instance_url == "https://example.my.salesforce.com"
    assert creds.reveal_token() == session_token()
    stdin = resolve_credentials(
        target_org=None,
        instance_url="https://example.my.salesforce.com",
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
        instance_url="https://example.my.salesforce.com",
        env={"SFSEC_ACCESS_TOKEN": session_token()},
    )
    with pytest.raises(AuthError, match="cannot refresh"):
        refresh_credentials(creds, target_org=None)


class _Text:
    def __init__(self, text: str) -> None:
        self._text = text

    def read(self) -> str:
        return self._text


def test_target_org_rejects_flags_and_controls() -> None:
    for value in ("-org", "--target-org", "bad\norg", "bad\x1borg", "  scratch"):
        with pytest.raises(ConfigError):
            credentials_from_cli(value, api_version="62.0", runner=lambda *_a, **_k: _completed("{}"), which=_which)


def test_warnings_before_json_are_ignored_and_stdout_is_not_in_the_error() -> None:
    token = session_token()

    def runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return _completed(" » Warning: update available\n" + _display())

    creds = credentials_from_cli("scratch", api_version="62.0", runner=runner, which=_which)
    assert creds.reveal_token() == token

    def garbage(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return _completed(f"not json {token}")

    with pytest.raises(AuthError, match="non-JSON") as caught:
        credentials_from_cli("scratch", api_version="62.0", runner=garbage, which=_which)
    assert token not in str(caught.value)


def test_which_resolves_windows_sf_cmd() -> None:
    seen: list[str] = []

    def runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        seen.append(argv[0])
        return _completed(_display())

    def which(name: str) -> str | None:
        if name == "sf":
            return r"C:\Program Files\sf\sf.cmd"
        return None

    credentials_from_cli("scratch", api_version="62.0", runner=runner, which=which)
    assert seen == [r"C:\Program Files\sf\sf.cmd"]


def test_instance_url_allowlist_strips_paths_and_rejects_userinfo() -> None:
    assert validate_instance_url("https://acme.my.salesforce.com/services") == "https://acme.my.salesforce.com"
    assert validate_instance_url("https://acme.sandbox.my.salesforce.com") == "https://acme.sandbox.my.salesforce.com"
    assert validate_instance_url("https://acme.scratch.my.salesforce.com") == "https://acme.scratch.my.salesforce.com"
    assert validate_instance_url("https://acme.my.salesforce.mil") == "https://acme.my.salesforce.mil"
    assert validate_instance_url("https://acme.lightning.force.com") == "https://acme.lightning.force.com"
    assert validate_instance_url("https://acme.cloudforce.com") == "https://acme.cloudforce.com"
    assert validate_instance_url("https://acme.my.sfcrmproducts.cn") == "https://acme.my.sfcrmproducts.cn"
    assert validate_instance_url("https://acme.my.salesforce-setup.com") == "https://acme.my.salesforce-setup.com"
    assert validate_instance_url("https://acme.crmforce.mil") == "https://acme.crmforce.mil"
    with pytest.raises(ConfigError, match="not a Salesforce"):
        validate_instance_url("https://example.test")
    with pytest.raises(ConfigError, match="credentials"):
        validate_instance_url("https://user:secret@acme.my.salesforce.com")
    allowed = validate_instance_url("https://example.test/extra", allow_custom_host=True)
    assert allowed == "https://example.test"
