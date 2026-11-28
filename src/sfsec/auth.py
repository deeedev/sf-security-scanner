"""Authentication. The access token lives in a SecretStr and is never printed."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Callable, Mapping
from typing import IO, Any

from pydantic import BaseModel, ConfigDict, SecretStr

from sfsec.errors import AuthError, ConfigError
from sfsec.scrub import scrub_text

DEFAULT_API_VERSION = "62.0"
SF_TIMEOUT_SECONDS = 60

Runner = Callable[..., subprocess.CompletedProcess[str]]


class Credentials(BaseModel):
    """Connection details. str() and repr() omit the access token."""

    model_config = ConfigDict(extra="forbid")

    access_token: SecretStr
    instance_url: str
    api_version: str
    username: str | None = None
    user_id: str | None = None
    org_id: str | None = None

    def reveal_token(self) -> str:
        """Return the token for the Authorization header. Do not log the result."""
        return self.access_token.get_secret_value()

    def _public(self) -> str:
        return (
            "Credentials("
            f"instance_url={self.instance_url!r}, "
            f"api_version={self.api_version!r}, "
            f"username={self.username!r}, "
            f"user_id={self.user_id!r}, "
            f"org_id={self.org_id!r})"
        )

    def __str__(self) -> str:
        return self._public()

    def __repr__(self) -> str:
        return self._public()


def resolve_credentials(
    *,
    target_org: str | None,
    instance_url: str | None,
    api_version: str = DEFAULT_API_VERSION,
    access_token_stdin: bool = False,
    stdin: IO[str] | None = None,
    env: Mapping[str, str] | None = None,
    runner: Runner | None = None,
) -> Credentials:
    """Resolve credentials. --target-org and --instance-url are mutually exclusive."""
    if not _valid_version(api_version):
        raise ConfigError(f"invalid API version {api_version!r}; expected MAJOR.MINOR")
    if target_org and instance_url:
        raise ConfigError("pass either --target-org or --instance-url, not both")
    if target_org:
        return credentials_from_cli(
            target_org,
            api_version=api_version,
            runner=runner or subprocess.run,
        )
    if instance_url:
        token = _read_token(access_token_stdin=access_token_stdin, stdin=stdin, env=env)
        return credentials_from_token(instance_url, token, api_version=api_version)
    raise AuthError(
        "authentication required: pass --target-org or --instance-url with SFSEC_ACCESS_TOKEN (or --access-token-stdin)"
    )


def credentials_from_cli(
    target_org: str,
    *,
    api_version: str,
    runner: Runner,
) -> Credentials:
    """Run sf org display, falling back to sfdx only when sf is not installed."""
    commands = [
        ["sf", "org", "display", "--target-org", target_org, "--json"],
        ["sfdx", "force:org:display", "--targetusername", target_org, "--json"],
    ]
    last_missing = "sf"
    for argv in commands:
        try:
            completed = runner(
                argv,
                capture_output=True,
                text=True,
                timeout=SF_TIMEOUT_SECONDS,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise AuthError(f"{argv[0]} org display timed out after {SF_TIMEOUT_SECONDS}s") from exc
        except FileNotFoundError:
            last_missing = argv[0]
            continue
        return _credentials_from_sf_json(completed.stdout, api_version=api_version, program=argv[0])
    raise AuthError(f"neither sf nor sfdx was found (last missing: {last_missing})")


def refresh_credentials(
    credentials: Credentials,
    *,
    target_org: str | None,
    runner: Runner | None = None,
) -> Credentials:
    """Re-run sf org display. Token-only sessions cannot be refreshed."""
    if not target_org:
        raise AuthError("cannot refresh an access token without --target-org")
    return credentials_from_cli(
        target_org,
        api_version=credentials.api_version,
        runner=runner or subprocess.run,
    )


def credentials_from_token(instance_url: str, token: str, *, api_version: str) -> Credentials:
    """Build credentials from an instance URL and a token that never came from argv."""
    url = _validate_instance_url(instance_url)
    if not token:
        raise AuthError("access token is empty")
    return Credentials(
        access_token=SecretStr(token),
        instance_url=url,
        api_version=api_version,
    )


def _read_token(
    *,
    access_token_stdin: bool,
    stdin: IO[str] | None,
    env: Mapping[str, str] | None,
) -> str:
    if access_token_stdin:
        stream = stdin if stdin is not None else sys.stdin
        token = stream.read().strip()
        if not token:
            raise AuthError("--access-token-stdin was set but stdin was empty")
        return token
    source = env if env is not None else os.environ
    token = source.get("SFSEC_ACCESS_TOKEN", "").strip()
    if not token:
        raise AuthError("set SFSEC_ACCESS_TOKEN or pass --access-token-stdin")
    return token


def _credentials_from_sf_json(stdout: str, *, api_version: str, program: str) -> Credentials:
    text = stdout.lstrip("\ufeff").strip()
    try:
        payload: Any = json.loads(text) if text else None
    except json.JSONDecodeError as exc:
        raise AuthError(f"{program} org display returned non-JSON output") from exc
    if not isinstance(payload, dict):
        raise AuthError(f"{program} org display returned an unexpected payload")
    status = payload.get("status", 0)
    result = payload.get("result")
    if status not in (0, None) or not isinstance(result, dict):
        message = payload.get("message") or payload.get("name") or f"{program} org display failed"
        secret = result.get("accessToken") if isinstance(result, dict) else None
        secrets = (secret,) if isinstance(secret, str) else ()
        raise AuthError(scrub_text(str(message), secrets))
    token = result.get("accessToken")
    instance = result.get("instanceUrl")
    if not isinstance(token, str) or not token or not isinstance(instance, str) or not instance:
        raise AuthError(f"{program} org display result is missing accessToken or instanceUrl")
    username = result.get("username") if isinstance(result.get("username"), str) else None
    user_id, org_id = _ids_from_display(result)
    # --api-version is the requested version. sf's own apiVersion is not used;
    # connect negotiates it down to the org maximum.
    return Credentials(
        access_token=SecretStr(token),
        instance_url=_validate_instance_url(instance),
        api_version=api_version,
        username=username,
        user_id=user_id,
        org_id=org_id,
    )


def _ids_from_display(result: dict[str, Any]) -> tuple[str | None, str | None]:
    """sf org display `id` is the org id. A 005 id, or userId, is the user."""
    raw_id = result.get("id")
    user_id = result.get("userId") if isinstance(result.get("userId"), str) else None
    org_id = result.get("orgId") if isinstance(result.get("orgId"), str) else None
    if isinstance(raw_id, str):
        if raw_id.startswith("005") and user_id is None:
            user_id = raw_id
        elif raw_id.startswith("00D"):
            org_id = org_id or raw_id
    return user_id, org_id


def _validate_instance_url(value: str) -> str:
    from urllib.parse import urlsplit

    parsed = urlsplit(value.strip())
    if parsed.scheme != "https" or not parsed.netloc:
        raise ConfigError("instance URL must be an https URL")
    return f"https://{parsed.netloc}"


def _valid_version(value: str) -> bool:
    import re

    return re.fullmatch(r"\d+\.\d+", value) is not None


def make_refresh(
    *,
    target_org: str | None,
    runner: Runner | None = None,
) -> Callable[[Credentials], Credentials]:
    """Return a callback the HTTP client uses after a 401."""

    def _refresh(current: Credentials) -> Credentials:
        return refresh_credentials(current, target_org=target_org, runner=runner)

    return _refresh
