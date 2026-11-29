"""Authentication. The access token lives in a SecretStr and is never printed."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from collections.abc import Callable, Mapping
from typing import IO, Any
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, SecretStr, field_serializer

from sfsec.errors import AuthError, ConfigError
from sfsec.scrub import scrub_text

DEFAULT_API_VERSION = "62.0"
SF_TIMEOUT_SECONDS = 60

# Instance URLs. A host matches a suffix exactly or as a subdomain.
# my.salesforce.com, sandbox, scratch, and enhanced domains are covered by salesforce.com.
# Government Cloud uses salesforce.mil and crmforce.mil. China uses sfcrmproducts.cn.
SALESFORCE_HOST_SUFFIXES = (
    "salesforce.com",
    "force.com",
    "salesforce-setup.com",
    "sfcrmproducts.cn",
    "salesforce.mil",
    "cloudforce.com",
    "crmforce.mil",
)

Runner = Callable[..., subprocess.CompletedProcess[str]]
Which = Callable[[str], str | None]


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

    @field_serializer("access_token")
    def _serialize_token(self, _value: SecretStr) -> str:
        """model_dump must not reveal the token, including in debug traces."""
        return "***"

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
    allow_custom_host: bool = False,
    which: Which | None = None,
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
            allow_custom_host=allow_custom_host,
            which=which,
        )
    if instance_url:
        token = _read_token(access_token_stdin=access_token_stdin, stdin=stdin, env=env)
        return credentials_from_token(
            instance_url,
            token,
            api_version=api_version,
            allow_custom_host=allow_custom_host,
        )
    raise AuthError(
        "authentication required: pass --target-org or --instance-url with SFSEC_ACCESS_TOKEN (or --access-token-stdin)"
    )


def credentials_from_cli(
    target_org: str,
    *,
    api_version: str,
    runner: Runner,
    allow_custom_host: bool = False,
    which: Which | None = None,
) -> Credentials:
    """Run sf org display. sfdx is used only when sf is not installed.

    The program path comes from shutil.which so Windows resolves sf.cmd.
    stdout is parsed and never logged: it contains the access token.
    """
    org = validate_target_org(target_org)
    commands = _cli_commands(org, which or shutil.which)
    if not commands:
        raise AuthError("neither sf nor sfdx was found (last missing: sf)")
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
            raise AuthError(f"{_program_name(argv[0])} org display timed out after {SF_TIMEOUT_SECONDS}s") from exc
        except FileNotFoundError:
            continue
        # A non-zero sf exit is an auth failure. Do not fall through to sfdx.
        return _credentials_from_sf_json(
            completed.stdout,
            api_version=api_version,
            program=_program_name(argv[0]),
            allow_custom_host=allow_custom_host,
        )
    raise AuthError("neither sf nor sfdx was found (last missing: sf)")


def refresh_credentials(
    credentials: Credentials,
    *,
    target_org: str | None,
    runner: Runner | None = None,
    allow_custom_host: bool = False,
    which: Which | None = None,
) -> Credentials:
    """Re-run sf org display. Token-only sessions cannot be refreshed."""
    if not target_org:
        raise AuthError("cannot refresh an access token without --target-org")
    return credentials_from_cli(
        target_org,
        api_version=credentials.api_version,
        runner=runner or subprocess.run,
        allow_custom_host=allow_custom_host,
        which=which,
    )


def credentials_from_token(
    instance_url: str,
    token: str,
    *,
    api_version: str,
    allow_custom_host: bool = False,
) -> Credentials:
    """Build credentials from an instance URL and a token that never came from argv."""
    url = validate_instance_url(instance_url, allow_custom_host=allow_custom_host)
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


def _credentials_from_sf_json(
    stdout: str,
    *,
    api_version: str,
    program: str,
    allow_custom_host: bool = False,
) -> Credentials:
    # Warnings may be printed before the JSON object. The token in stdout is never
    # copied into the exception message.
    try:
        payload: Any = _extract_json_object(stdout)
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
        instance_url=validate_instance_url(instance, allow_custom_host=allow_custom_host),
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


def validate_target_org(value: str) -> str:
    """Reject values that would be parsed as a flag or that contain controls."""
    if not value or value.startswith("-") or value != value.strip():
        raise ConfigError("--target-org must be a non-empty alias or username and must not start with '-'")
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise ConfigError("--target-org contains a control character")
    return value


def validate_instance_url(value: str, *, allow_custom_host: bool = False) -> str:
    """https only, no userinfo, no path. Host must be a Salesforce domain unless allowed."""
    parsed = urlsplit(value.strip())
    if parsed.scheme != "https" or not parsed.hostname:
        raise ConfigError("instance URL must be an https URL")
    if parsed.username or parsed.password:
        raise ConfigError("instance URL must not contain credentials")
    if parsed.port not in (None, 443):
        raise ConfigError("instance URL must use port 443")
    host = parsed.hostname.lower().rstrip(".")
    if not allow_custom_host and not salesforce_host(host):
        raise ConfigError(
            "instance URL host is not a Salesforce domain "
            "(salesforce.com, force.com, salesforce-setup.com, sfcrmproducts.cn, "
            "salesforce.mil, cloudforce.com, crmforce.mil). "
            "Pass --allow-custom-host to use another host."
        )
    return f"https://{host}"


def salesforce_host(host: str) -> bool:
    """True when host is a Salesforce instance suffix or a subdomain of one."""
    name = host.lower().rstrip(".")
    return any(name == suffix or name.endswith("." + suffix) for suffix in SALESFORCE_HOST_SUFFIXES)


def _extract_json_object(stdout: str) -> Any:
    text = stdout.lstrip("\ufeff")
    start = text.find("{")
    if start < 0:
        raise json.JSONDecodeError("no object", text, 0)
    payload, _end = json.JSONDecoder().raw_decode(text[start:])
    return payload


def _cli_commands(target_org: str, which: Which) -> list[list[str]]:
    commands: list[list[str]] = []
    sf = which("sf")
    if sf:
        commands.append([sf, "org", "display", "--target-org", target_org, "--json"])
    sfdx = which("sfdx")
    if sfdx:
        commands.append([sfdx, "force:org:display", "--targetusername", target_org, "--json"])
    return commands


def _program_name(path: str) -> str:
    name = path.replace("\\", "/").rsplit("/", 1)[-1]
    if name.lower().endswith(".cmd") or name.lower().endswith(".exe"):
        name = name.rsplit(".", 1)[0]
    return name or path


def _valid_version(value: str) -> bool:
    import re

    return re.fullmatch(r"\d+\.\d+", value) is not None


def make_refresh(
    *,
    target_org: str | None,
    runner: Runner | None = None,
    allow_custom_host: bool = False,
    which: Which | None = None,
) -> Callable[[Credentials], Credentials]:
    """Return a callback the HTTP client uses after a 401."""

    def _refresh(current: Credentials) -> Credentials:
        return refresh_credentials(
            current,
            target_org=target_org,
            runner=runner,
            allow_custom_host=allow_custom_host,
            which=which,
        )

    return _refresh
