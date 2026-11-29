"""sfsec.yaml validation. Unknown keys are an error."""

from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from sfsec.engine.models import Severity
from sfsec.errors import ConfigError

DEFAULT_SENSITIVE_OBJECTS = [
    "Account",
    "Contact",
    "Lead",
    "Case",
    "Opportunity",
    "User",
    "Contract",
    "Order",
    "Asset",
    "Quote",
]


class Thresholds(BaseModel):
    """Numeric thresholds named in the plan. All have defaults."""

    model_config = ConfigDict(extra="forbid")

    max_modify_all_data_users: int = 3
    max_view_all_data_users: int = 5
    inactive_days: int = 90
    privileged_inactive_days: int = 30
    oauth_token_unused_days: int = 90
    cert_expiry_warning_days: int = 30
    failed_login_threshold: int = 10
    session_timeout_max_minutes: int = 120
    min_password_length: int = 12
    sensitive_objects: list[str] = Field(default_factory=lambda: list(DEFAULT_SENSITIVE_OBJECTS))
    max_system_debug: int = 10
    limits_warn_percent: int = 75
    limits_high_percent: int = 90
    apex_chars_warn_percent: int = 80
    apex_chars_high_percent: int = 90
    min_apex_coverage: int = 75
    max_custom_profiles: int = 20
    max_role_depth: int = 10
    max_inactive_validation_rules: int = 10
    many_custom_fields: int = 100
    field_doc_min_fields: int = 10
    obsolete_flow_versions: int = 10
    async_failure_min_jobs: int = 5
    old_api_version: float = 45.0


class RuleSettings(BaseModel):
    """Per-rule enablement and severity overrides."""

    model_config = ConfigDict(extra="forbid")

    disable: list[str] = Field(default_factory=list)
    severity_overrides: dict[str, Severity] = Field(default_factory=dict)


class Suppression(BaseModel):
    """A suppression is active through the expires date, inclusive."""

    model_config = ConfigDict(extra="forbid")

    rule: str
    entity: str | None = None
    reason: str
    expires: date | None = None


class Config(BaseModel):
    """Root config. Every section is optional."""

    model_config = ConfigDict(extra="forbid")

    fail_on: Severity | None = Severity.HIGH
    fail_on_practices: Severity | None = None
    modules: list[str] = Field(default_factory=lambda: ["security", "practices"])
    rules: RuleSettings = Field(default_factory=RuleSettings)
    thresholds: Thresholds = Field(default_factory=Thresholds)
    suppressions: list[Suppression] = Field(default_factory=list)

    @field_validator("fail_on", mode="before")
    @classmethod
    def _fail_on_none(cls, value: object) -> object:
        """`none` disables the threshold. An omitted key stays at the default, high."""
        if isinstance(value, str) and value.strip().lower() == "none":
            return None
        if value is None:
            raise ValueError("fail_on must be critical, high, medium, low, info, or none")
        return value

    @field_validator("fail_on_practices", mode="before")
    @classmethod
    def _practices_fail_on(cls, value: object) -> object:
        """Omitted, null, or `none` leaves the practices threshold off."""
        if value is None:
            return None
        if isinstance(value, str) and value.strip().lower() == "none":
            return None
        return value

    @field_validator("modules")
    @classmethod
    def _modules(cls, value: list[str]) -> list[str]:
        allowed = {"security", "practices"}
        chosen: list[str] = []
        for item in value:
            name = item.strip().lower()
            if name not in allowed:
                raise ValueError("modules must be security, practices, or both")
            if name not in chosen:
                chosen.append(name)
        if not chosen:
            raise ValueError("modules must include security, practices, or both")
        return chosen


def load_config(path: str | Path | None) -> Config:
    """Load YAML config. A missing path yields defaults. Unknown keys raise ConfigError."""
    if path is None:
        return Config()
    file_path = Path(path)
    try:
        raw = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"cannot read config {file_path}: {exc.strerror or exc}") from exc
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as exc:
        raise ConfigError(f"config {file_path} is not valid YAML: {exc}") from exc
    if data is None:
        return Config()
    if not isinstance(data, dict):
        raise ConfigError(f"config {file_path} must be a mapping at the top level")
    try:
        return Config.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(_format_validation(file_path, exc)) from exc


def _format_validation(path: Path, exc: ValidationError) -> str:
    lines = [f"invalid config {path}:"]
    for error in exc.errors():
        loc = ".".join(str(part) for part in error.get("loc", ())) or "<root>"
        if error.get("type") == "extra_forbidden":
            lines.append(
                f"  unknown key '{loc}'. "
                "Expected keys: fail_on, fail_on_practices, modules, rules, thresholds, suppressions "
                "(and the fields nested under those)."
            )
        else:
            lines.append(f"  {loc}: {error.get('msg')}")
    return "\n".join(lines)


def config_from_mapping(data: dict[str, Any]) -> Config:
    """Validate an already-parsed mapping. Used by tests."""
    try:
        return Config.model_validate(data)
    except ValidationError as exc:
        raise ConfigError(_format_validation(Path("<memory>"), exc)) from exc
