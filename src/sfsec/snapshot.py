"""Snapshot schema v1. Load refuses a newer major version."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from sfsec.errors import SnapshotError

SCHEMA_VERSION = 1

DatasetStatus = Literal["ok", "unavailable", "error", "skipped"]
DatasetSource = Literal["rest", "tooling", "metadata"]


class OrgInfo(BaseModel):
    """Org identity copied from the organization dataset. No tokens."""

    model_config = ConfigDict(extra="forbid")

    id: str | None = None
    name: str | None = None
    edition: str | None = None
    is_sandbox: bool | None = None
    instance: str | None = None
    namespace: str | None = None


class ScanningUserInfo(BaseModel):
    """Capability flags for the user who ran the collection."""

    model_config = ConfigDict(extra="forbid")

    id: str | None = None
    username: str | None = None
    profile: str | None = None
    has_modify_all_data: bool = False
    has_view_setup: bool = False
    has_manage_mfa_api: bool = False


class SnapshotOptions(BaseModel):
    """Collection switches that change what the snapshot contains."""

    model_config = ConfigDict(extra="forbid")

    include_source: bool = True
    redact_pii: bool = False


class SnapshotMeta(BaseModel):
    """Scan metadata. collected_at is the clock rules use unless a test injects one."""

    model_config = ConfigDict(extra="forbid")

    tool_version: str
    api_version: str
    collected_at: str
    org: OrgInfo
    scanning_user: ScanningUserInfo
    api_calls: int = 0
    options: SnapshotOptions


class DatasetSnapshot(BaseModel):
    """One collected dataset. records contain only declared fields."""

    model_config = ConfigDict(extra="forbid")

    status: DatasetStatus
    reason: str | None = None
    source: DatasetSource
    query: str | None = None
    missing_fields: list[str] = Field(default_factory=list)
    truncated: bool = False
    records: list[dict[str, Any]] = Field(default_factory=list)


class Snapshot(BaseModel):
    """The collect-phase artifact. Analysis is a pure function of this plus config."""

    model_config = ConfigDict(extra="forbid")

    schema_version: int = SCHEMA_VERSION
    meta: SnapshotMeta
    datasets: dict[str, DatasetSnapshot]


def load_snapshot(path: str | Path) -> Snapshot:
    """Load and validate a snapshot. schema_version newer than 1 is refused."""
    file_path = Path(path)
    try:
        raw = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SnapshotError(f"cannot read snapshot {file_path}: {exc.strerror or exc}") from exc
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SnapshotError(f"snapshot {file_path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise SnapshotError(f"snapshot {file_path} must be a JSON object")
    version = data.get("schema_version")
    if not isinstance(version, int):
        raise SnapshotError(f"snapshot {file_path} is missing an integer schema_version")
    if version > SCHEMA_VERSION:
        raise SnapshotError(f"snapshot schema_version {version} is newer than this sfsec (supports {SCHEMA_VERSION})")
    if version < SCHEMA_VERSION:
        raise SnapshotError(f"snapshot schema_version {version} is older than this sfsec (supports {SCHEMA_VERSION})")
    try:
        return Snapshot.model_validate(data)
    except Exception as exc:
        raise SnapshotError(f"snapshot {file_path} does not match schema v{SCHEMA_VERSION}: {exc}") from exc


def snapshot_json(snapshot: Snapshot) -> str:
    """Canonical snapshot JSON. Keys are sorted so writes are deterministic."""
    payload = snapshot.model_dump(mode="json")
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def write_snapshot(path: str | Path, snapshot: Snapshot) -> None:
    """Write a snapshot with mode 0600 so org configuration is not world-readable."""
    file_path = Path(path)
    file_path.parent.mkdir(parents=True, exist_ok=True)
    text = snapshot_json(snapshot)
    _write_private(file_path, text)


def write_private_text(path: str | Path, text: str) -> None:
    """Write text with mode 0600. Reports contain the same org data as snapshots."""
    file_path = Path(path)
    file_path.parent.mkdir(parents=True, exist_ok=True)
    _write_private(file_path, text)


def _write_private(path: Path, text: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(path, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            fd = -1
    finally:
        if fd != -1:
            os.close(fd)
    os.chmod(path, 0o600)
