"""Snapshot schema v1. Load refuses a newer major version."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from sfsec.errors import ConfigError, SnapshotError

DEFAULT_MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024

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
    deep: bool = False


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
    # Bare full names a metadata read could not fetch. Omitted from JSON when empty.
    failures: list[str] = Field(default_factory=list)
    # ``fullName:ERROR_CODE`` for those reads. Rules treat a non-empty list as partial data.
    failed_names: list[str] = Field(default_factory=list)


class Snapshot(BaseModel):
    """The collect-phase artifact. Analysis is a pure function of this plus config."""

    model_config = ConfigDict(extra="forbid")

    schema_version: int = SCHEMA_VERSION
    meta: SnapshotMeta
    datasets: dict[str, DatasetSnapshot]


def load_snapshot(path: str | Path, *, max_bytes: int | None = None) -> Snapshot:
    """Load and validate a snapshot. schema_version newer than 1 is refused.

    ``max_bytes`` defaults to 64 MiB, or ``SFSEC_MAX_SNAPSHOT_BYTES`` when that
    environment variable is a positive integer. The file is not parsed when it
    is larger than the cap. Unexpected JSON types become SnapshotError.
    """
    file_path = Path(path)
    if file_path.is_symlink():
        raise SnapshotError(f"refusing to read snapshot through a symlink: {file_path}")
    limit = _snapshot_limit(max_bytes)
    try:
        size = file_path.stat().st_size
    except OSError as exc:
        raise SnapshotError(f"cannot read snapshot {file_path}: {exc.strerror or exc}") from exc
    if size > limit:
        raise SnapshotError(f"snapshot {file_path} is {size} bytes; the cap is {limit}")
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
    datasets = payload.get("datasets")
    if isinstance(datasets, dict):
        for dataset in datasets.values():
            if not isinstance(dataset, dict):
                continue
            if not dataset.get("failures"):
                dataset.pop("failures", None)
            if not dataset.get("failed_names"):
                dataset.pop("failed_names", None)
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def prepare_output_dir(path: str | Path, *, overwrite: bool) -> Path:
    """Create the report directory mode 0700, or refuse a symlink or a non-empty directory.

    Ancestor directories are created with the process umask and are not chmodded,
    so a path under the home directory does not lock the user out of their home.
    """
    directory = Path(path)
    if _is_symlink(directory):
        raise ConfigError(f"refusing to write through symlink {directory}")
    if directory.exists():
        if not directory.is_dir():
            raise ConfigError(f"{directory} exists and is not a directory")
        if any(directory.iterdir()) and not overwrite:
            raise ConfigError(f"{directory} is not empty; pass --overwrite to replace its reports")
        directory.chmod(0o700)
        return directory
    directory.parent.mkdir(parents=True, exist_ok=True)
    directory.mkdir(mode=0o700)
    directory.chmod(0o700)
    return directory


def write_snapshot(path: str | Path, snapshot: Snapshot) -> None:
    """Write a snapshot with mode 0600 so org configuration is not world-readable."""
    write_private_text(path, snapshot_json(snapshot))


def write_private_text(path: str | Path, text: str) -> None:
    """Write text atomically with mode 0600. A symlink destination is refused."""
    _write_private(Path(path), text)


def _write_private(path: Path, text: str) -> None:
    """Write via a temp file in the same directory, then os.replace.

    An interrupt before the replace leaves the previous file untouched and
    deletes the temp file. mkstemp creates the temp file with O_EXCL and mode
    0600. The destination and its parent are rejected when they are symlinks,
    so the replace cannot follow one. ``os.fchmod`` is missing on Windows before
    Python 3.13; there the mkstemp mode and the final chmod apply.
    """
    if _is_symlink(path):
        raise ConfigError(f"refusing to write through symlink {path}")
    parent = path.parent
    if _is_symlink(parent):
        raise ConfigError(f"refusing to write through symlink {parent}")
    parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".sfsec-", suffix=".tmp", dir=parent)
    tmp = Path(tmp_name)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        if _is_symlink(path):
            raise ConfigError(f"refusing to write through symlink {path}")
        os.replace(tmp, path)  # noqa: PTH105 - Path.replace bypasses os.replace on 3.10, breaking interrupt tests
        path.chmod(0o600)
    except BaseException:
        if tmp.exists():
            tmp.unlink()
        raise


def _snapshot_limit(explicit: int | None) -> int:
    if explicit is not None:
        if explicit < 1:
            raise SnapshotError("max snapshot bytes must be at least 1")
        return explicit
    raw = os.environ.get("SFSEC_MAX_SNAPSHOT_BYTES", "").strip()
    if raw.isdigit() and int(raw) >= 1:
        return int(raw)
    return DEFAULT_MAX_SNAPSHOT_BYTES


def _is_symlink(path: Path) -> bool:
    # lexists is not required: is_symlink is false when the path is missing.
    return path.is_symlink()
