"""Output permissions, atomic writes, snapshot caps, and interrupt handling."""

from __future__ import annotations

import os
import sys
from types import SimpleNamespace

import pytest

from sfsec.cli import main
from sfsec.client.http import MetadataReadResult
from sfsec.collect.datasets.metadata import MetadataDataset
from sfsec.errors import ConfigError, SalesforceApiError, SnapshotError
from sfsec.logging import install_safe_traceback
from sfsec.snapshot import load_snapshot, prepare_output_dir, write_private_text
from tests.conftest import session_token


def test_output_dir_mode_refuses_symlinks_and_nonempty(tmp_path) -> None:
    created = prepare_output_dir(tmp_path / "reports", overwrite=False)
    assert created.stat().st_mode & 0o777 == 0o700
    (created / "kept.txt").write_text("keep", encoding="utf-8")
    with pytest.raises(ConfigError, match="--overwrite"):
        prepare_output_dir(created, overwrite=False)
    prepare_output_dir(created, overwrite=True)
    link = tmp_path / "linked"
    link.symlink_to(created)
    with pytest.raises(ConfigError, match="symlink"):
        prepare_output_dir(link, overwrite=True)


def test_private_write_works_without_os_fchmod(tmp_path, monkeypatch) -> None:
    """Windows before Python 3.13 has no os.fchmod. The write must not depend on it."""
    monkeypatch.delattr(os, "fchmod", raising=False)
    target = tmp_path / "report.json"
    write_private_text(target, "hello")
    assert target.read_text(encoding="utf-8") == "hello"
    assert target.stat().st_mode & 0o777 == 0o600
    assert [path.name for path in tmp_path.iterdir()] == ["report.json"]


def test_private_write_is_atomic_mode_0600_and_refuses_symlinks(tmp_path, monkeypatch) -> None:
    target = tmp_path / "report.json"
    write_private_text(target, "hello")
    assert target.read_text(encoding="utf-8") == "hello"
    assert target.stat().st_mode & 0o777 == 0o600
    link = tmp_path / "via-link"
    link.symlink_to(target)
    with pytest.raises(ConfigError, match="symlink"):
        write_private_text(link, "replaced")
    assert target.read_text(encoding="utf-8") == "hello"

    def interrupt(*_args: object, **_kwargs: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(os, "replace", interrupt)
    with pytest.raises(KeyboardInterrupt):
        write_private_text(target, "partial")
    assert target.read_text(encoding="utf-8") == "hello"
    assert list(tmp_path.glob(".sfsec-*")) == []


def test_snapshot_size_cap_symlink_and_unexpected_type(tmp_path) -> None:
    huge = tmp_path / "huge.json"
    huge.write_text('{"schema_version": 1}', encoding="utf-8")
    with pytest.raises(SnapshotError, match="cap"):
        load_snapshot(huge, max_bytes=4)
    listed = tmp_path / "list.json"
    listed.write_text("[1]", encoding="utf-8")
    with pytest.raises(SnapshotError, match="JSON object"):
        load_snapshot(listed)
    link = tmp_path / "link.json"
    link.symlink_to(listed)
    with pytest.raises(SnapshotError, match="symlink"):
        load_snapshot(link)


def test_ctrl_c_exits_130(monkeypatch: pytest.MonkeyPatch) -> None:
    previous = sys.excepthook
    monkeypatch.setattr(sys, "argv", ["sfsec"])

    def boom(*_args: object, **_kwargs: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr("sfsec.cli.cli", boom)
    try:
        with pytest.raises(SystemExit) as caught:
            main()
        assert caught.value.code == 130
    finally:
        sys.excepthook = previous


def test_traceback_hides_locals_and_scrubs_the_token(capsys: pytest.CaptureFixture[str]) -> None:
    previous = sys.excepthook
    try:
        install_safe_traceback()
        token = session_token()

        def boom() -> None:
            access_token = token  # noqa: F841
            raise RuntimeError(f"Bearer {token}")

        try:
            boom()
        except RuntimeError:
            sys.excepthook(*sys.exc_info())
        captured = capsys.readouterr()
        assert token not in captured.err
        assert token not in captured.out
        assert "Bearer ***" in captured.err
    finally:
        sys.excepthook = previous


def test_one_bad_metadata_chunk_keeps_the_rest() -> None:
    dataset = MetadataDataset(
        "profiles_metadata",
        "Profile",
        "View Setup and Configuration",
        full_names=("Good", "Bad"),
    )

    class Stub:
        def metadata_read_detailed(self, metadata_type: str, names: list[str]) -> MetadataReadResult:
            assert metadata_type == "Profile"
            return MetadataReadResult(
                records=[{"fullName": "Good", "loginIpRanges": []}],
                failed_names=["Bad"],
                error=SalesforceApiError(500, "SOAP_FAULT", "chunk failed"),
            )

    kept = dataset.collect(Stub(), SimpleNamespace(max_records=100))  # type: ignore[arg-type]
    assert kept.status == "ok"
    assert [row["fullName"] for row in kept.records] == ["Good"]
    assert kept.failures == ["Bad"]
    assert kept.failed_names == ["Bad:SOAP_FAULT"]
    assert kept.reason is not None and "Bad" in kept.reason

    class AllFail:
        def metadata_read_detailed(self, metadata_type: str, names: list[str]) -> MetadataReadResult:
            return MetadataReadResult(
                records=[],
                failed_names=list(names),
                error=SalesforceApiError(500, "SOAP_FAULT", "all failed"),
            )

    failed = dataset.collect(AllFail(), SimpleNamespace(max_records=100))  # type: ignore[arg-type]
    assert failed.status == "error"
    assert failed.failures == ["Good", "Bad"]
    assert failed.failed_names == ["Good:SOAP_FAULT", "Bad:SOAP_FAULT"]
