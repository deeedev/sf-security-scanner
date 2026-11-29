"""Config validation and snapshot schema checks."""

from __future__ import annotations

from pathlib import Path

import pytest

from sfsec.config import Config, load_config
from sfsec.engine.models import Severity
from sfsec.errors import ConfigError, SnapshotError
from sfsec.snapshot import load_snapshot

ROOT = Path(__file__).resolve().parents[1]


def test_example_config_loads() -> None:
    config = load_config(ROOT / "sfsec.example.yaml")
    assert config.fail_on == Severity.HIGH
    assert config.thresholds.max_modify_all_data_users == 3
    assert config.suppressions[0].rule == "PRIV-001"
    assert config.suppressions[0].expires is not None


def test_unknown_key_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "sfsec.yaml"
    path.write_text("fail_on: high\nextra: true\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="unknown"):
        load_config(path)


def test_defaults_when_path_is_missing() -> None:
    assert load_config(None).fail_on == Severity.HIGH
    assert Config().rules.disable == []


def test_fail_on_none_disables_and_null_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "sfsec.yaml"
    path.write_text("fail_on: none\n", encoding="utf-8")
    assert load_config(path).fail_on is None
    omitted = tmp_path / "omit.yaml"
    omitted.write_text("rules:\n  disable: []\n", encoding="utf-8")
    assert load_config(omitted).fail_on == Severity.HIGH
    blank = tmp_path / "blank.yaml"
    blank.write_text("fail_on:\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="fail_on"):
        load_config(blank)


def test_snapshot_refuses_other_schema_versions(tmp_path: Path) -> None:
    source = ROOT / "tests" / "fixtures" / "snapshots" / "hardened_org.json"
    payload = source.read_text(encoding="utf-8")
    newer = tmp_path / "new.json"
    newer.write_text(payload.replace('"schema_version": 1', '"schema_version": 2', 1), encoding="utf-8")
    older = tmp_path / "old.json"
    older.write_text(payload.replace('"schema_version": 1', '"schema_version": 0', 1), encoding="utf-8")
    with pytest.raises(SnapshotError, match="newer"):
        load_snapshot(newer)
    with pytest.raises(SnapshotError, match="older"):
        load_snapshot(older)
