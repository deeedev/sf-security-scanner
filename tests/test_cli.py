"""CLI commands over fixtures and a mocked org."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest
import respx
from click.testing import CliRunner
from tests.conftest import session_token
from tests.fake_org import INSTANCE, FakeOrg

from sfsec.cli import cli
from sfsec.report.json_report import load_report

ROOT = Path(__file__).parent / "fixtures" / "snapshots"
RUNNER = CliRunner()


def test_version_rules_and_analyze_exits() -> None:
    version = RUNNER.invoke(cli, ["version"])
    assert version.exit_code == 0
    assert "sfsec 0.1.0" in version.output
    listed = RUNNER.invoke(cli, ["rules", "list"])
    assert listed.exit_code == 0
    assert "PRIV-001" in listed.output
    shown = RUNNER.invoke(cli, ["rules", "show", "SESS-006"])
    assert shown.exit_code == 0
    assert "CSRF" in shown.output
    missing = RUNNER.invoke(cli, ["rules", "show", "NO-SUCH"])
    assert missing.exit_code == 2
    insecure = RUNNER.invoke(
        cli, ["analyze", str(ROOT / "insecure_org.json"), "--format", "console", "--fail-on", "high"]
    )
    assert insecure.exit_code == 1
    hardened = RUNNER.invoke(cli, ["analyze", str(ROOT / "hardened_org.json"), "--format", "console"])
    assert hardened.exit_code == 0
    quiet = RUNNER.invoke(cli, ["--quiet", "analyze", str(ROOT / "hardened_org.json"), "--format", "console"])
    assert quiet.exit_code == 0
    assert quiet.output.strip().startswith("score=100 grade=A")


def test_bad_config_and_fail_on_new(tmp_path: Path) -> None:
    config = tmp_path / "bad.yaml"
    config.write_text("not_a_key: 1\n", encoding="utf-8")
    bad = RUNNER.invoke(
        cli, ["analyze", str(ROOT / "hardened_org.json"), "--config", str(config), "--format", "console"]
    )
    assert bad.exit_code == 2
    first = tmp_path / "hardened.json"
    wrote = RUNNER.invoke(
        cli,
        ["analyze", str(ROOT / "hardened_org.json"), "--format", "json", "--out", str(first)],
    )
    assert wrote.exit_code == 0
    assert first.stat().st_mode & 0o777 == 0o600
    same = RUNNER.invoke(
        cli,
        [
            "analyze",
            str(ROOT / "hardened_org.json"),
            "--format",
            "console",
            "--baseline",
            str(first),
            "--fail-on-new",
        ],
    )
    assert same.exit_code == 0
    drifted = RUNNER.invoke(
        cli,
        [
            "analyze",
            str(ROOT / "insecure_org.json"),
            "--format",
            "console",
            "--baseline",
            str(first),
            "--fail-on-new",
            "--fail-on",
            "high",
        ],
    )
    assert drifted.exit_code == 1
    report = load_report(str(first))
    assert report.score.grade == "A"


def test_fail_on_new_requires_baseline() -> None:
    result = RUNNER.invoke(cli, ["analyze", str(ROOT / "hardened_org.json"), "--fail-on-new", "--format", "console"])
    assert result.exit_code == 2


def test_collect_and_doctor_use_the_mock(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SFSEC_ACCESS_TOKEN", session_token())
    destination = tmp_path / "snap.json"
    org = FakeOrg()
    with respx.mock(assert_all_called=False) as router:
        router.route(url__startswith=INSTANCE).mock(side_effect=org.handle)
        collected = RUNNER.invoke(
            cli,
            [
                "collect",
                "--instance-url",
                INSTANCE,
                "--out",
                str(destination),
                "--api-version",
                "62.0",
            ],
        )
    assert collected.exit_code == 0, collected.output
    assert destination.stat().st_mode & 0o777 == 0o600
    payload = json.loads(destination.read_text(encoding="utf-8"))
    assert session_token() not in destination.read_text(encoding="utf-8")
    assert payload["schema_version"] == 1
    with respx.mock(assert_all_called=False) as router:
        router.route(url__startswith=INSTANCE).mock(side_effect=org.handle)
        doctor = RUNNER.invoke(cli, ["doctor", "--instance-url", INSTANCE, "--api-version", "62.0"])
    assert doctor.exit_code == 0, doctor.output
    assert "Connected:" in doctor.output
    refused = RUNNER.invoke(cli, ["doctor"])
    assert refused.exit_code == 2


def test_collect_strict_exits_3(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SFSEC_ACCESS_TOKEN", session_token())
    destination = tmp_path / "snap.json"
    org = FakeOrg(fail_sobject="TenantSecret")
    with respx.mock(assert_all_called=False) as router:
        router.route(url__startswith=INSTANCE).mock(side_effect=org.handle)
        result = RUNNER.invoke(
            cli,
            ["collect", "--instance-url", INSTANCE, "--out", str(destination), "--strict"],
        )
    assert result.exit_code == 3


def test_unsupported_format_is_usage() -> None:
    result = RUNNER.invoke(cli, ["analyze", str(ROOT / "hardened_org.json"), "--format", "html"])
    assert result.exit_code == 2


def test_auth_token_never_printed(monkeypatch: pytest.MonkeyPatch) -> None:
    token = session_token()
    monkeypatch.setenv("SFSEC_ACCESS_TOKEN", token)

    def boom(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text=f"leaked {token}")

    with respx.mock(assert_all_called=False) as router:
        router.route(url__startswith=INSTANCE).mock(side_effect=boom)
        result = RUNNER.invoke(cli, ["--debug", "doctor", "--instance-url", INSTANCE])
    assert result.exit_code == 2
    assert token not in result.output
    assert token not in result.stderr
