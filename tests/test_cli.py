"""CLI commands over fixtures and a mocked org."""

from __future__ import annotations

import json
import sys
import webbrowser
from pathlib import Path

import httpx
import pytest
import respx
from click.testing import CliRunner

from sfsec.cli import cli, main, open_html_report
from sfsec.report.json_report import load_report
from tests.conftest import session_token
from tests.fake_org import INSTANCE, FakeOrg

ROOT = Path(__file__).parent / "fixtures" / "snapshots"
RUNNER = CliRunner()


def test_version_rules_and_analyze_exits() -> None:
    version = RUNNER.invoke(cli, ["version"])
    assert version.exit_code == 0
    assert "sfsec 0.3.1" in version.output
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
    disabled = RUNNER.invoke(
        cli,
        ["analyze", str(ROOT / "insecure_org.json"), "--fail-on", "none", "--fail-on-new", "--format", "console"],
    )
    assert disabled.exit_code == 2


def test_default_fail_on_is_high_and_none_disables(tmp_path: Path) -> None:
    """No flag and no config fail_on uses high. --fail-on none and config none do not fail."""
    default = RUNNER.invoke(cli, ["analyze", str(ROOT / "insecure_org.json"), "--format", "console"])
    assert default.exit_code == 1
    disabled = RUNNER.invoke(
        cli, ["analyze", str(ROOT / "insecure_org.json"), "--format", "console", "--fail-on", "none"]
    )
    assert disabled.exit_code == 0
    config = tmp_path / "sfsec.yaml"
    config.write_text("fail_on: none\n", encoding="utf-8")
    from_config = RUNNER.invoke(
        cli,
        ["analyze", str(ROOT / "insecure_org.json"), "--format", "console", "--config", str(config)],
    )
    assert from_config.exit_code == 0
    overridden = RUNNER.invoke(
        cli,
        [
            "analyze",
            str(ROOT / "insecure_org.json"),
            "--format",
            "console",
            "--config",
            str(config),
            "--fail-on",
            "high",
        ],
    )
    assert overridden.exit_code == 1
    omitted = tmp_path / "omit.yaml"
    omitted.write_text("{}\n", encoding="utf-8")
    still_high = RUNNER.invoke(
        cli,
        ["analyze", str(ROOT / "insecure_org.json"), "--format", "console", "--config", str(omitted)],
    )
    assert still_high.exit_code == 1
    critical = tmp_path / "critical.yaml"
    critical.write_text("fail_on: critical\n", encoding="utf-8")
    # The flag replaces the config value.
    medium = RUNNER.invoke(
        cli,
        [
            "analyze",
            str(ROOT / "hardened_org.json"),
            "--format",
            "console",
            "--config",
            str(critical),
            "--fail-on",
            "none",
        ],
    )
    assert medium.exit_code == 0
    baseline = tmp_path / "base.json"
    wrote = RUNNER.invoke(
        cli,
        ["analyze", str(ROOT / "hardened_org.json"), "--format", "json", "--out", str(baseline), "--fail-on", "none"],
    )
    assert wrote.exit_code == 0
    new_but_disabled = RUNNER.invoke(
        cli,
        [
            "analyze",
            str(ROOT / "insecure_org.json"),
            "--format",
            "console",
            "--baseline",
            str(baseline),
            "--fail-on-new",
            "--fail-on",
            "none",
        ],
    )
    assert new_but_disabled.exit_code == 0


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
                "--allow-custom-host",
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
        doctor = RUNNER.invoke(
            cli, ["doctor", "--instance-url", INSTANCE, "--allow-custom-host", "--api-version", "62.0"]
        )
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
            ["collect", "--instance-url", INSTANCE, "--allow-custom-host", "--out", str(destination), "--strict"],
        )
    assert result.exit_code == 3


def test_unsupported_format_is_usage() -> None:
    result = RUNNER.invoke(cli, ["analyze", str(ROOT / "hardened_org.json"), "--format", "xml"])
    assert result.exit_code == 2
    assert "Supported formats" in result.output or "Supported formats" in result.stderr
    empty = RUNNER.invoke(cli, ["analyze", str(ROOT / "hardened_org.json"), "--format", ","])
    assert empty.exit_code == 2


def test_auth_token_never_printed(monkeypatch: pytest.MonkeyPatch) -> None:
    token = session_token()
    monkeypatch.setenv("SFSEC_ACCESS_TOKEN", token)

    def boom(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text=f"leaked {token}")

    with respx.mock(assert_all_called=False) as router:
        router.route(url__startswith=INSTANCE).mock(side_effect=boom)
        result = RUNNER.invoke(cli, ["--debug", "doctor", "--instance-url", INSTANCE, "--allow-custom-host"])
    assert result.exit_code == 2
    assert token not in result.output
    assert token not in result.stderr


_SCAN_FLAGS = (
    "--target-org",
    "--instance-url",
    "--access-token-stdin",
    "--out",
    "--format",
    "--config",
    "--fail-on",
    "--fail-on-new",
    "--baseline",
    "--save-snapshot",
    "--no-save-snapshot",
    "--no-source",
    "--redact-pii",
    "--api-version",
    "--concurrency",
    "--only",
    "--skip",
    "--max-records",
    "--force",
    "--strict",
    "--overwrite",
    "--allow-custom-host",
    "--no-open",
)


def test_scan_and_diff_help_list_the_phase_3_flags() -> None:
    root = RUNNER.invoke(cli, ["--help"])
    assert root.exit_code == 0
    assert "--debug" in root.output
    assert "--quiet" in root.output
    scan = RUNNER.invoke(cli, ["scan", "--help"])
    assert scan.exit_code == 0
    for flag in _SCAN_FLAGS:
        assert flag in scan.output
    assert "none" in scan.output
    analyze = RUNNER.invoke(cli, ["analyze", "--help"])
    assert analyze.exit_code == 0
    assert "none" in analyze.output
    assert "--no-open" in analyze.output
    diff = RUNNER.invoke(cli, ["diff", "--help"])
    assert diff.exit_code == 0
    assert "--format" in diff.output
    assert "console" in diff.output
    assert "json" in diff.output


def test_analyze_without_out_writes_report_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    result = RUNNER.invoke(cli, ["analyze", str(ROOT / "hardened_org.json"), "--format", "json"])
    assert result.exit_code == 0
    report = tmp_path / "report.json"
    assert report.is_file()
    assert report.stat().st_mode & 0o777 == 0o600


def test_analyze_writes_every_report_format(tmp_path: Path) -> None:
    destination = tmp_path / "out"
    result = RUNNER.invoke(
        cli,
        [
            "analyze",
            str(ROOT / "script_class.json"),
            "--format",
            "json,html,sarif,csv,md",
            "--out",
            str(destination),
            "--fail-on",
            "info",
        ],
    )
    assert result.exit_code == 1, result.output
    for name in ("report.json", "report.html", "report.sarif", "report.csv", "report.md"):
        path = destination / name
        assert path.is_file()
        assert path.stat().st_mode & 0o777 == 0o600
    html = (destination / "report.html").read_text(encoding="utf-8")
    assert html.count("<script>") == 1
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    single = tmp_path / "one.json"
    one = RUNNER.invoke(
        cli,
        ["analyze", str(ROOT / "hardened_org.json"), "--format", "json", "--out", str(single)],
    )
    assert one.exit_code == 0
    assert single.is_file()
    mixed = RUNNER.invoke(
        cli,
        ["analyze", str(ROOT / "hardened_org.json"), "--format", "json,html", "--out", str(single)],
    )
    assert mixed.exit_code == 2


def test_diff_and_a_bad_report(tmp_path: Path) -> None:
    old = tmp_path / "old.json"
    new = tmp_path / "new.json"
    wrote_old = RUNNER.invoke(cli, ["analyze", str(ROOT / "hardened_org.json"), "--format", "json", "--out", str(old)])
    wrote_new = RUNNER.invoke(cli, ["analyze", str(ROOT / "insecure_org.json"), "--format", "json", "--out", str(new)])
    assert wrote_old.exit_code == 0
    assert wrote_new.exit_code == 1
    same = RUNNER.invoke(cli, ["diff", str(old), str(old)])
    assert same.exit_code == 0
    assert "new: 0" in same.output
    assert "resolved: 0" in same.output
    drifted = RUNNER.invoke(cli, ["diff", str(old), str(new), "--format", "json"])
    assert drifted.exit_code == 0
    payload = json.loads(drifted.output)
    assert payload["new"]
    assert payload["unchanged_count"] >= 0
    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    broken = RUNNER.invoke(cli, ["diff", str(bad), str(old)])
    assert broken.exit_code == 2
    listed = tmp_path / "list.json"
    listed.write_text("[]\n", encoding="utf-8")
    not_object = RUNNER.invoke(cli, ["diff", str(listed), str(old)])
    assert not_object.exit_code == 2
    empty_object = tmp_path / "empty.json"
    empty_object.write_text("{}\n", encoding="utf-8")
    baseline = RUNNER.invoke(
        cli,
        ["analyze", str(ROOT / "hardened_org.json"), "--baseline", str(empty_object), "--format", "console"],
    )
    assert baseline.exit_code == 2


def test_scan_collects_and_writes_reports(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SFSEC_ACCESS_TOKEN", session_token())
    destination = tmp_path / "scan-out"
    org = FakeOrg()
    with respx.mock(assert_all_called=False) as router:
        router.route(url__startswith=INSTANCE).mock(side_effect=org.handle)
        result = RUNNER.invoke(
            cli,
            [
                "--quiet",
                "scan",
                "--instance-url",
                INSTANCE,
                "--allow-custom-host",
                "--api-version",
                "62.0",
                "--concurrency",
                "2",
                "--max-records",
                "1000",
                "--force",
                "--no-source",
                "--redact-pii",
                "--format",
                "console,json,html",
                "--out",
                str(destination),
                "--fail-on",
                "critical",
                "--only",
                "HC-001",
                "--skip",
                "CODE-001",
            ],
        )
    assert result.exit_code == 0, result.output + result.stderr
    assert result.output.strip().startswith("score=")
    assert "\n" not in result.output.strip()
    snapshot = json.loads((destination / "snapshot.json").read_text(encoding="utf-8"))
    assert snapshot["meta"]["options"]["include_source"] is False
    assert snapshot["meta"]["options"]["redact_pii"] is True
    report = json.loads((destination / "report.json").read_text(encoding="utf-8"))
    assert [item["rule_id"] for item in report["results"]] == ["HC-001"]
    assert (destination / "report.html").is_file()
    assert (destination / "report.json").stat().st_mode & 0o777 == 0o600
    bare = RUNNER.invoke(cli, ["scan", "--fail-on-new", "--format", "console"])
    assert bare.exit_code == 2
    rejected = RUNNER.invoke(
        cli,
        [
            "scan",
            "--instance-url",
            INSTANCE,
            "--allow-custom-host",
            "--out",
            str(tmp_path / "report.json"),
            "--format",
            "json",
        ],
    )
    assert rejected.exit_code == 2
    limits = RUNNER.invoke(
        cli,
        ["scan", "--instance-url", INSTANCE, "--allow-custom-host", "--concurrency", "0", "--out", str(tmp_path / "x")],
    )
    assert limits.exit_code == 2
    records = RUNNER.invoke(
        cli,
        ["scan", "--instance-url", INSTANCE, "--allow-custom-host", "--max-records", "0", "--out", str(tmp_path / "y")],
    )
    assert records.exit_code == 2
    blocking = tmp_path / "not-a-directory"
    blocking.write_text("x", encoding="utf-8")
    occupied = RUNNER.invoke(
        cli, ["scan", "--instance-url", INSTANCE, "--allow-custom-host", "--out", str(blocking), "--format", "json"]
    )
    assert occupied.exit_code == 2


def test_scan_default_fail_on_is_high(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SFSEC_ACCESS_TOKEN", session_token())
    org = FakeOrg()
    args = [
        "scan",
        "--instance-url",
        INSTANCE,
        "--allow-custom-host",
        "--format",
        "console",
        "--only",
        "HC-002",
        "--no-save-snapshot",
    ]
    with respx.mock(assert_all_called=False) as router:
        router.route(url__startswith=INSTANCE).mock(side_effect=org.handle)
        default = RUNNER.invoke(cli, [*args, "--out", str(tmp_path / "default")])
    assert default.exit_code == 1, default.output
    with respx.mock(assert_all_called=False) as router:
        router.route(url__startswith=INSTANCE).mock(side_effect=org.handle)
        disabled = RUNNER.invoke(cli, [*args, "--fail-on", "none", "--out", str(tmp_path / "none")])
    assert disabled.exit_code == 0, disabled.output


def test_scan_default_directory_and_no_snapshot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SFSEC_ACCESS_TOKEN", session_token())
    monkeypatch.chdir(tmp_path)
    org = FakeOrg()
    with respx.mock(assert_all_called=False) as router:
        router.route(url__startswith=INSTANCE).mock(side_effect=org.handle)
        saved = RUNNER.invoke(
            cli,
            ["scan", "--instance-url", INSTANCE, "--allow-custom-host", "--format", "json", "--only", "HC-001"],
        )
    assert saved.exit_code in {0, 1}, saved.output
    created = list(tmp_path.glob("sfsec-report-00DFAKEORG001-*"))
    assert len(created) == 1
    assert (created[0] / "snapshot.json").is_file()
    assert (created[0] / "report.json").is_file()
    skipped = tmp_path / "nosnap"
    with respx.mock(assert_all_called=False) as router:
        router.route(url__startswith=INSTANCE).mock(side_effect=org.handle)
        hidden = RUNNER.invoke(
            cli,
            [
                "scan",
                "--instance-url",
                INSTANCE,
                "--allow-custom-host",
                "--format",
                "json",
                "--no-save-snapshot",
                "--only",
                "HC-001",
                "--out",
                str(skipped),
            ],
        )
    assert hidden.exit_code in {0, 1}, hidden.output
    assert (skipped / "report.json").is_file()
    assert not (skipped / "snapshot.json").exists()


def test_subcommand_quiet_and_debug_match_the_global_flags(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    hardened = str(ROOT / "hardened_org.json")
    for command in ("scan", "analyze", "collect", "doctor"):
        shown = RUNNER.invoke(cli, [command, "--help"])
        assert shown.exit_code == 0, shown.output
        assert "--quiet" in shown.output
        assert "--debug" in shown.output
    global_quiet = RUNNER.invoke(cli, ["--quiet", "analyze", hardened, "--format", "console"])
    local_quiet = RUNNER.invoke(cli, ["analyze", "--quiet", hardened, "--format", "console"])
    both = RUNNER.invoke(cli, ["--debug", "analyze", hardened, "--quiet", "--format", "console"])
    assert global_quiet.exit_code == 0
    assert local_quiet.exit_code == 0
    assert both.exit_code == 0
    assert global_quiet.output == local_quiet.output
    assert both.output.strip().endswith(local_quiet.output.strip())
    assert local_quiet.output.strip().startswith("score=100 grade=A")
    assert "\n" not in local_quiet.output.strip()
    debug = RUNNER.invoke(cli, ["analyze", hardened, "--debug", "--format", "console"])
    assert debug.exit_code == 0
    assert "score:" in debug.output
    monkeypatch.setenv("SFSEC_ACCESS_TOKEN", session_token())
    org = FakeOrg()
    with respx.mock(assert_all_called=False) as router:
        router.route(url__startswith=INSTANCE).mock(side_effect=org.handle)
        scanned = RUNNER.invoke(
            cli,
            [
                "scan",
                "--quiet",
                "--instance-url",
                INSTANCE,
                "--allow-custom-host",
                "--format",
                "console",
                "--only",
                "HC-001",
                "--no-save-snapshot",
                "--out",
                str(tmp_path / "quiet-scan"),
            ],
        )
    assert scanned.exit_code in {0, 1}, scanned.output + scanned.stderr
    assert scanned.output.strip().startswith("score=")
    assert "\n" not in scanned.output.strip()


def test_main_usage_error_exits_2_without_a_traceback(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["sfsec", "scan", "--nope"])
    with pytest.raises(SystemExit) as usage:
        main()
    assert usage.value.code == 2
    captured = capsys.readouterr()
    assert "Traceback" not in captured.err
    assert "Traceback" not in captured.out
    assert "No such option" in captured.err
    assert "--nope" in captured.err
    monkeypatch.setattr(sys, "argv", ["sfsec", "analyze"])
    with pytest.raises(SystemExit) as missing:
        main()
    assert missing.value.code == 2
    missing_err = capsys.readouterr().err
    assert "Traceback" not in missing_err
    assert "Missing argument" in missing_err


def test_main_keeps_success_and_finding_exit_codes(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(sys, "argv", ["sfsec", "analyze", str(ROOT / "hardened_org.json"), "--format", "console"])
    with pytest.raises(SystemExit) as ok:
        main()
    assert ok.value.code == 0
    monkeypatch.setattr(
        sys,
        "argv",
        ["sfsec", "analyze", str(ROOT / "insecure_org.json"), "--format", "console", "--fail-on", "high"],
    )
    with pytest.raises(SystemExit) as failed:
        main()
    assert failed.value.code == 1
    assert "Traceback" not in capsys.readouterr().err


def test_analyze_default_opens_the_local_html_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, opened_reports: list[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    result = RUNNER.invoke(cli, ["analyze", str(ROOT / "hardened_org.json"), "--fail-on", "none"])
    assert result.exit_code == 0, result.output
    html = tmp_path / "report.html"
    assert html.is_file()
    assert (tmp_path / "report.json").is_file()
    assert html.stat().st_mode & 0o777 == 0o600
    assert opened_reports == [html.resolve().as_uri()]
    assert opened_reports[0].startswith("file:")


def test_no_open_and_json_only_do_not_launch_a_browser(tmp_path: Path, opened_reports: list[str]) -> None:
    destination = tmp_path / "out"
    skipped = RUNNER.invoke(
        cli,
        [
            "analyze",
            str(ROOT / "hardened_org.json"),
            "--format",
            "html",
            "--out",
            str(destination),
            "--fail-on",
            "none",
            "--no-open",
        ],
    )
    assert skipped.exit_code == 0, skipped.output
    assert (destination / "report.html").is_file()
    assert opened_reports == []
    json_only = RUNNER.invoke(
        cli,
        [
            "analyze",
            str(ROOT / "hardened_org.json"),
            "--format",
            "json",
            "--out",
            str(tmp_path / "one.json"),
            "--fail-on",
            "none",
        ],
    )
    assert json_only.exit_code == 0
    assert opened_reports == []


def test_a_missing_browser_warns_and_keeps_the_exit_code(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    page = tmp_path / "report.html"
    page.write_text("<!DOCTYPE html><title>sfsec</title>", encoding="utf-8")

    def boom(url: str, new: int = 0, autoraise: bool = True) -> bool:
        del url, new, autoraise
        raise webbrowser.Error("no browser")

    monkeypatch.setattr("sfsec.cli.webbrowser.open", boom)
    assert open_html_report(page) is False

    def closed(url: str, new: int = 0, autoraise: bool = True) -> bool:
        del url, new, autoraise
        return False

    monkeypatch.setattr("sfsec.cli.webbrowser.open", closed)
    assert open_html_report(page) is False
    destination = tmp_path / "out"
    result = RUNNER.invoke(
        cli,
        [
            "analyze",
            str(ROOT / "hardened_org.json"),
            "--format",
            "html",
            "--out",
            str(destination),
            "--fail-on",
            "none",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "warning: could not open" in result.stderr
    assert "report.html" in result.stderr
    assert "access_token" not in result.stderr
