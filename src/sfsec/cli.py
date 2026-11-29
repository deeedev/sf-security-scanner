"""sfsec command line. scan, collect, analyze, doctor, rules, diff, and version."""

from __future__ import annotations

import re
import sys
import webbrowser
from collections.abc import Callable, Mapping
from functools import wraps
from pathlib import Path
from typing import IO, Any, TypeVar

import click

from sfsec.auth import Credentials, make_refresh, resolve_credentials
from sfsec.client.http import SalesforceClient, negotiate_api_version
from sfsec.collect.collector import collect_snapshot
from sfsec.collect.doctor import run_doctor
from sfsec.collect.registry import permission_map
from sfsec.config import Config, load_config
from sfsec.engine.baseline import diff_reports
from sfsec.engine.models import Report, Severity
from sfsec.engine.registry import all_rules, get_rule
from sfsec.engine.runner import analyze, exit_code_for
from sfsec.errors import (
    AuthError,
    CollectionError,
    ConfigError,
    SalesforceApiError,
    SnapshotError,
)
from sfsec.logging import configure_logging, install_safe_traceback
from sfsec.report.console import render_console
from sfsec.report.csv_report import report_to_csv
from sfsec.report.diff_report import diff_to_json, render_diff_console
from sfsec.report.html_report import report_to_html
from sfsec.report.json_report import load_report, report_to_json
from sfsec.report.markdown_report import report_to_markdown
from sfsec.report.sarif_report import report_to_sarif
from sfsec.rules import load_rules
from sfsec.rules.catalogue import render_rules_markdown
from sfsec.snapshot import Snapshot, load_snapshot, prepare_output_dir, write_private_text, write_snapshot
from sfsec.version import __version__

_EXTENSIONS = {"json": ".json", "html": ".html", "sarif": ".sarif", "csv": ".csv", "md": ".md"}
_SUFFIX_FORMAT = {extension: name for name, extension in _EXTENSIONS.items()}
_SUFFIX_FORMAT[".htm"] = "html"
_SUFFIX_FORMAT[".markdown"] = "md"
_FORMATS = ("console", "json", "html", "sarif", "csv", "md")
_FAIL_ON = ["critical", "high", "medium", "low", "info", "none"]
_FAIL_ON_HELP = "Severity that fails the process. Default high. none disables it."
_RENDERERS: dict[str, Callable[[Report], str]] = {
    "json": report_to_json,
    "html": report_to_html,
    "sarif": report_to_sarif,
    "csv": report_to_csv,
    "md": report_to_markdown,
}
F = TypeVar("F", bound=Callable[..., Any])


def _guard(fn: F) -> F:
    """Map expected failures to exit code 2 when Click invokes the command directly."""

    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        """Run the command and turn expected failures into exit codes."""
        try:
            return fn(*args, **kwargs)
        except (AuthError, ConfigError, SnapshotError, CollectionError, SalesforceApiError) as exc:
            click.echo(f"error: {exc}", err=True)
            raise SystemExit(2) from exc
        except KeyboardInterrupt:
            click.echo("error: interrupted", err=True)
            raise SystemExit(130) from None

    return wrapper  # type: ignore[return-value]


def _remember_flag(name: str) -> Callable[[click.Context, click.Parameter, bool], bool]:
    """Record a subcommand --debug or --quiet without hiding the global flag."""

    def callback(ctx: click.Context, _param: click.Parameter, value: bool) -> bool:
        """Store the flag on the Click context and apply it immediately."""
        if value:
            ctx.ensure_object(dict)
            ctx.obj[name] = True
            configure_logging(debug=bool(ctx.obj.get("debug")), quiet=bool(ctx.obj.get("quiet")))
        return value

    return callback


def _verbosity(fn: F) -> F:
    """Accept --debug and --quiet on a subcommand as well as on the group."""
    fn = click.option(
        "--quiet",
        is_flag=True,
        expose_value=False,
        callback=_remember_flag("quiet"),
        help="Print only the summary line.",
    )(fn)
    fn = click.option(
        "--debug",
        is_flag=True,
        expose_value=False,
        callback=_remember_flag("debug"),
        help="Log at DEBUG. Rule errors include a scrubbed traceback.",
    )(fn)
    return fn  # noqa: RET504


def main() -> None:
    """Console-script entry. Click usage errors print Click's message and exit 2."""
    install_safe_traceback()
    try:
        cli(standalone_mode=False)
    except click.ClickException as exc:
        exc.show()
        raise SystemExit(2) from exc
    except (AuthError, ConfigError, SnapshotError, CollectionError, SalesforceApiError) as exc:
        click.echo(f"error: {exc}", err=True)
        raise SystemExit(2) from exc
    except KeyboardInterrupt:
        click.echo("error: interrupted", err=True)
        raise SystemExit(130) from None


@click.group()
@click.option("--debug", is_flag=True, help="Log at DEBUG. Rule errors include a scrubbed traceback.")
@click.option("--quiet", is_flag=True, help="Print only the summary line.")
@click.pass_context
def cli(ctx: click.Context, debug: bool, quiet: bool) -> None:
    """Read-only Salesforce org security scanner."""
    ctx.ensure_object(dict)
    ctx.obj["debug"] = debug
    ctx.obj["quiet"] = quiet
    configure_logging(debug=debug, quiet=quiet)
    load_rules()


@cli.command("version")
def version_command() -> None:
    """Print the sfsec version."""
    click.echo(f"sfsec {__version__}")


@cli.command("scan")
@_verbosity
@click.option("--target-org", default=None)
@click.option("--instance-url", default=None)
@click.option("--access-token-stdin", is_flag=True)
@click.option(
    "--out",
    "out_path",
    default=None,
    type=click.Path(),
    help="Directory. Default: ./sfsec-report-<orgid>-<timestamp>.",
)
@click.option("--format", "formats", default="console,json,html", show_default=True)
@click.option(
    "--open/--no-open",
    "open_report",
    default=True,
    show_default=True,
    help="Open the HTML report in the local browser when that file is written.",
)
@click.option("--config", "config_path", type=click.Path(exists=True, dir_okay=False))
@click.option("--fail-on", type=click.Choice(_FAIL_ON), help=_FAIL_ON_HELP)
@click.option(
    "--fail-on-practices",
    type=click.Choice(_FAIL_ON),
    help="Fail Platform Health findings at or above this severity. Default: none.",
)
@click.option(
    "--modules",
    default=None,
    help="Comma-separated modules to run: security, practices, or both. Default: both.",
)
@click.option("--deep", is_flag=True, help="Run capped aggregate skew queries.")
@click.option("--fail-on-new", is_flag=True, help="Fail only findings that are new versus --baseline.")
@click.option("--baseline", type=click.Path(exists=True, dir_okay=False))
@click.option("--save-snapshot/--no-save-snapshot", default=True, show_default=True)
@click.option("--no-source", is_flag=True, help="Skip Apex, Visualforce, Aura, and LWC bodies.")
@click.option("--redact-pii", is_flag=True, help="Replace usernames, emails, names, and IP addresses.")
@click.option("--api-version", default="62.0", show_default=True)
@click.option("--concurrency", default=4, show_default=True, type=int)
@click.option("--only", multiple=True, help="Rule id or category to run. Repeatable.")
@click.option("--skip", multiple=True, help="Rule id or category to skip. Repeatable.")
@click.option("--max-records", default=50000, show_default=True, type=int)
@click.option("--force", is_flag=True, help="Collect even when daily API requests remaining are under 500.")
@click.option("--strict", is_flag=True, help="Exit 3 when any dataset ends in error.")
@click.option("--overwrite", is_flag=True, help="Write into an existing non-empty output directory.")
@click.option(
    "--allow-custom-host",
    is_flag=True,
    help="Allow an instance URL whose host is not a Salesforce domain.",
)
@click.pass_context
@_guard
def scan_command(
    ctx: click.Context,
    target_org: str | None,
    instance_url: str | None,
    access_token_stdin: bool,
    out_path: str | None,
    formats: str,
    open_report: bool,
    config_path: str | None,
    fail_on: str | None,
    fail_on_practices: str | None,
    modules: str | None,
    deep: bool,
    fail_on_new: bool,
    baseline: str | None,
    save_snapshot: bool,
    no_source: bool,
    redact_pii: bool,
    api_version: str,
    concurrency: int,
    only: tuple[str, ...],
    skip: tuple[str, ...],
    max_records: int,
    force: bool,
    strict: bool,
    overwrite: bool,
    allow_custom_host: bool,
) -> None:
    """Collect a snapshot and analyse it. Writes reports under --out."""
    chosen = _parse_formats(formats)
    if fail_on_new and not baseline:
        raise ConfigError("--fail-on-new requires --baseline")
    _check_limits(concurrency, max_records)
    if out_path is not None:
        _reject_scan_file(Path(out_path))
    config = load_config(config_path)
    credentials, client = _connect(
        {
            "target_org": target_org,
            "instance_url": instance_url,
            "access_token_stdin": access_token_stdin,
            "api_version": api_version,
            "allow_custom_host": allow_custom_host,
        }
    )
    try:
        snapshot = collect_snapshot(
            client,
            credentials,
            max_records=max_records,
            include_source=not no_source,
            redact_pii=redact_pii,
            concurrency=concurrency,
            force=force,
            deep=deep,
        )
    finally:
        client.close()
    destination = Path(out_path) if out_path is not None else _default_report_dir(snapshot)
    prepare_output_dir(destination, overwrite=overwrite)
    if save_snapshot:
        write_snapshot(destination / "snapshot.json", snapshot)
    previous = load_report(baseline) if baseline else None
    report = analyze(
        snapshot,
        config,
        only=only,
        skip=skip,
        debug=bool(ctx.obj["debug"]),
        dataset_permissions=permission_map(),
        baseline=previous,
        modules=_parse_modules(modules, config.modules),
    )
    _emit(
        ctx,
        report,
        chosen,
        out_path=None,
        directory=destination,
        config=config,
        fail_on=fail_on,
        fail_on_practices=fail_on_practices,
        fail_on_new=fail_on_new,
        strict=strict,
        snapshot=snapshot,
        open_report=open_report,
    )


@cli.command("collect")
@_verbosity
@click.option("--target-org", default=None)
@click.option("--instance-url", default=None)
@click.option("--access-token-stdin", is_flag=True)
@click.option("--api-version", default="62.0", show_default=True)
@click.option("--concurrency", default=4, show_default=True, type=int)
@click.option("--max-records", default=50000, show_default=True, type=int)
@click.option("--force", is_flag=True, help="Collect even when daily API requests remaining are under 500.")
@click.option("--out", required=True, type=click.Path(dir_okay=False))
@click.option("--no-source", is_flag=True, help="Skip Apex, Visualforce, Aura, and LWC bodies.")
@click.option("--redact-pii", is_flag=True, help="Replace usernames, emails, names, and IP addresses.")
@click.option("--deep", is_flag=True, help="Run capped aggregate skew queries.")
@click.option("--strict", is_flag=True, help="Exit 3 when any dataset ends in error.")
@click.option(
    "--allow-custom-host",
    is_flag=True,
    help="Allow an instance URL whose host is not a Salesforce domain.",
)
@click.pass_context
@_guard
def collect_command(ctx: click.Context, /, **options: Any) -> None:
    """Collect a snapshot. The client cannot send write requests."""
    _check_limits(options["concurrency"], options["max_records"])
    credentials, client = _connect(options)
    try:
        snapshot = collect_snapshot(
            client,
            credentials,
            max_records=options["max_records"],
            include_source=not options["no_source"],
            redact_pii=options["redact_pii"],
            concurrency=options["concurrency"],
            force=options["force"],
            deep=bool(options["deep"]),
        )
    finally:
        client.close()
    destination = Path(options["out"])
    write_snapshot(destination, snapshot)
    counts = _status_counts(snapshot.datasets)
    click.echo(
        f"wrote {destination}  ok={counts['ok']} unavailable={counts['unavailable']} "
        f"error={counts['error']} skipped={counts['skipped']} api_calls={snapshot.meta.api_calls}"
    )
    if options["strict"] and counts["error"]:
        raise SystemExit(3)


@cli.command("analyze")
@_verbosity
@click.argument("snapshot", type=click.Path(exists=True, dir_okay=False))
@click.option("--config", "config_path", type=click.Path(exists=True, dir_okay=False))
@click.option("--format", "formats", default="console,json,html", show_default=True)
@click.option(
    "--open/--no-open",
    "open_report",
    default=True,
    show_default=True,
    help="Open the HTML report in the local browser when that file is written.",
)
@click.option("--out", "out_path", type=click.Path(), default=None)
@click.option("--baseline", type=click.Path(exists=True, dir_okay=False))
@click.option("--fail-on", type=click.Choice(_FAIL_ON), help=_FAIL_ON_HELP)
@click.option(
    "--fail-on-practices",
    type=click.Choice(_FAIL_ON),
    help="Fail Platform Health findings at or above this severity. Default: none.",
)
@click.option(
    "--modules",
    default=None,
    help="Comma-separated modules to run: security, practices, or both. Default: both.",
)
@click.option("--fail-on-new", is_flag=True, help="Fail only findings that are new versus --baseline.")
@click.option("--only", multiple=True, help="Rule id or category to run. Repeatable.")
@click.option("--skip", multiple=True, help="Rule id or category to skip. Repeatable.")
@click.option("--overwrite", is_flag=True, help="Write into an existing non-empty output directory.")
@click.option(
    "--max-snapshot-bytes",
    default=64 * 1024 * 1024,
    show_default=True,
    type=int,
    help="Refuse a snapshot larger than this many bytes.",
)
@click.pass_context
@_guard
def analyze_command(ctx: click.Context, /, **options: Any) -> None:
    """Analyse a snapshot. No network calls."""
    chosen = _parse_formats(options["formats"])
    if options["fail_on_new"] and not options["baseline"]:
        raise ConfigError("--fail-on-new requires --baseline")
    config = load_config(options["config_path"])
    snapshot = load_snapshot(options["snapshot"], max_bytes=int(options["max_snapshot_bytes"]))
    baseline = load_report(options["baseline"]) if options["baseline"] else None
    report = analyze(
        snapshot,
        config,
        only=options["only"],
        skip=options["skip"],
        debug=bool(ctx.obj["debug"]),
        dataset_permissions=permission_map(),
        baseline=baseline,
        modules=_parse_modules(options["modules"], config.modules),
    )
    _emit(
        ctx,
        report,
        chosen,
        out_path=options["out_path"],
        directory=None,
        config=config,
        fail_on=options["fail_on"],
        fail_on_practices=options["fail_on_practices"],
        fail_on_new=bool(options["fail_on_new"]),
        strict=False,
        snapshot=None,
        overwrite=bool(options["overwrite"]),
        open_report=bool(options["open_report"]),
    )


@cli.command("doctor")
@_verbosity
@click.option("--target-org", default=None)
@click.option("--instance-url", default=None)
@click.option("--access-token-stdin", is_flag=True)
@click.option("--api-version", default="62.0", show_default=True)
@click.option(
    "--allow-custom-host",
    is_flag=True,
    help="Allow an instance URL whose host is not a Salesforce domain.",
)
@click.pass_context
@_guard
def doctor_command(ctx: click.Context, /, **options: Any) -> None:
    """Check connectivity, limits, and whether each dataset can be described."""
    del ctx
    credentials, client = _connect(options)
    try:
        report = run_doctor(client, credentials)
    finally:
        client.close()
    click.echo(report.render(), nl=False)


@cli.group("rules")
def rules_group() -> None:
    """List and show registered rules."""


@rules_group.command("list")
@click.option("--format", "fmt", type=click.Choice(["table", "json", "md"]), default="table")
@click.option("--category", default=None)
@click.option("--module", "module_name", default=None, help="security or practices.")
def rules_list(fmt: str, category: str | None, module_name: str | None) -> None:
    """List rules. md is the catalogue committed as docs/RULES.md."""
    load_rules()
    rules = all_rules()
    if module_name:
        rules = [rule for rule in rules if rule.module == module_name.strip().lower()]
    if category:
        rules = [rule for rule in rules if rule.category.lower() == category.lower()]
    if fmt == "json":
        import json

        payload = [_rule_dict(rule) for rule in rules]
        click.echo(json.dumps(payload, indent=2, sort_keys=True))
        return
    if fmt == "md":
        click.echo(render_rules_markdown(rules), nl=False)
        return
    for rule in rules:
        click.echo(f"{rule.id:10} {rule.module:10} {rule.severity.value:10} {rule.category:22} {rule.title}")


@rules_group.command("show")
@click.argument("rule_id")
@_guard
def rules_show(rule_id: str) -> None:
    """Show one rule's description, risk, and remediation."""
    load_rules()
    rule = get_rule(rule_id)
    if rule is None:
        raise ConfigError(f"unknown rule {rule_id}")
    click.echo(f"{rule.id}  {rule.title}")
    click.echo(f"module: {rule.module}")
    click.echo(f"category: {rule.category}")
    click.echo(f"severity: {rule.severity.value}")
    click.echo(f"requires: {', '.join(rule.requires) or '-'}")
    if rule.fallback_for:
        click.echo(f"fallback_for: {rule.fallback_for}")
    click.echo("")
    click.echo(rule.description)
    click.echo("")
    click.echo(f"Risk: {rule.risk}")
    click.echo(f"Remediation: {rule.remediation}")
    click.echo("References:")
    for reference in rule.references:
        click.echo(f"  {reference}")


@cli.command("diff")
@click.argument("old_report", type=click.Path(exists=True, dir_okay=False))
@click.argument("new_report", type=click.Path(exists=True, dir_okay=False))
@click.option("--format", "fmt", type=click.Choice(["console", "json"]), default="console", show_default=True)
@_guard
def diff_command(old_report: str, new_report: str, fmt: str) -> None:
    """Compare two reports by fingerprint. OLD is the baseline, NEW is the current run."""
    diff = diff_reports(load_report(new_report), load_report(old_report))
    if fmt == "json":
        click.echo(diff_to_json(diff), nl=False)
        return
    click.echo(render_diff_console(diff), nl=False)


def _connect(options: Mapping[str, Any]) -> tuple[Credentials, SalesforceClient]:
    credentials = resolve_credentials(
        target_org=options.get("target_org"),
        instance_url=options.get("instance_url"),
        api_version=str(options.get("api_version") or "62.0"),
        access_token_stdin=bool(options.get("access_token_stdin")),
        stdin=_stdin(),
        allow_custom_host=bool(options.get("allow_custom_host")),
    )
    client = SalesforceClient(
        credentials,
        refresh=make_refresh(
            target_org=options.get("target_org"),
            allow_custom_host=bool(options.get("allow_custom_host")),
        ),
    )
    try:
        chosen = negotiate_api_version(client, credentials.api_version)
    except SalesforceApiError:
        client.close()
        raise
    client.set_api_version(chosen)
    return credentials, client


def _stdin() -> IO[str]:
    return sys.stdin


def resolve_fail_on(flag: str | None, configured: Severity | None) -> Severity | None:
    """Pick the threshold. The flag wins. An omitted flag uses the config, which defaults to high.

    `none` disables the check for both the flag and `fail_on` in the config file.
    """
    if flag is None:
        return configured
    if flag == "none":
        return None
    return Severity(flag)


def _parse_modules(value: str | None, configured: list[str]) -> list[str]:
    """Comma-separated module names. An omitted flag uses the config, which defaults to both."""
    if value is None:
        return list(configured)
    chosen: list[str] = []
    for part in value.split(","):
        name = part.strip().lower()
        if not name:
            continue
        if name not in {"security", "practices"}:
            raise ConfigError(f"unknown module {name}. Expected security, practices, or both.")
        if name not in chosen:
            chosen.append(name)
    if not chosen:
        raise ConfigError("pass at least one module: security, practices, or both")
    return chosen


def _parse_formats(value: str) -> list[str]:
    parts = [part.strip().lower() for part in value.split(",") if part.strip()]
    if not parts:
        raise ConfigError("pass at least one format")
    unknown = [part for part in parts if part not in _FORMATS]
    if unknown:
        known = ", ".join(_FORMATS)
        raise ConfigError(f"unsupported format: {', '.join(unknown)}. Supported formats: {known}.")
    chosen: list[str] = []
    for part in parts:
        if part not in chosen:
            chosen.append(part)
    return chosen


def _check_limits(concurrency: int, max_records: int) -> None:
    if concurrency < 1:
        raise ConfigError("--concurrency must be at least 1")
    if max_records < 1:
        raise ConfigError("--max-records must be at least 1")


def _reject_scan_file(path: Path) -> None:
    if path.suffix.lower() in _SUFFIX_FORMAT:
        raise ConfigError("scan --out must be a directory, not a report file")
    if path.exists() and not path.is_dir():
        raise ConfigError(f"scan --out {path} exists and is not a directory")


def _default_report_dir(snapshot: Snapshot) -> Path:
    org = re.sub(r"[^A-Za-z0-9]", "", snapshot.meta.org.id or "") or "unknown"
    stamp = re.sub(r"[^0-9TZ]", "", snapshot.meta.collected_at or "") or "unknown"
    return Path(f"sfsec-report-{org}-{stamp}")


def _emit(
    ctx: click.Context,
    report: Report,
    formats: list[str],
    *,
    out_path: str | None,
    directory: Path | None,
    config: Config,
    fail_on: str | None,
    fail_on_new: bool,
    fail_on_practices: str | None = None,
    strict: bool = False,
    snapshot: Snapshot | None = None,
    overwrite: bool = False,
    open_report: bool = True,
) -> None:
    written = _write_reports(report, formats, out_path, directory=directory, overwrite=overwrite)
    _maybe_open_html(written, open_report=open_report)
    if "console" in formats:
        render_console(report, quiet=bool(ctx.obj["quiet"]), paths=written)
    elif written and not ctx.obj["quiet"]:
        for path in written:
            click.echo(f"wrote {path}")
    threshold = resolve_fail_on(fail_on, config.fail_on)
    practices = resolve_fail_on(fail_on_practices, config.fail_on_practices)
    code = exit_code_for(report, fail_on=threshold, fail_on_new=fail_on_new, fail_on_practices=practices)
    if strict and snapshot is not None and any(dataset.status == "error" for dataset in snapshot.datasets.values()):
        code = 3
    raise SystemExit(code)


def _write_reports(
    report: Report,
    formats: list[str],
    out_path: str | None,
    *,
    directory: Path | None,
    overwrite: bool = False,
) -> list[str]:
    file_formats = [fmt for fmt in formats if fmt != "console"]
    if not file_formats:
        return []
    if directory is not None:
        destinations = [(fmt, directory / f"report{_EXTENSIONS[fmt]}") for fmt in file_formats]
    else:
        destinations = _destinations(file_formats, out_path, overwrite=overwrite)
    written: list[str] = []
    for fmt, path in destinations:
        write_private_text(path, _RENDERERS[fmt](report))
        written.append(str(path))
    return written


def open_html_report(path: Path) -> bool:
    """Open a report file in the local browser. False when no browser can take it.

    The address is a ``file:`` URI for the HTML that was just written. The access
    token is not part of that file or of the URI.
    """
    try:
        opened = webbrowser.open(Path(path).resolve().as_uri(), new=2)
    except (OSError, webbrowser.Error):
        return False
    return bool(opened)


def _maybe_open_html(written: list[str], *, open_report: bool) -> None:
    if not open_report:
        return
    html_path = next((Path(item) for item in written if Path(item).suffix.lower() in {".html", ".htm"}), None)
    if html_path is None:
        return
    if not open_html_report(html_path):
        click.echo(f"warning: could not open {html_path}", err=True)


def _destinations(
    file_formats: list[str],
    out_path: str | None,
    *,
    overwrite: bool,
) -> list[tuple[str, Path]]:
    if out_path is None:
        return [(fmt, Path(f"report{_EXTENSIONS[fmt]}")) for fmt in file_formats]
    path = Path(out_path)
    expected = _SUFFIX_FORMAT.get(path.suffix.lower())
    if expected is not None:
        if file_formats != [expected]:
            raise ConfigError(
                f"{path.name} is a single {expected} file. "
                "Pass a directory when writing more than one report, or only that format."
            )
        return [(expected, path)]
    prepare_output_dir(path, overwrite=overwrite)
    return [(fmt, path / f"report{_EXTENSIONS[fmt]}") for fmt in file_formats]


def _status_counts(datasets: Mapping[str, Any]) -> dict[str, int]:
    counts = {"ok": 0, "unavailable": 0, "error": 0, "skipped": 0}
    for dataset in datasets.values():
        status = dataset.status
        if status in counts:
            counts[status] += 1
    return counts


def _rule_dict(rule: Any) -> dict[str, Any]:
    return {
        "id": rule.id,
        "module": rule.module,
        "title": rule.title,
        "category": rule.category,
        "severity": rule.severity.value,
        "requires": list(rule.requires),
        "description": rule.description,
        "risk": rule.risk,
        "remediation": rule.remediation,
        "references": list(rule.references),
        "tags": list(rule.tags),
        "fallback_for": rule.fallback_for,
    }
