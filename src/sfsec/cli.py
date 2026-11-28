"""sfsec command line. collect, analyze, doctor, rules, and version."""

from __future__ import annotations

import sys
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
from sfsec.config import load_config
from sfsec.engine.models import Severity
from sfsec.engine.registry import all_rules, get_rule
from sfsec.engine.runner import analyze, exit_code_for
from sfsec.errors import (
    AuthError,
    CollectionError,
    ConfigError,
    SalesforceApiError,
    SnapshotError,
)
from sfsec.logging import configure_logging
from sfsec.report.console import render_console
from sfsec.report.json_report import load_report, report_to_json
from sfsec.rules import load_rules
from sfsec.snapshot import load_snapshot, write_private_text, write_snapshot
from sfsec.version import __version__

PHASE1_FORMATS = frozenset({"console", "json"})
F = TypeVar("F", bound=Callable[..., Any])


def _guard(fn: F) -> F:
    """Map expected failures to exit code 2 when Click invokes the command directly."""

    @wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return fn(*args, **kwargs)
        except (AuthError, ConfigError, SnapshotError, CollectionError, SalesforceApiError) as exc:
            click.echo(f"error: {exc}", err=True)
            raise SystemExit(2) from exc

    return wrapper  # type: ignore[return-value]


def main() -> None:
    """Console-script entry. Click usage errors stay exit code 2."""
    try:
        cli(standalone_mode=False)
    except (AuthError, ConfigError, SnapshotError, CollectionError) as exc:
        click.echo(f"error: {exc}", err=True)
        raise SystemExit(2) from exc
    except SalesforceApiError as exc:
        click.echo(f"error: {exc}", err=True)
        raise SystemExit(2) from exc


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


@cli.command("collect")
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
@click.option("--strict", is_flag=True, help="Exit 3 when any dataset ends in error.")
@click.pass_context
@_guard
def collect_command(ctx: click.Context, **options: Any) -> None:
    """Collect a snapshot. The client cannot send write requests."""
    if options["concurrency"] < 1:
        raise ConfigError("--concurrency must be at least 1")
    if options["max_records"] < 1:
        raise ConfigError("--max-records must be at least 1")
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
@click.argument("snapshot", type=click.Path(exists=True, dir_okay=False))
@click.option("--config", "config_path", type=click.Path(exists=True, dir_okay=False))
@click.option("--format", "formats", default="console,json", show_default=True)
@click.option("--out", "out_path", type=click.Path(), default=None)
@click.option("--baseline", type=click.Path(exists=True, dir_okay=False))
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low", "info"]))
@click.option("--fail-on-new", is_flag=True, help="Fail only findings that are new versus --baseline.")
@click.option("--only", multiple=True, help="Rule id or category to run. Repeatable.")
@click.option("--skip", multiple=True, help="Rule id or category to skip. Repeatable.")
@click.pass_context
@_guard
def analyze_command(ctx: click.Context, **options: Any) -> None:
    """Analyse a snapshot. No network calls."""
    chosen = _parse_formats(options["formats"])
    if options["fail_on_new"] and not options["baseline"]:
        raise ConfigError("--fail-on-new requires --baseline")
    config = load_config(options["config_path"])
    snapshot = load_snapshot(options["snapshot"])
    baseline = load_report(options["baseline"]) if options["baseline"] else None
    report = analyze(
        snapshot,
        config,
        only=options["only"],
        skip=options["skip"],
        debug=bool(ctx.obj["debug"]),
        dataset_permissions=permission_map(),
        baseline=baseline,
    )
    written: list[str] = []
    if "json" in chosen:
        destination = _json_destination(options["out_path"])
        write_private_text(destination, report_to_json(report))
        written.append(str(destination))
    if "console" in chosen:
        render_console(report, quiet=bool(ctx.obj["quiet"]), paths=written)
    elif written and not ctx.obj["quiet"]:
        for path in written:
            click.echo(f"wrote {path}")
    threshold = Severity(options["fail_on"]) if options["fail_on"] else config.fail_on
    raise SystemExit(exit_code_for(report, fail_on=threshold, fail_on_new=bool(options["fail_on_new"])))


@cli.command("doctor")
@click.option("--target-org", default=None)
@click.option("--instance-url", default=None)
@click.option("--access-token-stdin", is_flag=True)
@click.option("--api-version", default="62.0", show_default=True)
@click.pass_context
@_guard
def doctor_command(ctx: click.Context, **options: Any) -> None:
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
def rules_list(fmt: str, category: str | None) -> None:
    """List rules. md is a table suitable for docs/RULES.md later."""
    load_rules()
    rules = all_rules()
    if category:
        rules = [rule for rule in rules if rule.category.lower() == category.lower()]
    if fmt == "json":
        import json

        payload = [_rule_dict(rule) for rule in rules]
        click.echo(json.dumps(payload, indent=2, sort_keys=True))
        return
    if fmt == "md":
        click.echo("| id | severity | category | title | requires |")
        click.echo("| --- | --- | --- | --- | --- |")
        for rule in rules:
            requires = ", ".join(rule.requires)
            click.echo(f"| {rule.id} | {rule.severity.value} | {rule.category} | {rule.title} | {requires} |")
        return
    for rule in rules:
        click.echo(f"{rule.id:10} {rule.severity.value:10} {rule.category:20} {rule.title}")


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


def _connect(options: Mapping[str, Any]) -> tuple[Credentials, SalesforceClient]:
    credentials = resolve_credentials(
        target_org=options.get("target_org"),
        instance_url=options.get("instance_url"),
        api_version=str(options.get("api_version") or "62.0"),
        access_token_stdin=bool(options.get("access_token_stdin")),
        stdin=_stdin(),
    )
    client = SalesforceClient(credentials, refresh=make_refresh(target_org=options.get("target_org")))
    try:
        chosen = negotiate_api_version(client, credentials.api_version)
    except SalesforceApiError:
        client.close()
        raise
    client.set_api_version(chosen)
    return credentials, client


def _stdin() -> IO[str]:
    return sys.stdin


def _parse_formats(value: str) -> list[str]:
    parts = [part.strip().lower() for part in value.split(",") if part.strip()]
    if not parts:
        raise ConfigError("pass at least one format")
    unknown = [part for part in parts if part not in PHASE1_FORMATS]
    if unknown:
        raise ConfigError("unsupported format: " + ", ".join(unknown) + ". This build supports console and json.")
    return parts


def _json_destination(out_path: str | None) -> Path:
    if out_path is None:
        return Path("report.json")
    path = Path(out_path)
    if out_path.endswith(".json"):
        return path
    return path / "report.json"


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
