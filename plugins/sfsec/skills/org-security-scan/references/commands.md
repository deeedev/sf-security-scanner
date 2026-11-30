# sfsec commands

Global flags go before the command: `sfsec --quiet scan ...`, `sfsec --debug analyze ...`.

## Authentication

Every org command takes exactly one of these:

- `--target-org <alias>`: uses the Salesforce CLI session (`sf org display`). Preferred.
- `--instance-url https://<domain>.my.salesforce.com` plus a token from
  `SFSEC_ACCESS_TOKEN` or `--access-token-stdin`. The user supplies the token in their own shell.

The host must be a Salesforce domain unless `--allow-custom-host` is set. TLS verification can't be turned off.

## `sfsec version`

Prints the version.

## `sfsec doctor`

Checks connection, API version, remaining daily API requests, and the scanning user's permissions.
Flags: `--target-org`, `--instance-url`, `--access-token-stdin`, `--api-version` (default 62.0), `--allow-custom-host`.

## `sfsec scan`

Collects and analyses in one step.

| Flag | Meaning |
| --- | --- |
| `--out DIR` | Output directory. Default `./sfsec-report-<orgid>-<timestamp>`. Must be empty unless `--overwrite`. |
| `--format LIST` | Comma list of `console`, `json`, `html`, `sarif`, `csv`, `md`. Default `console,json,html`. |
| `--open/--no-open` | Open the HTML report. Agents always pass `--no-open`. |
| `--fail-on SEV` | `critical`, `high`, `medium`, `low`, `info`, `none`. Default `high`. Security findings only. |
| `--fail-on-practices SEV` | Same for Platform Health. Default `none`. |
| `--fail-on-new` | Fail only on findings new versus `--baseline`. |
| `--baseline FILE` | A previous `report.json` to diff against. |
| `--modules LIST` | `security`, `practices`, or both (default). |
| `--only ID/CATEGORY` | Run only these rules. Repeatable. |
| `--skip ID/CATEGORY` | Skip these rules. Repeatable. |
| `--config FILE` | `sfsec.yaml` with thresholds, disabled rules, severity overrides, suppressions. |
| `--save-snapshot/--no-save-snapshot` | Keep `snapshot.json`. Default on. |
| `--no-source` | Skip Apex, Visualforce, Aura, and LWC bodies. Code rules become not evaluated. |
| `--redact-pii` | Replace usernames, emails, names, and IP addresses. |
| `--deep` | Run capped aggregate data-skew queries. More API calls. |
| `--max-records N` | Per-query record cap. Default 50000. |
| `--concurrency N` | Parallel requests. Default 4. |
| `--api-version V` | Default 62.0, capped at the org's highest. |
| `--strict` | Exit 3 when any dataset ends in error. |
| `--force` | Collect even with fewer than 500 API requests left. Only with the user's say-so. |
| `--overwrite` | Write into a non-empty output directory. |

## `sfsec collect`

Collects a snapshot only: `--out FILE` (required) plus the collection flags of `scan`
(`--no-source`, `--redact-pii`, `--deep`, `--max-records`, `--concurrency`, `--force`, `--strict`).

## `sfsec analyze SNAPSHOT`

Analyses a saved snapshot with no org access. Takes `--format`, `--out`, `--open/--no-open`, `--config`,
`--baseline`, `--fail-on`, `--fail-on-practices`, `--fail-on-new`, `--modules`, `--only`, `--skip`,
`--overwrite`, and `--max-snapshot-bytes`.

## `sfsec rules list` / `sfsec rules show ID`

`list` takes `--format table|json|md`, `--category`, and `--module security|practices`. `show` prints one
rule's description, risk, remediation, and references. An unknown id exits 2.

## `sfsec diff OLD NEW`

Compares two `report.json` files. `--format console|json`.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No unsuppressed finding at or above the threshold. |
| 1 | A finding at or above the threshold, or a new one with `--fail-on-new`. |
| 2 | Usage, authentication, configuration, or an unreadable snapshot or report. |
| 3 | `--strict` and at least one dataset ended in error. Output is still written. |
| 130 | Interrupted. No half-written files. |
