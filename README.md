# sfsec

`sfsec` is a read-only scanner for Salesforce org security configuration.
It collects a snapshot, then analyses that snapshot offline. Rules never call
the network. The HTTP client refuses every write: only `GET`, plus SOAP
metadata `listMetadata`, `readMetadata`, and `describeMetadata`, can leave the
process.

Reports are console, JSON, HTML, SARIF 2.1.0, CSV, and Markdown.

## Install

```bash
pipx install .
```

`pipx` puts the `sfsec` command on your path. For development, create a virtual
environment and install the dev extra:

```bash
python3.12 -m venv .venv
.venv/bin/pip install -e '.[dev]'
```

## Quick start

Authenticate with the Salesforce CLI, then scan that org by alias. Pass
`--target-org` on every command. `sfsec` does not change the CLI's default org.

```bash
sf org login web --alias my-org
sfsec doctor --target-org my-org
sfsec scan --target-org my-org --fail-on high
sfsec scan --target-org my-org --quiet
```

`--quiet` and `--debug` can be placed before the command or on `scan`,
`analyze`, `collect`, and `doctor`. `--quiet` prints one summary line.

`doctor` checks connectivity, the API version, limits, and whether each
dataset can be described. It does not query rows. `scan` writes a directory
`./sfsec-report-<orgid>-<timestamp>/` containing `snapshot.json`, `report.json`,
`report.html`, and the console summary. Add formats with
`--format json,html,sarif,csv,md,console`.

Token auth, when the Salesforce CLI is not available. The token is an
environment variable or stdin. There is no `--access-token` flag, so it does
not land in shell history.

```bash
export SFSEC_ACCESS_TOKEN="..."
sfsec scan --instance-url https://example.my.salesforce.com --fail-on high
```

Or `sfsec scan --instance-url URL --access-token-stdin` and pipe the token.

To analyse a snapshot you already have, without contacting an org:

```bash
sfsec analyze snapshot.json --format json,html,sarif,csv,md --out ./sfsec-out
sfsec diff previous.json current.json
```

## Permissions

Minimum access is **API Enabled** and **View Setup and Configuration**.
Full coverage also needs **Modify All Data** (Health Check), **Manage MFA in
API**, **View All Users**, and **Author Apex** or **View All Data** for code
and document bodies, as applicable. Datasets the user cannot read become
`NOT_EVALUATED`. The scan still finishes.

The full list, generated from the collectors, is
[docs/PERMISSIONS.md](docs/PERMISSIONS.md).

Deploy the permission set in `scanner-permset` and assign it to the scanning
user. It grants that list, including Modify All Data because Health Check
will not return without it, and Manage Multi-Factor Authentication in API
(`ManageTwoFactor`). It does not grant `TwoFactorApi`. That permission
requires MFA on API logins and does not make `TwoFactorMethodsInfo` visible.
Salesforce will not save Author Apex, Customize Application, Modify All Data,
or Manage Multi-Factor Authentication in API by themselves. The permission set
also includes the dependencies those four require. The scanner still only
sends read requests.

```bash
sf project deploy start -d scanner-permset --target-org X
sf org assign permset -n SFSEC_Scanner --target-org X
```

`sfsec doctor` prints the missing permission or feature for every unavailable
dataset, and the same deploy-and-assign commands.

## CI

Exit 0 when every unsuppressed finding is below the fail threshold. When
neither `--fail-on` nor `fail_on` in the config is set, the threshold is
`high`: exit 1 if any unsuppressed finding is high or critical.
`--fail-on none` disables that check. A value in the config is used when
the flag is omitted, and the flag overrides the config. `--fail-on-new`
fails only findings that are new versus `--baseline`, at the same threshold.
`none` does not fail on new findings either. Exit 2 is usage, auth, or a
bad snapshot or report. Exit 3 is `scan --strict` or `collect --strict`
when a dataset ended in error. The report is still written. Ctrl-C exits 130.

Pipe `SFDX_AUTH_URL` into the Salesforce CLI, then scan. The example uploads
nothing by itself. The workflow in this repo uploads SARIF only on a push to
`main`.

```yaml
- name: Authenticate
  env:
    SFDX_AUTH_URL: ${{ secrets.SFDX_AUTH_URL }}
  run: echo "$SFDX_AUTH_URL" | sf org login sfdx-url --sfdx-url-stdin --alias ci-org
- name: Scan
  run: sfsec scan --target-org ci-org --fail-on high --format sarif --out sfsec-report
```

The SARIF file is `sfsec-report/report.sarif`. Code findings carry
`force-app/main/default/...` paths and line numbers so GitHub code scanning
can annotate an SFDX repository.

## Production use

Use a dedicated user. Do not scan with a shared administrator login. Create a
permission set and assign only that set. The client still refuses every write;
the permissions are what Salesforce requires before it returns each dataset.

Minimum, so a scan finishes and missing datasets stay `NOT_EVALUATED`:

- API Enabled
- View Setup and Configuration

Full catalogue, when the org has the feature. The same names are in
[docs/PERMISSIONS.md](docs/PERMISSIONS.md):

- Modify All Data (Health Check only; Salesforce requires it to read that object)
- Manage Multi-Factor Authentication in API
- View All Users
- Author Apex
- Customize Application
- View All Data
- Manage Users
- View Event Log Files
- Transaction Security
- Manage Encryption Keys

CI should use the JWT bearer flow. Store the consumer key, the private key, and
the username as secrets. Do not print `sf org display` and do not commit the
key. `sfsec` does not change the CLI default org.

```bash
sf org login jwt \
  --client-id "$SF_CONSUMER_KEY" \
  --jwt-key-file "$SF_JWT_KEY_FILE" \
  --username "$SF_USERNAME" \
  --instance-url https://login.salesforce.com \
  --alias ci-org
sfsec scan --target-org ci-org --fail-on high --format sarif,json --out sfsec-report
```

A token without the CLI is `SFSEC_ACCESS_TOKEN` or `--access-token-stdin`.
There is no `--access-token` flag. Reports and the snapshot are mode `0600`
in a directory mode `0700`. Pass `--redact-pii` before a report leaves the
machine. Login-history addresses are stored as a network prefix either way.
See [docs/PRIVACY.md](docs/PRIVACY.md).

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | No unsuppressed finding at or above the fail threshold. |
| 1 | A finding at or above the threshold, or a new one with `--fail-on-new`. |
| 2 | Usage, authentication, configuration, or a snapshot or report that cannot be read. |
| 3 | `--strict`, and at least one dataset status is `error`. The report is still written. |
| 130 | Interrupted. Output files are not left half-written. |

### Score

The score is 0 to 100. Each evaluated category starts at 100 and loses points
for unsuppressed findings, capped per rule. The overall score is the rounded
mean of categories that had a pass or a fail. An unsuppressed critical finding
limits it to 49. An unsuppressed high finding limits it to 69. Grades are
A at 90, B at 80, C at 70, D at 60, and F below that. Coverage is the share of
applicable rules that returned pass or fail. A warning is printed when coverage
is below 70%. `NOT_EVALUATED` does not lower the score. It lowers coverage.

## Troubleshooting

- `sf` is missing: install the Salesforce CLI, or pass `--instance-url` and
  `SFSEC_ACCESS_TOKEN`. On Windows the `sf.cmd` shim is resolved with `which`.
- The instance host is rejected: it must be https and a Salesforce domain
  (`*.salesforce.com`, `*.force.com`, `*.salesforce-setup.com`,
  `*.sfcrmproducts.cn`, `*.salesforce.mil`, `*.cloudforce.com`, and Government
  Cloud hosts). `--allow-custom-host` is the explicit exception. Credentials
  in the URL are rejected.
- A corporate proxy: standard `HTTPS_PROXY` is used. Point
  `SSL_CERT_FILE` or `REQUESTS_CA_BUNDLE` at the corporate CA bundle.
  Certificate verification cannot be turned off.
- Daily API limit during the scan: remaining datasets are `error` with reason
  `api_limit`, and the report is still written. `--strict` then exits 3.
  `--force` only skips the preflight check that remaining requests are at
  least 500.
- A rule is `NOT_EVALUATED`: the reason names the missing dataset or the
  permission or licence (Experience Cloud, Sites, Shield, Event Monitoring,
  Health Check, MFA). That is not a scan error.
- Connected-app metadata can return `UNKNOWN_EXCEPTION` for one name, often
  a managed package. Those names are skipped or recorded as
  `fullName:ERROR_CODE`. The dataset stays `ok` when another name was read.
  A rule does not pass while any name failed. External client apps are
  collected the same way, without consumer keys or secrets.
- The output directory is not empty: pass `--overwrite`. A symlink is refused.
- A baseline from another org or another sfsec major version prints a warning.
  The diff is still shown. The warning does not include the org id.
- `--debug` logs at DEBUG and tracebacks do not include local variables.
  The access token is scrubbed from log lines and exception text.

## Configuration

Copy `sfsec.example.yaml` to `sfsec.yaml` and pass `--config sfsec.yaml`.
Every key is optional. Unknown keys are an error.

- `fail_on` — `critical`, `high`, `medium`, `low`, `info`, or `none`.
  Omitted means `high`. `none` does not fail the process on findings.
  This threshold applies to security findings only.
- `fail_on_practices` — the same values, for Platform Health findings.
  Omitted means the process does not fail on practices findings.
- `modules` — `security`, `practices`, or both. Omitted means both.
- `rules.disable` — rule ids that become `NOT_EVALUATED`.
- `rules.severity_overrides` — replace a rule's severity.
- `thresholds` — limits such as `max_modify_all_data_users`, `inactive_days`,
  `min_password_length`, and `sensitive_objects`.
- `suppressions` — `rule`, optional `entity`, `reason`, and `expires`.
  An expired suppression is ignored and reported as a warning. Suppressed
  findings do not change the score and do not fail CI.

## Modules

A scan runs two modules. Security is the existing catalogue. When it ran,
the quiet line prints it as `score=` and appends `health=` for Platform
Health. A practices-only run prints `health=` and leaves the top-level JSON
`score` null. Platform Health does not change the security grade.

```bash
sfsec analyze snapshot.json --modules security
sfsec analyze snapshot.json --modules practices --fail-on-practices high
sfsec rules list --module practices
sfsec scan --target-org <alias> --deep
```

`--deep` adds capped aggregate queries for ownership skew and account data
skew. Those rules are not evaluated when the flag is omitted. The query
cost is stored on the snapshot.

## Rules

The catalogue is [docs/RULES.md](docs/RULES.md), generated by
`sfsec rules list --format md` and grouped by module.
`sfsec rules show PRIV-001` prints one rule, including its module.

## Read-only guarantee

The client raises before sending anything other than `GET`, or a SOAP POST
whose Body is not exactly one of `listMetadata`, `readMetadata`, or
`describeMetadata` on `/services/Soap/m/<version>`. A Body with zero or
several children is refused. Redirects are not followed. An absolute URL is
sent only when it is https and its host and port are the instance URL, so
the access token is never sent to another host. Access tokens are scrubbed
from exceptions and logs. Snapshots and reports are written mode `0600`.

## Limitations

- Code findings are heuristic. A safe pattern in a comment is ignored. A
  method that enforces user mode anywhere in that method is treated as
  enforcing it for the whole method.
- Managed-package source is not scanned. Queries keep the org's own namespace
  and unpackaged code.
- Guest checks read configuration. They do not open a site or log in as the
  guest user.
- Health Check fallbacks for session and password settings do not run when
  Health Check risks were collected. The native Health Check rules cover those
  settings instead.
- A scratch-org run is recorded in [docs/LIVE_VALIDATION.md](docs/LIVE_VALIDATION.md).
  Counts there are from that org, not a guarantee for every org.
