# Architecture

`sfsec` is a single Python package. A scan has two phases. Collection talks
to one org and writes a snapshot. Analysis is a pure function of that
snapshot plus optional config. Rules never receive an HTTP client.

## Commands

| Command | Network | What it does |
| --- | --- | --- |
| `scan` | yes | Collect, save `snapshot.json` unless `--no-save-snapshot`, analyse, write reports |
| `collect` | yes | Write a snapshot only |
| `analyze` | no | Read a snapshot and write reports |
| `doctor` | yes | Versions, limits, and a describe per dataset. No row queries |
| `rules` | no | List or show the catalogue |
| `diff` | no | Fingerprint diff of two report files |
| `version` | no | Print the package version |

`--debug` and `--quiet` are on the top-level group and on `scan`, `analyze`,
`collect`, and `doctor`. `sfsec scan --quiet` and `sfsec --quiet scan` both
print one summary line. A Click usage error prints Click's message and exits
2, with no traceback. `--target-org` is required whenever a command contacts
an org. The default org is never changed.

Exit 0 is below the fail threshold. When neither `--fail-on` nor config
`fail_on` is set, that threshold is `high`. `--fail-on none` (or
`fail_on: none`) does not fail on findings. Exit 1 is a finding at or above
the threshold, or a new finding when `--fail-on-new` is set and the
threshold is not `none`. Exit 2 is usage, auth, config, or a file that is
not a snapshot or a report. Exit 3 is `scan --strict` or `collect --strict`
when any dataset status is `error`. The report is still written. Ctrl-C exits 130.

## Authentication

`auth.py` resolves credentials in this order: `--target-org` via
`sf org display --json` (and `sfdx force:org:display` only when the `sf`
binary is missing), or `--instance-url` with `SFSEC_ACCESS_TOKEN` or
`--access-token-stdin`. The requested `--api-version` is capped at the
highest version the org lists. A 401 retries once with a refreshed session
when a target org can be refreshed.

## Client

`client/http.py` is httpx. Public reads are versions, limits, sObject
describes, and queries used by the collectors. SOAP metadata
(`client/metadata_soap.py`) is limited to `listMetadata`, `readMetadata`,
and `describeMetadata`. Any other method, or a SOAP Body that does not
contain exactly one of those three operations, raises `ReadOnlyViolation`
before the request is sent.
Redirects are not followed. The instance URL must be https. An absolute
request URL is sent only when its scheme is https and its host and port
match that instance, so pagination cannot carry the access token to another
host.

Retries cover transport errors, HTTP 429 and 503, and
`REQUEST_LIMIT_EXCEEDED`. A daily API limit is not retried. The message is
scrubbed before it is stored or printed.

## Collection

`collect/collector.py` runs `organization` first so later queries know the
org namespace. The remaining datasets run in dependency waves on a thread
pool. A dependency that is not `ok` makes the dependent dataset
`unavailable` without an API call. A daily-limit failure marks datasets
that have not finished as `api_limit`.

SOQL is describe-driven (`collect/soql.py`). Missing required fields make
the dataset `unavailable`. Missing optional fields are omitted. Metadata
datasets (`collect/datasets/metadata.py`) use list plus read, and strip
consumer secrets and long certificate bodies. Source datasets can be
skipped with `--no-source`. `--redact-pii` rewrites usernames, emails,
names, and IP addresses before the snapshot is returned.

`collect/doctor.py` describes each dataset and does not page rows.

## Snapshot and engine

A snapshot is schema v1 (`snapshot.py`): meta, then every dataset with a
status of `ok`, `unavailable`, `error`, or `skipped`. Files are written
mode `0600`.

`engine/runner.py` selects rules, skips disabled rules and Health Check
fallbacks when Health Check risks were collected, and turns a missing
required dataset into `NOT_EVALUATED` with the dataset reason and the
permission name. An exception in one rule becomes `ERROR`. The other rules
still run. `duration_ms` is always 0 so two runs of the same snapshot
produce the same JSON. The analysis clock defaults to `collected_at`.

`engine/context.py` builds indexes once: effective permissions (profile
permission set, direct assignments, and permission-set groups), which active
users hold each permission set, guest permission sets, and active internal
users. A set is held when an active user's profile matches it or a
permission-set assignment names it. Guest profiles also count when any active
guest user or active site exists. Rules that judge a permission set or profile
skip one that nobody holds. `docs/DECISIONS.md` lists which rules do that.

Each category score starts at 100 and deducts unsuppressed `FAIL` findings,
capped per rule at twice that rule's weight, floored at 0. The overall score
is the rounded mean of categories that have at least one PASS or FAIL rule,
then capped: an unsuppressed critical finding limits it to 49, and otherwise
an unsuppressed high finding limits it to 69. Grades are A/B/C/D/F at
90/80/70/60, taken from that capped overall score. Coverage is evaluated
rules over applicable rules. Disabled rules and Health Check fallbacks that
did not run are left out of the denominator. Coverage below 70% adds a warning.

Suppressions match a rule, or a rule plus an entity id. `expires` is
inclusive. Expired entries are ignored and warned. Suppressed findings do
not change the score, do not fail CI, and are not part of the baseline diff.

`engine/baseline.py` compares unsuppressed `FAIL` fingerprints.
`report.diff` is `{new, resolved, unchanged_count}`.

## Rules and code analysis

Rules register at import with a stable id. Each one has a description,
risk, remediation that names a Setup path, and a Salesforce help or
developer URL. `docs/RULES.md` is the markdown listing of that registry.

`analyzers/source_cleaner.py` blanks comments and, when asked, string
contents, and keeps character offsets so a finding can name a line.
Sharing, SOQL injection, and open redirects scan cleaned source. Secrets,
hardcoded ids, and Visualforce attributes scan source with string contents
kept, because the signal is inside a literal. Managed-package bodies are
not queried.

## Reports

JSON (`report/json_report.py`) is the canonical model: sorted keys, stable
result order. HTML, SARIF, CSV, Markdown, and the console are derived from
that model.

- HTML is one file. CSS is inline. One static script filters the review
  list and shows the selected row's gap, severity, evidence, and remediation.
  Rows also expand with `<details>` when scripting is off or the page is
  printed. Jinja autoescape is on. The script hash and the stylesheet hash
  are in the content-security policy. There is no CDN and no network call.
  `scan` and `analyze` open the file in the local browser unless `--no-open`
  is set. JSON remains the model the page is rendered from.
- SARIF 2.1.0 puts one driver rule per rule id and one result per `FAIL`
  finding. `CODE-*` findings get an SFDX `physicalLocation` and a line
  number. `security-severity` is a string score. Tests validate the file
  against the vendored 2.1.0 schema.
- CSV is one row per affected item, with a `'` prefix when a cell would be
  a spreadsheet formula.
- Markdown is a summary plus findings grouped by severity, including a diff
  section when a baseline was supplied.

`analyze --out` may be one file when its suffix matches the only file
format. Otherwise it is a directory. `scan --out` is always a directory.
The default scan directory is `./sfsec-report-<orgid>-<timestamp>`.
Default formats for `scan` and `analyze` are console, JSON, and HTML.

## What this tree does not do

Collector and client tests use `respx` against `https://example.test`.
Scratch-org validation is recorded in `docs/LIVE_VALIDATION.md`. The
sentence above is the phase-3 boundary; later phases did run against
`sfsec-` scratch orgs.

## Platform Health

Rules have a `module` of `security` or `practices`. The runner scores each
module with the same formula. `Report.score` and `Report.summary` are the
security module when security rules ran, and null when they did not.
`Report.modules` holds `Security` and `Platform Health` when those modules
were selected. A module that was not selected is absent, not scored as empty.

`--fail-on` reads security findings. `--fail-on-practices` reads practices
findings and defaults to off. `--modules` defaults to both.
`--deep` is stored on `SnapshotOptions` and is the switch for the skew
dataset. Flow metadata is reduced to a projection before it is stored.
Code-pattern practices rules use `analyzers/source_cleaner.py` and
`analyzers/apex_practices.py`, and they keep the original offsets.
