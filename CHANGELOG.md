# Changelog

## Unreleased

- CI runs once per change (pushes to `main` and pull requests, not both for
  the same branch), cancels superseded PR runs, and no longer fails when
  GitHub has no macOS runner available. macOS tests still run and report.
- Claude Code plugin and agent skill. The repo is now a plugin marketplace
  (`.claude-plugin/marketplace.json`) with an `sfsec` plugin whose
  `org-security-scan` skill runs scans, triages findings with a bundled
  standard-library script, and drafts fixes, suppressions, and CI gates.
- CODE-004 finds secrets assigned to camelCase or compound names
  (`clientSecret`, `accessToken`, `DB_PASSWORD`), credentials in request
  bodies (`client_secret=`, `password=`), and `Basic` auth headers. URLs,
  short values, and concatenated values are not reported.
- Secret matching no longer slows down quadratically on sources with many
  matches.
- Writing reports and snapshots works on Windows with Python 3.10 to 3.12,
  which have no `os.fchmod`. CI adds macOS tests and a Windows smoke run.
- Release: PyPI publishing uses trusted publishing only, the tag must be on
  `main`, and pip-audit and bandit run before upload.
- SOAP fault messages are scrubbed of the current access token as well as
  session-id patterns.

## 0.3.1

Local HTML review.

- The HTML report is a self-contained review page. Each row is a finding, a
  coverage gap, or a rule error, with severity, evidence, and the rule's
  remediation as feedback. Filters, view buttons, and arrow keys stay inside
  the file. Nothing is loaded from the network.
- `scan` and `analyze` open that file in the local browser. `--no-open` skips
  it. A missing browser prints a warning and does not change the exit code.
  `analyze` writes HTML by default, together with the console summary and JSON.
- Security category scores and Platform Health cards include a legend. The
  number is the category score (0–100). The letter is the grade: A 90+,
  B 80+, C 70+, D 60+, F below 60.
- Guest object access follows Salesforce guest-user least privilege. Read, and
  Create on an object that is not sensitive, is not a finding. Read or Create
  on a sensitive object is medium. Edit or Delete is high. View All or Modify
  All is critical. A guest sharing rule with no criteria is critical. A
  criteria-based Read rule on any other object is not.
- `GUEST-009` flags a Visualforce page granted to a guest when its controller
  or extension is `without sharing`, or exposes Aura or Remote Action without
  a sharing keyword. The platform login and error pages are ignored. The
  scanner does not request the site.

## 0.3.0

Platform Health, a second module beside the security catalogue.

- Rules carry a module, `security` or `practices`. The practices ids are BPA,
  BPF, BPL, BPD, BPU, BPX, and BPO. The top-level score is the security
  score when security ran, and null when it did not. `modules.practices` is
  the Platform Health score.
- `scan` and `analyze` take `--modules`. The default is both. `--fail-on`
  still looks only at security findings. `--fail-on-practices` defaults to
  none. `sfsec rules list --module practices` lists the new catalogue.
- `--deep` runs capped ownership and account-skew aggregates. Without it
  those checks are not evaluated.
- Reports separate the two modules. HTML has a module filter. CSV adds
  `module` as the last column. JSON keeps the existing top-level fields.

## 0.2.0

Production hardening.

- SOAP is parsed with defusedxml, with a body cap, and instance URLs stay on
  Salesforce hosts unless `--allow-custom-host` is set. TLS cannot be disabled.
- Console, HTML, Markdown, and CSV escape org-controlled text. HTML reports
  carry a hash-based Content-Security-Policy.
- Snapshots mask hardcoded secrets in source bodies. `--redact-pii` applies
  before analysis, so every report and the snapshot lose usernames, emails,
  names, and raw login addresses. Login history stores a network prefix.
- Output directories are private, atomic, and not written through a symlink.
  `--overwrite` is required for a non-empty directory. `--strict` exits 3
  after the report when a dataset errored. Ctrl-C exits 130.
- Large `IN` lists are chunked. Unlicensed features stay not-evaluated with
  an actionable reason. User and sharing checks follow Salesforce values.
- CI pins Actions by commit, runs pip-audit and bandit, and tests Python 3.14.
  mypy is strict. Coverage fails under 90%. The pytest dev dependency is
  9.0.3 or newer.

## 0.1.0

First release of the read-only Salesforce org security scanner.

- Collect a snapshot over the REST, Tooling, and Metadata APIs. The client
  refuses every write.
- Analyse the snapshot offline with the v1 rule catalogue (privileged access,
  users, authentication, session, password, network, sharing, guest access,
  integrations, custom code, monitoring, and data exposure).
- Commands: `scan`, `collect`, `analyze`, `doctor`, `rules`, `diff`, and
  `version`.
- Reports: console, JSON, HTML, SARIF 2.1.0, CSV, and Markdown.
- `--fail-on` and `--fail-on-new` for CI. The default threshold is `high`.
  `--fail-on none` does not fail the process on findings. `--redact-pii`
  for snapshots that will be shared.
