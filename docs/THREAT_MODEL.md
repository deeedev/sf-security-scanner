# Threat model

`sfsec` reads a Salesforce org and writes a snapshot and reports on the
machine that ran it. It does not change the org. This note is the production
boundary for version 0.2.0. The audit ids are the rows in `docs/AUDIT.md`.

## Assets

- The access token and anything `sf org display` prints with it.
- The snapshot: setup, users, source, and login history.
- Reports sent to a pull request, a ticket, or a code-scanning upload.
- CI logs.
- The files on the operator's disk.

## Trust boundaries

| Boundary | What crosses it | What we do not trust |
| --- | --- | --- |
| Org API | SOAP XML, REST JSON, source, names, audit text | The org. A name or a page can contain markup, formulas, or a secret. |
| `sf` subprocess | Alias in, JSON out | The alias string and the CLI stdout. Stdout holds the token. |
| Local disk | Snapshot and reports | Another user on the machine, and a symlink planted in the output path. |
| Report recipient | HTML, Markdown, CSV, SARIF, console | A browser, a pull-request renderer, and a spreadsheet. |
| CI | Logs and the uploaded SARIF | The log viewer and anyone who can read the job output. |

## Threats and mitigations

| Threat | Mitigation |
| --- | --- |
| SOAP entity expansion or a huge body | `defusedxml`, reject `<!DOCTYPE` and `<!ENTITY`, 8 MiB cap (SEC-01). |
| Console markup or ANSI from an org string | Rich escaping and control-character stripping (SEC-02). |
| HTML script injection or an open redirect | Autoescape, a hash CSP, https-only reference links (SEC-03). |
| Markdown injection in a pull-request comment | Escape org strings, including mentions (SEC-04). |
| A CSV formula when the file is opened | Guard leading formula characters, whitespace, and full-width forms (SEC-05). |
| A secret in a SARIF upload | SARIF carries the same fields as the JSON report and encodes paths (SEC-06). |
| Shell injection or a logged token from `sf` | Argv list, alias checks, stdout never logged, `sf.cmd` via `which` (SEC-07). |
| A token in a traceback or a report | `SecretStr`, scrubbed exceptions, Rich `show_locals=False` (SEC-08). |
| A hardcoded secret copied into the snapshot | Matches stored masked; source bodies masked at collection (SEC-09). |
| A world-readable or partial report | Directory `0700`, files `0600`, atomic replace, no symlink follow, `--overwrite` (SEC-10). |
| A token sent to a non-Salesforce host | https allowlist, no userinfo, path stripped, TLS always on (SEC-11, SEC-12). |
| A huge or hostile source file | 1 MiB analyser cap, snapshot size cap, pydantic, no pickle (SEC-13, SEC-14). |
| A compromised Action or dependency | Actions pinned by commit, `contents: read`, Dependabot, `pip-audit`, Bandit (SEC-15). |
| A username or email in a shared report | `--redact-pii` on the snapshot before analysis, so every format inherits it (PRV-01). |
| More data than the rules use | Dropped fields, login addresses stored as a prefix, no public URL token (PRV-02, `docs/PRIVACY.md`). |
| Record bodies in a log line | INFO stays structural. DEBUG and exception text are scrubbed (PRV-04). |

Someone who can run `sfsec` against an org can already read what the scanning
user can read. The tool does not add a write, and it does not widen that
user's permissions. Least privilege for that user is in the README.
