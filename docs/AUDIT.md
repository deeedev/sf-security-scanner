# Phase 6 audit

Read-only review of `src/sfsec`, `tests`, `.github`, `pyproject.toml`, and `docs` before the hardening fixes. No code was changed for this document. Each checklist item is `confirmed` (fix required), `already handled` (cite), or `not applicable`.

Severity: **high** can leak a token, a secret, or org data, or can turn a scan into an error on a normal org. **medium** is an injection, a false result, or a missing control with a practical workaround. **low** is defence in depth or a documentation gap.

## Summary

| id | severity | location | verdict |
| --- | --- | --- | --- |
| SEC-01 | high | `src/sfsec/client/metadata_soap.py` | fixed (`defusedxml`, DOCTYPE/ENTITY reject, 8 MiB cap; `tests/test_client.py`) |
| SEC-02 | high | `src/sfsec/report/console.py` | fixed (`terminal_text`; `tests/test_reports.py::test_console_escapes_markup_and_strips_ansi`) |
| SEC-03 | medium | `src/sfsec/report/templates/report.html.j2` | fixed (style and script sha256, `img-src data:`, https links without userinfo; `tests/test_reports.py`) |
| SEC-04 | medium | `src/sfsec/report/markdown_report.py` | fixed (`markdown_text`; `tests/test_reports.py`) |
| SEC-05 | medium | `src/sfsec/report/csv_report.py` | fixed (full-width formula characters and leading tab/CR/LF; `tests/test_reports.py`) |
| SEC-06 | low | `src/sfsec/report/sarif_report.py` | already handled; regression test locks percent-encoding and the absence of token fields |
| SEC-07 | high | `src/sfsec/auth.py` | fixed (target-org checks, `shutil.which`, warnings-before-JSON; `tests/test_auth.py`) |
| SEC-08 | high | `src/sfsec/logging.py` | fixed (`show_locals=False`, exception scrub; `tests/test_output_safety.py`). Report-format leak coverage stays with the report fixes. |
| SEC-09 | high | `src/sfsec/collect/mask_source.py` | fixed (masked matches stored, bodies masked, CODE-004 prefers them; `tests/test_rules.py`) |
| SEC-10 | high | `src/sfsec/snapshot.py` | fixed (0700 dir, 0600 atomic replace, symlink refusal, `--overwrite`; `tests/test_output_safety.py`) |
| SEC-11 | high | `src/sfsec/auth.py` | fixed (https, Salesforce host suffixes, no userinfo, path stripped, `--allow-custom-host`; `tests/test_auth.py`) |
| SEC-12 | medium | `src/sfsec/client/http.py` | fixed (SSL context, never disabled, `SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE`, `trust_env`; `tests/test_client.py`) |
| SEC-13 | medium | `src/sfsec/analyzers/limits.py` | fixed (1,000,000 character cap; 200 KB input finishes under 2 s; `tests/test_analyzers.py`) |
| SEC-14 | medium | `src/sfsec/snapshot.py` | fixed (64 MiB cap, symlink refusal, non-object JSON is `SnapshotError`; `tests/test_output_safety.py`) |
| SEC-15 | medium | `.github/workflows/ci.yml` | fixed (Actions pinned by commit, workflow `contents: read`, `security-events: write` only on the upload job, Dependabot, pip-audit, bandit, Python 3.14) |
| PRV-01 | high | `src/sfsec/collect/redact.py` | fixed (federation ids, audit display, every report; `tests/test_privacy.py`) |
| PRV-02 | medium | `src/sfsec/collect/datasets/standard.py` | fixed (unused fields dropped, login IPs always /24, public URL stays host-only) |
| PRV-03 | medium | `docs/PRIVACY.md` | fixed |
| PRV-04 | medium | `src/sfsec/scrub.py` | fixed (emails stripped from logs and rule errors; `tests/test_privacy.py`) |
| EDGE-20 | medium | `src/sfsec/collect/soql.py` | fixed (URL-budget IN chunks, MFA above 2000 rows, second EntityDefinition page, partial_data evidence; `tests/test_edge.py`) |
| EDGE-21 | high | `src/sfsec/client/http.py` | fixed (refresh lock, one refresh reused by other workers; `tests/test_client.py`) |
| EDGE-22 | medium | `src/sfsec/cli.py` | fixed (`scan --strict` exits 3 and still writes the report; `tests/test_edge.py`) |
| EDGE-23 | medium | `src/sfsec/cli.py` | fixed (exit 130, atomic writes; `tests/test_output_safety.py`) |
| EDGE-24 | medium | `src/sfsec/client/http.py` | fixed (failed readMetadata names kept, other chunks kept; `tests/test_output_safety.py`) |
| EDGE-25 | medium | `src/sfsec/engine/runner.py` | fixed (unlicensed datasets stay NOT_EVALUATED with an actionable hint; `tests/test_edge.py`) |
| EDGE-26 | low | `src/sfsec/timeutil.py` | fixed (fractional `+0000`, Z, date-only; rules do not call `datetime.now`; `tests/test_edge.py`) |
| EDGE-27 | low | `src/sfsec/collect/soql.py` | already handled; regression test locks the org namespace clause |
| EDGE-28 | medium | `src/sfsec/auth.py` | fixed (same host policy as SEC-11, including sandbox, scratch, mil, and China hosts) |
| EDGE-29 | low | `src/sfsec/config.py` | fixed (safe YAML, unknown keys, bad severities, unknown suppression ids warn; `tests/test_edge.py`) |
| EDGE-30 | low | `src/sfsec/engine/runner.py` | fixed (different org or tool major version warns; the diff still runs; org ids are not printed) |
| RULE-31 | medium | `src/sfsec/rules/auth.py` | fixed (OWD values, Health Check risk aliases, user types, frozen users still count; `tests/test_edge.py`) |
| RULE-32 | medium | `src/sfsec/rules/code.py` | fixed (test classes excluded from CODE-002/003/009; multiline and quoted-annotation fixtures) |
| QUAL-33 | medium | `pyproject.toml` | fixed (`strict = true`, Ruff S/PTH/RET/PL/TRY/ERA, coverage fail-under 90, version 0.2.0) |
| QUAL-34 | low | repo root | fixed (`CONTRIBUTING.md`, `.pre-commit-config.yaml`, `docs/THREAT_MODEL.md`) |
| QUAL-35 | low | `README.md` | fixed (scanning-user permissions, JWT bearer, secrets, exit codes, score, troubleshooting) |

## Checklist

### Security

1. **XML.** Confirmed, SEC-01. `parse_soap_response` and `soap_operation` call `xml.etree.ElementTree.fromstring` with no DOCTYPE/ENTITY rejection and no body cap. Fix: depend on `defusedxml`, reject DOCTYPE/ENTITY before parse, cap SOAP bodies.
2. **Terminal injection.** Confirmed, SEC-02. Console lines interpolate org names, titles, reasons, and warnings into Rich, which parses markup even with `no_color=True`. Control characters and ANSI are not stripped. Fix: `rich.markup.escape` plus a control/ANSI strip, with a test name `[red]x[/red]\x1b[2J`.
3. **HTML.** Confirmed, SEC-03. Jinja `autoescape=True` is already on (`html_report.py:223`) and https-only reference links are already filtered (`html_report.py:132`). The CSP uses `style-src 'unsafe-inline'` and `img-src 'none'`. The only `<script>` is the static filter (hashed). No JSON is embedded in that script today, so `</`, `<!--`, and U+2028/U+2029 are not escaped for a script context. No `target=_blank` was found. Fix: hash the stylesheet, set `img-src data:`, and escape any JSON that would be placed in a script.
4. **Markdown.** Confirmed, SEC-04. `_inline` only flattens newlines. Org-controlled text can inject links, images, HTML, mentions, and table rows.
5. **CSV.** Confirmed, SEC-05. `guard_cell` strips space/tab/CR/LF and then checks `=+-@`, so a leading tab before an ASCII formula is already guarded (`tests/test_reports.py` covers `\t+1`). Full-width `＝＋－＠` and a full-width space before a formula are not.
6. **SARIF.** Already handled, SEC-06. Results are the same findings the JSON report carries (no snapshot bodies, no tokens). `artifact_uri` percent-encodes each path segment and drops `.` and `..` (`sarif_report.py:252`). A regression test will lock that; no behaviour change.
7. **sf CLI subprocess.** Confirmed, SEC-07. Argv is a list, the timeout is 60s, `FileNotFoundError` falls through to `sfdx`, and stdout is not logged. Missing: reject `--target-org` that starts with `-` or contains controls; resolve `sf` / `sf.cmd` with `shutil.which`; accept warnings printed before the JSON object.
8. **Token handling.** Confirmed, SEC-08. `Credentials.__repr__` hides the token (`auth.py:49`) and `scrub_text` covers session ids and bearer tokens. There is no Rich traceback install, so a later `show_locals=True` default is not pinned off. `--debug` appends `traceback.format_exc()` (`runner.py:175`), which does not include locals, but the secret-leak test only covers a 500 from `doctor`. Fix: `rich.traceback.install(show_locals=False)`, scrub uncaught traceback text, and extend the leak test to `--debug`, every report format, and the snapshot.
9. **Secrets in snapshots.** Confirmed, SEC-09. CODE-004 scans raw `Body` / `Markup` / `Source`, and those fields are stored verbatim. A match therefore remains in `snapshot.json`. Fix: at collection, store masked matches and mask the values inside the stored bodies; CODE-004 reads the precomputed matches.
10. **Output files.** Confirmed, SEC-10. Report and snapshot files are mode `0600` (`snapshot.py:140`). The parent directory is created with the process umask, not `0700`. Writes use `O_TRUNC` on the final path (not atomic), follow symlinks, and overwrite a non-empty output directory with no `--overwrite` flag.
11. **Instance URL.** Confirmed, SEC-11 and EDGE-28. `_validate_instance_url` requires https and drops the path, but any host is accepted, and a URL with userinfo (`https://token@host`) keeps the userinfo in `netloc`. Fix: Salesforce host suffixes, reject userinfo, strip path/query/fragment, `--allow-custom-host`.
12. **TLS.** Confirmed, SEC-12. `httpx.Client` is constructed without `verify=False`, and there is no disable flag. `trust_env` defaults to true, so proxy variables are already honoured, but `SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE` are not passed as the verify path, and this is not documented.
13. **ReDoS.** Confirmed, SEC-13. Analyzer regexes are linear (no nested overlapping quantifiers; see the review below). There is no per-file size cap, so a multi-megabyte body is still scanned. Fix: 1 MiB cap and a 200 KB pathological test under 2 seconds.
14. **Untrusted snapshot.** Confirmed, SEC-14. `load_snapshot` uses `json.loads` and pydantic (`extra=forbid` on the envelope). There is no `eval` or `pickle`. There is no size cap, and a non-object record or a wrong JSON type becomes `SnapshotError` only after the whole file is read. Fix: configurable cap, reject unexpected types as `SnapshotError`.
15. **Supply chain.** Confirmed, SEC-15. Actions are tagged `@v4` / `@v5` / `@v3`, not commit SHAs. `permissions` is set only on the package job, and that job has `security-events: write` for every step. No Dependabot, no `pip-audit`, no `bandit`, no Python 3.14. Runtime dependencies already have major upper bounds (`pyproject.toml:14`).

### Privacy

16. **`--redact-pii` coverage.** Confirmed, PRV-01. User `Username` / `Email` / `Name`, `CreatedBy.Username`, login `SourceIp`, and profile/network IP ranges are rewritten (`redact.py:12`). Not rewritten: `FederationIdentifier`, `DelegateUser`, emails or usernames embedded in `SetupAuditTrail.Display`, and the same strings once they have been copied into a report. Console prints `meta.scanning_user`, which is redacted only because the scanning-user row is. Reports are not passed through a second redaction pass. Fix: one redaction pass over every string field that can carry those values, then assert the known username is absent from the snapshot and from console, JSON, HTML, SARIF, CSV, and Markdown.
17. **Data minimisation.** Confirmed, PRV-02. `DistributionPublicUrl` is already reduced to scheme and host for every collection (`standard.py:36`). Login history still stores `Platform` and `AuthenticationServiceId`, which no rule reads, and `SourceIp` is the full address unless `--redact-pii` is set. Several other dataset fields are unused (listed under PRV-02). Decision, recorded in `DECISIONS.md` with the rule-to-field map: store login IPs as IPv4 `/24` and IPv6 `/64` by default, because no rule compares host bits; drop fields no rule reads.
18. **`docs/PRIVACY.md`.** Confirmed, PRV-03. Missing.
19. **Logs.** Confirmed, PRV-04. INFO lines are status and API version only (`http.py:299`, `http.py:425`). The formatter scrubs tokens, not emails or usernames. A rule exception message is copied into the result reason (`runner.py:172`) after a token scrub only.

### Edge cases

20. **Large orgs.** Confirmed, EDGE-20. `ParentId IN` and the MFA user-id fallback are chunked at 100 ids (`special.py:31`), which is usually under 16 KB but is not measured. `TwoFactorMethodsInfo` uses `LIMIT/OFFSET`. Salesforce rejects OFFSET above 2000, and once a page has been stored the collector marks the dataset truncated and stops (`special.py:195`), so a 2500-row org is incomplete. `EntityDefinition` already keyset-pages (`special.py:250`). `--max-records` sets `truncated` on SOQL datasets (`base.py:166`). No rule copies that flag into finding evidence.
21. **Token refresh.** Confirmed, EDGE-21. `_refresh_token` updates `self.credentials` and the Authorization header with no lock and no “already refreshed” check. Concurrent 401s each call `sf org display`.
22. **Daily API limit.** Confirmed, EDGE-22. A daily-limit error marks the dataset `error` / `api_limit` and stops later datasets (`collector.py:147`). `collect --strict` exits 3 (`cli.py:278`). `scan` has no `--strict`, so a partial scan cannot exit 3.
23. **Ctrl-C.** Confirmed, EDGE-23. `KeyboardInterrupt` is not caught. Writes truncate the destination first (`snapshot.py:141`), so an interrupt leaves a partial file. Exit 130 is not mapped.
24. **Partial metadata.** Confirmed, EDGE-24. `metadata_read` aborts the whole call when one chunk of 10 raises (`http.py:207`). `MetadataDataset.collect` then fails the dataset (`metadata.py:130`).
25. **Unlicensed features.** Confirmed, EDGE-25. `NOT_FOUND`, `FUNCTIONALITY_NOT_ENABLED`, and HTTP 403/404 already become `unavailable`, and missing datasets become `NOT_EVALUATED` rather than `ERROR` (`runner.py:195`). The reason is the raw API text, not an actionable sentence for Communities, Sites, Shield, Event Monitoring, or Health Check. A test will lock “unavailable, never error” for each of those objects and the hint text.
26. **Nulls, unicode, dates, clock.** Confirmed, EDGE-26. `parse_datetime` accepts `Z`, `+0000`, and date-only (`timeutil.py:24`). Rules take `ctx.now` and do not call `datetime.now()` (the only `datetime.now` calls are `timeutil.py:12` and the analysis fallback in `runner.py:56`). There is no test for unicode names, very long names, every Salesforce datetime shape, or a static ban on `datetime.now` under `rules/`.
27. **Org namespace.** Already handled, EDGE-27. `namespace_clause` keeps `null` and the org namespace when it matches `^[A-Za-z][A-Za-z0-9_]{0,14}$` (`soql.py:139`), and the code datasets use it (`standard.py:50`). A regression test will lock the clause; no behaviour change.
28. **Instance URL shapes.** Confirmed, EDGE-28. Same gap as SEC-11. Sandbox, scratch, production, enhanced-domain, and Government Cloud hosts are not allow-listed.
29. **Config.** Confirmed, EDGE-29. Unknown keys and bad severities already fail closed (`config.py:32`, `yaml.safe_load` at `config.py:97`). Expired suppressions already warn (`suppressions.py:22`). A suppression whose rule id is unknown is silent. Fix: warn, and keep `safe_load` (test a `!!python` tag).
30. **Baseline org and version.** Confirmed, EDGE-30. `diff_reports` compares fingerprints only. A baseline from another org or another major version is not mentioned. Fix: warn, and still compute the diff.

### Rule accuracy

31. **Salesforce semantics.** Confirmed, RULE-31.
    - OWD: `_access_kind` strips non-alphanumerics, so `ReadWrite`, `ReadWriteTransfer`, and `FullAccess` already match. `ControlledByLeadOrContact` is missing from `_CONTROLLED` (`share.py:23`), so that external default is reported as exposed.
    - Health Check: `_risk_name` uppercases but does not turn `High Risk` into `HIGH_RISK` (`hc.py:146`). Those rows are ignored.
    - Users: `active_internal_users` is `IsActive` and `UserType == Standard` (`context.py:118`), so guest, portal (`PowerPartner`, `PowerCustomerSuccess`, `CustomerSuccess`, `CspLitePortal`), and Chatter (`CsnOnly`) users are not internal. Inactive users are excluded by `IsActive is True`. Permission-set findings already require an active assignee (`priv.py:131`, `context.py:210`). Gaps: a Standard user on the Salesforce Integration licence is not recognised unless the name matches the regex; `PermissionsApiUserOnly` is only consulted by PRIV-004; frozen users stay in the active set (correct for the freeze rule, and they must not be treated as inactive). SSO via `FederationIdentifier` is already excluded from AUTH-001 except administrators (`auth.py:51`).
    - Fix and test: `ControlledByLeadOrContact`; risk aliases including `High Risk`; integration licence and API-only users are not counted as interactive internal users for MFA; inactive users and empty permission sets stay free of findings.
32. **CODE false positives.** Confirmed, RULE-32. Bind variables, `escapeSingleQuotes`, `queryWithBinds`, comments, and string literals already have fixtures (`tests/fixtures/source/apex/injection_*.cls`, `no_sharing_string.cls`) and are covered by `tests/test_analyzers.py`. `@isTest` classes are not excluded from CODE-002, CODE-003, or CODE-009. There is no multi-line statement fixture. Fix: exclude test classes by default for those three rules, and add the negative and multi-line fixtures.

### Code quality

33. **Types, lint, dead code.** Confirmed, QUAL-33. mypy is strict-ish (`disallow_untyped_defs`) but `strict` is not true (`pyproject.toml:56`). Ruff selects `E,F,I,UP,B,SIM,RUF` only. Version is already a single source (`src/sfsec/version.py`, Hatch `path`). `print` is not used; console output goes through Rich or Click. Public functions mostly have docstrings. The error hierarchy is `SfsecError` (`errors.py`). Fix: `strict = true` with no blanket ignore, add Ruff `S`, `PTH`, `RET`, `PL`, `TRY`, `ERA` and tune the noisy rules, delete dead code found while doing that.
34. **Contributor and threat docs.** Confirmed, QUAL-34. No `CONTRIBUTING.md`, no `.pre-commit-config.yaml`, no `docs/THREAT_MODEL.md`.
35. **README.** Confirmed, QUAL-35. Quick start and CI exist. Missing: least-privilege scanning user with the exact permission-set permissions, JWT bearer via `sf org login jwt`, how secrets are handled, the exit-code table, how to read the score, and troubleshooting.

## Regex review (SEC-13)

| pattern | file | backtracking |
| --- | --- | --- |
| `_METHOD` | `analyzers/patterns.py:22` | The repeated groups require a keyword or whitespace, so a long run of letters fails in linear time. Still bounded by the 1 MiB cap. |
| `_ASSIGN`, `_QUERY_CALL`, secret assignment | `patterns.py:35`, `secrets.py:18` | Negated classes (`[^;]`, `[^']`) are linear. |
| `_SCRIPT` | `patterns.py:106` | Lazy `.*?` up to `</script>` is linear. A missing close tag scans the rest of the file once. |
| `SESSION_ID_RE`, `BEARER_RE` | `scrub.py:8` | Fixed-shape tokens. Linear. |
| `INTEGRATION_RE` | `support.py:38` | Alternation of literals. Linear. |

No catastrophic pattern was found. The cap is still required so a pathological file cannot dominate a scan.

## Field minimisation preview (PRV-02)

Dropped only when a later grep confirms no rule reads the field. Kept when a rule, a collector transform, or the snapshot meta reads it. Login `SourceIp` is kept and stored as a network prefix (decision above). `DistributionPublicUrl` stays host-only.

Candidates to drop: `Organization.DefaultCalendarAccess`, `DefaultPricebookAccess`, `DefaultCampaignAccess`, `TrialExpirationDate`; `SecurityHealthCheck.CustomBaselineId`; `User.UserRoleId`, `IsPortalEnabled`, `LastPasswordChangeDate`; `LoginHistory.Platform`, `AuthenticationServiceId`; `SetupAuditTrail.DelegateUser` (after Display redaction, if still unused); `Site.Subdomain`, `UrlPathPrefix`, `SiteType`, `GuestUserId`, `MasterLabel`; `Network.UrlPathPrefix`, `SelfRegProfileId`, `OptionsAllowMembersToFlag`, `OptionsShowAllNetworkSettings`. The fix commit records the final map in `docs/DECISIONS.md`.

## Fix groups

1. Security transport and output: SEC-01, SEC-07, SEC-08, SEC-10, SEC-11, SEC-12, EDGE-21, EDGE-23, EDGE-28.
2. Reports: SEC-02, SEC-03, SEC-04, SEC-05, SEC-06 test.
3. Secrets in snapshots and analyzers: SEC-09, SEC-13, SEC-14, RULE-32.
4. Privacy: PRV-01, PRV-02, PRV-03, PRV-04.
5. Edge cases and rules: EDGE-20, EDGE-22, EDGE-24, EDGE-25, EDGE-26, EDGE-27 test, EDGE-29, EDGE-30, RULE-31.
6. Quality, supply chain, docs: SEC-15, QUAL-33, QUAL-34, QUAL-35, version 0.2.0.
