# Implementation decisions

Phase 1 choices where `docs/PLAN.md` left room, plus limits of this build.
Read-only, deterministic, and graceful-degradation behaviour won every tie.

## Authentication

- `--api-version` is the requested version. `sf org display` `result.apiVersion` is ignored.
  On connect, `GET /services/data/` picks `min(requested, highest version the org lists)`.
- `sf org display` `result.id` is the org id when it starts with `00D`. The scanning user
  id is `result.userId`, or `result.id` when that value starts with `005`.
- `sfdx force:org:display` runs only when the `sf` binary is missing (`FileNotFoundError`).
  A non-zero `sf` exit is an auth failure and does not fall through to sfdx.
- `--target-org` and `--instance-url` together are a config error.
- A token passed with `--instance-url` has no user id and no username, so `scanning_user`
  is `unavailable` unless the caller supplied those fields. `sf org display` is the path
  that fills them. The userinfo endpoint is not called.

## Client

- `duration` of an analysis is not stored. `RuleResult.duration_ms` is always `0` so two
  runs of the same snapshot and config produce the same JSON. Elapsed time is debug-logged.
- The analysis clock defaults to `meta.collected_at`, not the wall clock, so fixture dates
  do not rot. `generated_at` defaults to the wall clock and tests inject it.
- API calls are counted per HTTP response, including retries. Transport errors that never
  receive a response are not counted.
- A 401 refresh rewrites the session id inside the SOAP body that was already built, then
  retries that request once. A second 401 fails.
- Daily API limit (the message mentions TotalRequests, DailyApiRequests, or "daily api")
  is `DailyApiLimitExceeded`, is not retried, and becomes dataset reason `api_limit`.
  A concurrent `REQUEST_LIMIT_EXCEEDED` is retried. After retries are exhausted it is
  `error`, not `api_limit`.
- Preflight aborts when `DailyApiRequests.Remaining` is below 500. Exactly 500 is allowed.
  A missing limits block does not abort. `--force` skips the check.
- SOAP uses `xml.etree` only. An empty element becomes `true` (`<guestUser/>`).
  `true` / `false` text becomes a bool. Other text, including numbers, stays a string.
  `result` is not forced into a list; callers use `as_list`. Names in `LIST_FIELDS`
  (`ipRanges`, `loginIpRanges`, `scopes`, `records`, and the sharing-rule lists) are
  always lists.
- `consumerSecret` is stripped recursively from connected-app metadata. Certificate and
  private-key bodies longer than 80 characters, or containing `BEGIN`, are dropped from
  SAML metadata. PEM expiry is not parsed; this build has no cryptography dependency.
- Public `get()` is limited to versions, limits, sobjects, and describes. SOQL and SOAP
  use the internal request path. Anything other than GET, or a POST that is not
  `listMetadata` / `readMetadata` / `describeMetadata` on `/services/Soap/m/<version>`,
  raises `ReadOnlyViolation` before the request is sent. The SOAP Body must
  contain exactly one element child. Redirects are not followed.
  An absolute URL is sent only when it is https on the instance host and port.
  See "Review fixes — request host pin".
- Describe results are cached for the run. HTTP 400/403/404 and `NOT_FOUND` /
  `INVALID_TYPE` / `INVALID_FIELD` become `(None, reason)`.

## Collection

- `organization` runs alone first so the org namespace is known before code queries.
  Later datasets run in dependency waves on a thread pool (default concurrency 4).
- A dependency that is not `ok` makes the dependent dataset `unavailable` without an API
  call. If the dependency failed with `api_limit`, the dependent dataset is `error` /
  `api_limit` too. After a daily-limit error, datasets that have not finished are
  `api_limit`.
- SOQL is describe-driven. Missing required fields make the dataset `unavailable`.
  Missing optional fields are omitted and listed in `missing_fields` (sorted).
  Relationship fields are selected only when `relationshipName` exists. One retry
  without them runs on `INVALID_FIELD`. `Id` is ordered by default when it was selected.
- `ObjectPermissions.Id` and `InstalledSubscriberPackage.Id` are selected when describe
  exposes them, so findings and package rows have a stable key.
- The org namespace filter is `(Field = null OR Field = '<ns>')` when the namespace
  matches `^[A-Za-z][A-Za-z0-9_]{0,14}$`, otherwise `Field = null`. It is applied to
  Apex classes, Apex triggers, Visualforce pages, Visualforce components, Aura
  (`AuraDefinitionBundle.NamespacePrefix`), and LWC
  (`LightningComponentBundle.NamespacePrefix`, plus `FilePath LIKE %.js OR %.html`).
  The plan names the filter for Apex classes; components, Aura, and LWC use it too so
  namespaced org code is not dropped and managed-package code still is.
- `field_permissions_guest` depends only on `permission_sets`. Users and assignments
  widen the guest id set when those datasets are `ok`. An empty guest set is `ok`
  with no rows. `ParentId IN` is chunked at 100.
- `mfa_methods` depends on `users`. It counts, then pages with `LIMIT 200 OFFSET`.
  If OFFSET is rejected and no page has been stored, it queries `UserId IN` chunks
  from the users dataset. The dependency keeps that fallback deterministic under the
  thread pool.
- `sharing_models` pages with `QualifiedApiName > last ORDER BY QualifiedApiName LIMIT 200`.
  The stored `query` is the logical query without the cursor. If the first page is
  rejected, one unfiltered query is used instead.
- `event_log_files` stores `{"count": totalSize}` from `SELECT COUNT()`.
- `content_distributions.DistributionPublicUrl` is reduced to scheme and host for every
  collection, not only when `--redact-pii` is set.
- `health_check_risks` adds `risk` from `RiskType` or else `SettingRiskCategory`.
  If describe has neither field, the dataset is `unavailable`.
- `--no-source` marks the six source datasets `skipped` with reason
  `source collection disabled (--no-source)`. Code rules are then `NOT_EVALUATED`.
- `--redact-pii` rewrites `Username`, `Email`, and `Name` to
  `user-<sha256(org_id + id)[:10]>` with no separator. IPv4 becomes the `/24` network
  and IPv6 the `/64`. Ranges split on `-` only when the value has no colon.
  The same pass covers `CreatedBy.Username`, login `SourceIp`, security `ipRanges`,
  and profile `loginIpRanges`.
- `INVALID_FIELD`, `INVALID_TYPE`, `NOT_FOUND`, `INVALID_QUERY_FILTER_OPERATOR`,
  `INSUFFICIENT_ACCESS*`, `API_*_DISABLED`, `FUNCTIONALITY_NOT_ENABLED`,
  `EXTERNAL_OBJECT_EXCEPTION`, and HTTP 403/404 become `unavailable`. Other errors
  become `error` and the scan continues.
- Doctor issues the limits call, one scanning-user query (so capability flags exist),
  one `describeMetadata`, and a describe per sObject dataset. It does not query rows
  for those datasets. Partial unavailability is not a doctor failure. Exit 2 is
  reserved for auth and connection failures. A capability flag left false means the
  permission was not observed; a failed PermissionSet query is recorded in
  `missing_fields` rather than treated as an explicit deny.

## Engine

- Fingerprints hash `rule_id + "|" + sorted(all affected ids)`, not the 200-item
  display list. `evidence.total` keeps the full count.
- A severity override replaces the severity of every finding from that rule.
  The per-rule score cap is twice the rule's severity after that override, not twice
  each finding's own severity.
- Rules with `fallback_for="HC"` are `NOT_EVALUATED` with reason
  `covered by Salesforce Health Check (HC-002/HC-003)` when `health_check_risks` is
  `ok`, and they are left out of the coverage denominator. `SESS-006` sets
  `fallback_for` to null, so CSRF still runs when Health Check is present.
- Disabled rules are `NOT_EVALUATED` (`disabled by configuration`) and are left out
  of the coverage denominator. Unknown disable entries and unknown severity overrides
  add a warning and do nothing else.
- Coverage below 0.70 adds a warning. The comparison is strict, so 0.70 does not warn.
- A suppression `expires` date is inclusive. It is expired when `expires < today`,
  using the analysis clock. An expired suppression is ignored and reported as a warning.
  A whole-rule suppression (no entity) suppresses every finding of that rule.
  An entity suppression that removes some but not all affected ids drops those items
  and recomputes the fingerprint. Suppressed findings do not change the score, do not
  fail CI, and are not part of the baseline diff.
- `--fail-on-new` requires a baseline. Exit 1 happens only when a new unsuppressed
  finding is at or above `fail_on`. `fail_on: none` and `--fail-on none` disable
  that exit. See "Review fixes — default fail threshold".
- Effective permissions are the union of the profile permission set
  (`IsOwnedByProfile` and `ProfileId`), directly assigned permission sets, and
  `Type='Group'` permission sets matched by `PermissionSetGroupId`.
  `users_with_permission` returns users from the users dataset; rules filter
  `IsActive` themselves. `active_internal_users` is `IsActive` and `UserType=Standard`.
- Missing required datasets produce
  `not evaluated; missing dataset <name>: <reason> (needs <permission>)`.
  The permission hint is omitted when the caller does not pass the permission map.
  The CLI passes it. An exception in one rule becomes `ERROR` with the exception
  type and a scrubbed message; the traceback is appended only with `--debug`.
  Other rules still run.
- `GUEST-002`'s declared severity is `high`, so its category deduction is capped
  at 16. A View All or Modify All finding is still `critical` and caps the
  overall score at 49. Read or create on a sensitive object is `medium` and
  does not.

## Seed-rule details

- `HC-001`: score `< 55` high, `< 80` medium, `>= 80` pass. A missing or non-numeric
  score is `NOT_EVALUATED` even when the dataset is `ok`.
- `PRIV-001`: active users with `PermissionsModifyAllData` above the threshold
  (default 3) are one finding. The affected list is capped at 200.
- `USER-001`: active users whose `LastLoginDate` is missing or strictly older than
  `now - inactive_days` (default 90). A login exactly at the cutoff is not stale.
  Guest users are included when they are active.
- `NET-003`: one finding per remote site. `DisableProtocolSecurity` true is high
  even on an `https` URL. Otherwise an active `http://` URL is medium. A missing
  `IsActive` is treated as active.
- `SESS-006`: only an explicit false on `enableCSRFOnGet` or `enableCSRFOnPost`
  fails. Missing keys are skipped. No `sessionSettings`, no CSRF keys, or an empty
  dataset is `NOT_EVALUATED`.
- `GUEST-002`: one finding per guest permission set and object. View All Records
  or Modify All Records is critical. Edit or Delete is high. Read or Create on a
  sensitive object is medium. Read, and Create on any other object, is not a
  finding. No guest permission sets is a pass.
- `CODE-001` runs on cleaned source (comments and string contents blanked, offsets
  kept). `without sharing` plus an entry point is high, an entry point with no
  sharing keyword is medium, and `without sharing` with no entry point is info.
  `with sharing` and `inherited sharing` pass. Entry points are `@AuraEnabled`,
  `@RestResource`, `@RemoteAction`, `@InvocableMethod`, `webservice static`, and a
  global method. No class body is `NOT_EVALUATED`.
- `CODE-004` scans raw source across all six source datasets. One finding per file.
  Values are masked to the first four characters plus `***`. The evidence does not
  keep the raw secret.
- `INTEG-006`: one finding per certificate, highest severity. `days < 0` is medium
  (expired). `0 <= days <= cert_expiry_warning_days` (default 30) is high.
  `KeySize < 2048` is medium. `IsPrivateKeyExportable` is low.
- `DATA-001`: a row is exposed when it has no password and no real expiry
  (`PreferencesExpires` true and `ExpiryDate` set is protected). A row is skipped
  when `PreferencesPasswordRequired` is absent, or when both expiry fields are
  absent. One aggregate finding lists the 50 most recent by `CreatedDate`.
  The fingerprint covers every exposed id.

## Fixtures and tooling

- The three files in `tests/fixtures/snapshots/` are post-collection snapshots:
  schema v1, every dataset key, attributes already removed, public URLs already
  host-only. `low_privilege_user` marks Health Check, Health Check risks, MFA,
  setup audit trail, and every metadata dataset except `security_settings` as
  `unavailable`. `security_settings` stays `ok`. Phase 2 keeps CSRF, clickjack,
  and XSS protection on in that snapshot and weakens the other session and
  password settings, so the Health Check fallbacks run and fail. See Phase 2.
  Code datasets stay `unavailable`, so the code rules are `NOT_EVALUATED`.
- Analysis fixtures use `collected_at` `2026-11-28T10:00:00Z` as the rule clock.
- Identifiers in fixtures are short and fake (`00DFAKEORG001`, `ada@example.test`).
  They are not org ids, usernames, or tokens from a real org. Session-shaped tokens
  in tests are built at runtime.
- Ruff line length is 120. `docs/` is excluded from Ruff so the specification is
  not reformatted. Tests ignore E501. mypy allows the untyped `yaml` import via an
  override instead of adding a stub package.
- Phase 1 reports are console and JSON only. HTML, SARIF, CSV, Markdown, `scan`,
  and `diff` are later phases and have no modules here.
- Snapshots and reports are written mode `0600`.

## Not verified in this phase

- No live org was contacted. Collector tests use `respx` against `https://example.test`.
- Pagination, retries, SOAP chunking, and the 401 refresh are covered with mocks,
  not with Salesforce.

## Phase 2 — rule catalogue

- `insecure_org` holds the weak session, password, and network data and an `ok`
  `health_check_risks` dataset. Rules with `fallback_for="HC"` are
  `NOT_EVALUATED` with reason `covered by Salesforce Health Check (HC-002/HC-003)`.
  Every other rule fails. The "every rule fires" test then marks
  `health_check_risks` unavailable and asserts the fallback rules fail. That is
  the documented exemption: a single analysis of `insecure_org` cannot fail a
  fallback and HC-002/HC-003 at the same time, because the runner skips fallbacks
  when Health Check risks were collected.
- `hardened_org` has no findings. Evaluated rules pass. The same fallbacks are
  `NOT_EVALUATED` and are left out of the coverage denominator, so coverage is
  1.0, the score is 100, and the grade is A. Hiding `health_check_risks` on that
  snapshot makes the fallbacks run, and they pass.
- `low_privilege_user` keeps the hardened records except `security_settings`.
  Clickjack, CSRF, and XSS stay on (`SESS-005`, `SESS-006`, `SESS-008` pass) and
  the org IP range stays tight (`NET-001` passes). The other session and password
  settings are weak, and because Health Check risks are unavailable the fallbacks
  run and fail. The score is not 100.
- `build_finding` takes an optional `title`. HC-002 and HC-003 use it so the
  finding title is the setting group plus the setting. INFORMATIONAL and
  MEETS_STANDARD rows are ignored.
- AUTH-001 treats a non-empty `FederationIdentifier` as SSO and does not flag
  that user. AUTH-002 does not apply that exemption to users who hold Modify All
  Data. The finding states the assumption.
- PRIV-007 flags a profile-owned Modify All Data permission set whose profile is
  not System Administrator. When `profiles_metadata` is `ok`, only a `fullName`
  with `custom` true is flagged. When that dataset is unavailable, the name is
  enough. The hardened admin profile is named System Administrator so the
  low-privilege snapshot, which cannot read profile metadata, does not fail.
- PRIV-008 fails when strictly more than half of active internal users
  (`UserType` Standard, `IsActive` true) hold Export Reports: `holders * 2 >
  internal`.
- PRIV-010 is `NOT_EVALUATED` when `PermissionsBypassMFAForUiLogins` is absent
  from every permission set. PRIV-011 passes when there are no assignments,
  is `NOT_EVALUATED` when assignments exist but none carry `ExpirationDate`,
  and is informational when a privileged assignment has the key and it is blank.
- MON-003 declares `requires=()` and reads `transaction_security_policies`
  itself. Unavailable becomes an informational finding (usually not licensed),
  not the runner's `NOT_EVALUATED`. An `ok` dataset with no enabled or active
  policy is low. An enabled or active policy passes.
- DATA-002 treats each `public_documents` row as exposed unless `IsPublic` is
  explicitly false. The collector already limits that dataset to public rows, so
  an empty dataset passes.
- Connected apps are merged on a lowercase alphanumeric name, so a REST name
  `Loose App` matches metadata `fullName` `Loose_App`. OAuth tokens match
  `AppName` to the REST name.
- The integration-user pattern is case-insensitive and can match `service`
  inside a name such as Customer Service. That is accepted.
- `clean_source` keeps offsets and newlines. `strings=True` blanks string and
  template contents. `strings=False` still walks string boundaries, so `//`
  inside a string is not a comment, and the contents stay. Markup blanks HTML
  comments only. `//` is not a comment in markup, because URLs contain it.
  `${...}` in a JavaScript template is scanned as code, including nested templates.
- CODE-004 scans raw source. Hardcoded ids, `http://` callouts, weak digests,
  and Visualforce attributes scan comment-cleaned source with strings kept,
  because the signal is inside a literal. Sharing, SOQL injection, debug calls,
  and open redirects scan fully cleaned source. CRUD/FLS looks for an
  enforcement token in the comment-cleaned method (strings kept), so
  `WITH USER_MODE` inside a query literal counts and a comment does not.
- Limitation: CRUD/FLS enforcement is method-scoped. One safe token anywhere in
  the method covers every query and DML in that method. SOQL injection is also
  judged per method. A file the method regex does not split is one method with
  no parameters. `Database.queryWithBinds` is not a finding. A value wrapped in
  `String.escapeSingleQuotes` is not a finding. A bare identifier that is neither
  a parameter nor the target of an assignment is not treated as tainted.
- Guest Apex: `without sharing` is critical even with no entry point.
  `@AuraEnabled` or `@RemoteAction` without `with sharing` or `inherited sharing`
  is high. That is narrower than the CODE-001 entry-point list.
- CODE-007: `lwc:dom="manual"` alone is informational. The same file assigning
  `innerHTML` raises that hit to medium.
- An org or profile IP range of exactly 65536 addresses is not high. One more
  address is. The entire IPv4 or IPv6 space is critical. Password length under 8
  is high; length from 8 up to but not including `min_password_length` (12) is
  low. Lockout of 15 minutes passes; under 15 fails; Forever passes. Password
  expiration `Never` is informational and the text names NIST 800-63B and MFA.
- Coverage `fail_under = 85` is set in `pyproject.toml`, so
  `pytest --cov=sfsec` enforces it. Pytest uses `--import-mode=importlib` so
  `tests/rules/test_auth.py` does not collide with `tests/test_auth.py`.
- `docs/RULES.md` is the output of `sfsec rules list --format md`. A test
  compares the committed file to that command.

## Not verified in phase 2

- No live org was contacted. No network calls were added to tests.
- Code findings are heuristic. Managed-package bodies are still not scanned.
- Guest checks read configuration. They do not open a site.

## Phase 3 — report writers

- Modules are `html_report.py`, `sarif_report.py`, `markdown_report.py`,
  `csv_report.py`, and `diff_report.py`, matching `json_report.py`. The plan
  tree's shorter names are these same modules. Diff text lives in
  `diff_report.py` because the tree listing did not name a renderer.
- The HTML template is read from the file beside the module. Hatch
  force-includes it so the wheel contains it. Jinja autoescape is on. The one
  script block is a constant, marked safe, and hashed into
  `script-src 'sha256-...'`. There are no inline event handlers. `style-src
  'unsafe-inline'` is required because the stylesheet and the severity-bar
  widths are inline. Nothing is loaded from a CDN.
- Finding rows expand with `<details>`, so they work with that script policy.
  Filters are severity, category, status, and a text search. The search
  attribute is capped at 12,000 characters. The visible text is not capped.
- SARIF is JSON with sorted keys so the file is deterministic.
  `properties.security-severity` is a string (`9.5`, `8.0`, `5.5`, `3.0`,
  `0.0`), which is the form GitHub's SARIF examples use. A `region` is written
  only when a line number of at least 1 is known (`evidence.line`, or an
  affected detail that is exactly `line N`). Otherwise the artifact URI is
  still set and the region is omitted, because a region without `startLine`,
  `charOffset`, or `byteOffset` fails the schema.
- Code paths follow an SFDX layout. Apex classes, triggers, pages, and
  components use `force-app/main/default/<folder>/<Name><ext>`. An Aura
  finding uses `aura/<Name>/<Name>.cmp`. The finding only carries the bundle
  developer name, so a controller or helper is not given its own file name.
  An LWC finding uses `FilePath` when it already looks like a path, and
  otherwise `lwc/<Name>/<Name>.js`. `.` and `..` segments are dropped. Other
  characters are percent-encoded.
- A suppressed SARIF result has an external suppression and no
  `baselineState`. Unsuppressed results are `new` or `unchanged` when the
  report has a diff.
- CSV writes one row per affected item. A finding with none still writes one
  row. Every finding is included, including suppressed ones, and the status
  column stays the model status. A cell is prefixed with `'` when the first
  character after ASCII space, tab, CR, or LF is `=`, `+`, `-`, or `@`.
- Markdown collapses newlines to spaces. A table cell escapes `|`.
- Console prints `unknown` when `org_is_sandbox` is missing. HTML and
  Markdown do the same. A missing flag is not treated as production.
- SARIF tests use `jsonschema` `Draft4Validator` and a format checker. The
  vendored schema is draft-04. `jsonschema` is a dev dependency only.
- The golden JSON and Markdown files are a constructed report, not a dump of
  `insecure_org`. The insecure snapshot is still rendered in tests: its SARIF
  is schema-validated, and its HTML is checked for a single script element.

## Phase 3 — scan, diff, and exit codes

- `analyze` still defaults to `console,json`. `scan` defaults to
  `console,json,html`. Formats are `console`, `json`, `html`, `sarif`, `csv`,
  and `md`. Names are case-insensitive. Duplicates are ignored.
- `--out` ending in `.json`, `.html`, `.htm`, `.sarif`, `.csv`, `.md`, or
  `.markdown` is one file, and that format must be the only file format
  (console may be included). Any other path is a directory of
  `report.json`, `report.html`, `report.sarif`, `report.csv`, and `report.md`.
  `scan --out` is always a directory. When the only format is `console`,
  `--out` is not used.
- The default scan directory is `./sfsec-report-<orgid>-<timestamp>`. The org
  id keeps letters and digits, or `unknown`. The timestamp is `collected_at`
  with every character except digits, `T`, and `Z` removed.
- `--save-snapshot` is the default and writes `snapshot.json` in that
  directory at mode `0600`. `--no-save-snapshot` skips the file.
- `scan --strict` and `collect --strict` exit 3 after the report is written
  when any dataset status is `error`. Without `--strict` the report still
  finishes and exit 0 or 1 follows `--fail-on` / `--fail-on-new`. Exit 2 is
  usage, auth, config, or a report file that is not JSON or does not match
  the report model. Ctrl-C exits 130 and does not leave a partial output file.
- `--fail-on-new` without `--baseline` is rejected before any network call.
- `sfsec diff OLD NEW` treats NEW as the current report and OLD as the
  baseline. It prints the fingerprint diff and exits 0. It does not apply
  `--fail-on`. `--debug` and `--quiet` stay on the top-level group, so they
  apply to `scan`.

## Phase 3 — docs and CI

- `docs/PERMISSIONS.md` is `render_permissions_markdown()`. The intro is
  hand-written in `collect/permissions_doc.py`. The dataset table is sorted
  by name from the registry. A test compares the committed file to that
  function.
- CI tests Python 3.10 through 3.13, then builds a wheel and runs
  `sfsec analyze` for JSON and SARIF. The SARIF upload runs only on a push
  to `main`, with `continue-on-error: true`, so a repository that has not
  enabled code scanning does not fail the build. That job grants
  `security-events: write` because the upload action requires it.
- `scan` against a live org is not part of this phase. The wheel smoke uses
  the insecure snapshot fixture.

## Phase 4 — scratch org project

- `testorg/` is an SFDX project. `scripts/seed.sh` talks only to Dev Hub alias
  `DeveloperSF` and scratch alias `sfsec-scratch`. It never runs
  `sf config set` and never passes `--set-default`. Every `sf` and `sfsec`
  command in the script passes `--target-org sfsec-scratch` or
  `--target-dev-hub DeveloperSF`.
- Org creation tries three definition files, in order: features `Communities`
  and `Sites` plus weak security and sharing settings; the same settings
  without features; edition and org name only. The weak settings are also in
  `settings/Security.settings-meta.xml` so a minimal org can still be seeded
  at deploy time. There is no `adminEmail`.
- If creation reports that alias `sfsec-scratch` is already taken, the script
  deletes that alias only (`sf org delete scratch --target-org sfsec-scratch`)
  and retries the same definition. No other alias is deleted. An org that
  `sf org display` can already open is reused.
- The connected-app metadata type requires `contactEmail`. The committed value
  is `sfsec-vuln@example.invalid`, a non-routable placeholder, not a person
  and not an org user. No consumer secret is in the file.
- LWC bundle directories must start with a lowercase letter and cannot use
  the `SFSEC_Vuln_*` token. The bundle is `sfsecVulnPanel`. The label is
  `SFSEC Vuln Panel`. Apex, Visualforce, the permission set, the remote site,
  the CSP site, the CORS origin, the connected app, and the custom object
  use the `SFSEC_Vuln_` prefix.
- Extra users are created by `sf org create user`, which generates the
  username. The script assigns `SFSEC_Vuln_Superuser` by the local alias and
  does not print the username. It stops when a create fails, which is the
  licence limit on a Developer scratch org. Two extra users plus the admin
  is three Modify All Data users, which does not exceed the PRIV-001 default
  of 3 (the rule fires only above the threshold). PRIV-003 and PRIV-005 still
  see the permission set.
- Experience Cloud is best effort, capped at 180 seconds, and a failure does
  not fail the seed. Guest profile Read on Account is skipped when the site
  is not created.
- `sfsec scan` exit 1 is a successful seed when findings are at or above
  `high`. Exit 2 or 3 fails the script. Reports go to `reports/scratch`,
  which is gitignored.
- Connected app creation is disabled on this Dev Hub (`You can't create a
  connected app`). `connectedApps/SFSEC_Vuln_App.connectedApp-meta.xml` stays
  in the project as the intended shape. `testorg/.forceignore` excludes it
  so the rest of the deploy can succeed. No OAuth token is minted.
- CORS rejects `*`, `http://`, and `https://*`. A wildcard must sit in front
  of a second-level domain. The seeded origin is `https://*.example.com`.
- CSP rejects `https://*.com`. `http://insecure.example.com` is accepted.
  `IsApplicableToScriptSrc` and `canAccessAnyNamespace` are not on
  `CspTrustedSite` at API 62.0 or 68.0. The object has `CanAccessCamera` and
  `CanAccessMicrophone` instead. `lwc:dom="manual"` is rejected on the root
  template and is set on a child element. `AuthorApex` and `ModifyAllData`
  deploy only with the platform's dependency permissions, which are included
  on `SFSEC_Vuln_Superuser`.
- `sf org display` reports API 68.0 for this scratch org. `sfsec` still
  requests 62.0 and keeps the minimum of that and the org maximum.
- A trusted IP range of `0.0.0.0-255.255.255.255` is rejected at org
  creation: the platform allows at most 2^24 addresses across all ranges.
  The seeded range is `0.0.0.0-0.1.0.0` (65537 addresses), which is above the
  NET-001 high threshold of 65536 and under the platform cap. NET-001
  critical cannot be seeded on this org.
- Session and password rules marked `fallback_for="HC"` stay
  `NOT_EVALUATED` when Health Check risks are collected. The scratch admin
  has Modify All Data, so those weaknesses are expected on HC-002 or HC-003
  when Salesforce classifies them. SESS-005 and SESS-008 are not fallbacks
  and still run. SESS-006 also runs; on this org it passes because the
  platform keeps CSRF-on-GET and CSRF-on-POST enabled.
- The seeded IP range label says the range is above the high threshold.
  It does not claim the whole IPv4 space. The CSP site label says it is a
  cleartext trusted site. `https://*.com` and a script-src wildcard were
  rejected by the platform.

## Review fixes — default fail threshold

- When `scan` and `analyze` are given neither `--fail-on` nor a config
  `fail_on` key, the threshold is `high`. Exit 1 if any unsuppressed finding
  is high or critical. The config model default is the same value, so an
  empty config file behaves the same way.
- `--fail-on none` and `fail_on: none` disable the check. The process exits
  0 even when findings are critical, and even with `--fail-on-new`. The flag
  still requires `--baseline` when `--fail-on-new` is set; that is a usage
  error (exit 2) before the threshold is applied. The flag overrides the
  config value.
- A present `fail_on` key whose value is null is a config error. The disable
  spelling is the string `none`, compared case-insensitively.

## Review fixes — one SOAP operation

- `soap_operation` returns a name only when the envelope has exactly one
  `Body` and that Body has exactly one element child. Zero children, several
  children, several Body elements, and XML that does not parse all return
  None. `_enforce` raises `ReadOnlyViolation` before the request is sent.
  A Body that starts with `readMetadata` and also contains `create` is
  refused. The first child is not treated as the operation.
- ElementTree comments are not children. Text inside Body is not a child.
  The operation name is the local name, so a namespace prefix does not matter.

## Review fixes — request host pin

- The instance URL must be `https` with a host. `SalesforceClient` checks this
  before it builds the httpx client, so a non-https URL never receives an
  `Authorization` header. `auth.py` already rejects a non-https instance URL
  at credential load; the client check is the same rule for a caller that
  builds the client directly.
- A relative path is sent to the client base URL. An absolute URL, or any URL
  that carries a host (including a protocol-relative URL), is refused with
  `ReadOnlyViolation` unless the scheme is `https` and the host and port equal
  the instance. An omitted port is 443. The check uses `httpx.URL`, which is
  the parser that would send the request, and it runs before `request()`.
- A `nextRecordsUrl` on the same host is followed. A `nextRecordsUrl` on any
  other host, port, or scheme fails that query. The collector already turns
  an unexpected exception into a dataset `error`, so the rest of the scan
  continues. The client does not rewrite the URL onto the instance host.

## Phase 4 — live collector fixes

- `SecurityHealthCheck` describes `Id` as sortable and then rejects
  `ORDER BY Id` with `MALFORMED_QUERY`. The default order stays `Id` when
  `Id` is selected. On that error the collector retries the same query once
  with the `ORDER BY` clause removed and stores the query that succeeded.
  A second failure keeps the original error.
- Tooling `RemoteProxy` does not have `DisableProtocolSecurity`. The same
  flag is `ProtocolMismatch` (true on the seeded `http://example.com` site).
  The collector asks for both. When only `ProtocolMismatch` is present it
  copies that value onto `DisableProtocolSecurity` so NET-003 still reads
  one field. The missing metadata name stays in `missing_fields`.
- An HTTP error whose body is a SOAP Fault is raised as `SalesforceApiError`
  with the fault code and faultstring, before retry logic. The raw envelope
  is not stored on the dataset. A 200 JSON body is never parsed as SOAP:
  `ObjectPermissions` describe includes the picklist label "Product Fault
  Code". `listMetadata` of `ConnectedApp` on this Dev Hub returns
  `UNKNOWN_EXCEPTION`. That stays a dataset `error`, which makes INTEG-004
  and INTEG-005 `NOT_EVALUATED`. Connected apps cannot be created here, so
  those rules cannot be seeded.

## Phase 4 — live validation

- The checklist, counts, and platform gaps are in `docs/LIVE_VALIDATION.md`.
  Reports stay under `reports/`, which is gitignored. The scratch org is left
  running under alias `sfsec-scratch`.
- Metadata collection reads a known type even when `describeMetadata` omits
  it. On this org `SecuritySettings` is omitted and `readMetadata` still
  returns the session and password settings. Doctor stays describe-only, so
  it reports that dataset unavailable while the scan collects it.
- `Manage MFA in API` on the scanning user does not imply the MFA sObject
  exists. `mfa_methods` is `NOT_FOUND`, so AUTH-001 and AUTH-002 are
  `NOT_EVALUATED`. `encryption_secrets` is `NOT_FOUND` without Shield.
- Experience Cloud setup failed within the seed script's 180 second cap, and
  `Network` is `NOT_FOUND`. Guest profile access was not changed.
- One extra user was created. A second create failed at the licence limit.
  PRIV-001 stays a pass because the Modify All Data count is 2 and the
  default threshold fires only above 3.
- PRIV-009 does not list the seeded permission set. That set has Modify All
  Data, which the rule skips so PRIV-003 can report it. The first scan's
  medium count included permission sets with no active assignee. The rescan
  after the assignee filter is in `docs/LIVE_VALIDATION.md`.

## Review fixes — overall score

Category scores are unchanged: start at 100, deduct unsuppressed FAIL findings,
cap each rule at twice its weight, floor at 0. The overall score is no longer
that sum across every category. It is `round` of the mean of category scores
for categories with at least one `PASS` or `FAIL` rule. `NOT_EVALUATED` and
`ERROR` do not put a category into the mean. A category that also has an
evaluated rule still contributes its category score, including the 100 from
rules that did not deduct. When no category was evaluated, the overall score
is 100.

`round` is Python's half-to-even rule. 90.5 becomes 90. 99.5 becomes 100.

After the mean, an unsuppressed critical finding limits the overall score to
49, otherwise an unsuppressed high finding limits it to 69. The cap does not
raise a lower score. Suppressed findings do not deduct and do not cap. The
grade is taken from the capped overall score. A single high finding therefore
cannot grade above D, and a critical finding cannot grade above F.

## Review fixes — active assignees

A permission set or profile that no active user holds cannot expose the org.
`RuleContext.active_assignees` is the shared test. An active user holds a set
when `User.ProfileId` matches a profile-owned permission set, or when
`permission_set_assignments` names that set (or its permission set group) and
`AssigneeId` is an active user. `IsActive` must be boolean true. An assignee
who is not in the users dataset does not count.

A profile-owned permission set stores the profile id in `Label` and `X` plus
that id in `Name`. `permset_label` uses `Profile.Name` when it is present, so
a finding is titled with the profile name. `Label` is the fallback.

Guest profiles are the exception. They count as assigned when any active guest
user exists, or when any site is Active or any network is Live, Active, or
under construction. That is org-wide: one active site makes every guest
profile count, because the snapshot does not link a site to one profile. Any
other permission set counts only when an active guest user is assigned it.
An inactive guest does not. Collection still reads every guest profile's
field permissions; the filter is applied when the rule runs. A missing sites
or networks dataset is not treated as an active site.

NET-002 skips a metadata profile only when users were collected and the
`fullName` is tied to a profile-owned permission set with no active assignee.
The tie is the fullName, the profile label, or a standard metadata alias
(`Admin`, `Standard`, `ReadOnly`, `SolutionManager`, `MarketingProfile`,
`ContractManager`, `StandardAul`). An unknown fullName is still reported.
AUTH-003 matches `Profile.Name` to metadata `fullName` and does not use that
alias map, so a standard profile stored as `Admin` can look like it has no
login IP ranges. That mismatch was already there and is unchanged.

Rules that apply the filter:

- PRIV-003 already required an active assignee for non-profile sets. It now
  uses `active_assignees`. Profile-owned sets stay out of this rule.
- PRIV-007 requires an active assignee on the cloned profile.
- PRIV-009 requires an active assignee, including a profile-owned set held
  through `ProfileId`. One finding per permission set. Each sensitive object
  is an affected item whose detail is `view_all=<bool>, modify_all=<bool>`.
  The id is `<permission set id>:<object>`. Rows for the same object are
  merged with OR. Guest profiles and sets with Modify All Data stay excluded.
- PRIV-011 ignores an assignment whose assignee is not an active user.
- AUTH-003 already lists only profiles of active privileged users.
- GUEST-002, GUEST-003, GUEST-004, GUEST-005, GUEST-006, and GUEST-008 use
  `guest_permission_sets`, which applies the guest rule above.
- NET-002 uses `profile_is_unassigned` as described above.

Rules that read permission sets or profiles and do not need a second filter,
because they already count only active users (an unassigned set grants
nothing): PRIV-001, PRIV-002, PRIV-004, PRIV-005, PRIV-006, PRIV-008,
PRIV-010, AUTH-002, and USER-002. GUEST-001 and GUEST-007 describe sites and
networks, not a permission set. AUTH-001 and AUTH-004 through AUTH-006 do
not judge permission sets.

## Review fixes — CLI usage errors and verbosity flags

`main` calls Click with `standalone_mode=False`, so a usage error used to
propagate as a traceback. `click.ClickException`, including `UsageError`, is
now shown with Click's own message and exits 2. `SystemExit` from a command
is not caught, so exit codes 0, 1, and 3 still come from the command.
Auth, config, snapshot, and API errors stay exit 2.

`--debug` and `--quiet` stay on the top-level group and are also accepted on
`scan`, `analyze`, `collect`, and `doctor`. A flag on the subcommand turns
that switch on; it does not clear a flag that was set on the group. The
subcommand options are parsed after the group callback, and the callback
updates `ctx.obj` and the logger. `sfsec scan --quiet` prints the same one
summary line as `sfsec --quiet scan`.

## Phase 6 — transport, auth, and output

These override the phase 1 note that SOAP uses `xml.etree` only.

- SOAP responses are parsed with `defusedxml`. A body that contains `<!DOCTYPE` or
  `<!ENTITY` is rejected before parse. Bodies larger than 8 MiB are rejected.
  REST JSON bodies are not under that cap: an Apex page can be large, and the
  size risk called out for XML is entity expansion.
- `--target-org` is rejected when it is empty, has surrounding whitespace, starts
  with `-`, or contains a control character. The value is one argv element, never
  a shell string. `sf` and `sfdx` are resolved with `shutil.which` so Windows
  `sf.cmd` is the argv program. Tests inject `which` because CI has no `sf` binary.
  A non-zero `sf` exit still does not fall through to `sfdx`.
- `sf` stdout is never placed in an exception or a log line. The first JSON object
  is taken with `JSONDecoder.raw_decode` so a warning printed before the object is
  ignored. Text that is not JSON is reported as non-JSON without echoing stdout.
- Instance URLs must be https, must not contain a username or password, and must
  use port 443 or no port. The host must be a Salesforce suffix
  (`salesforce.com`, `force.com`, `salesforce-setup.com`, `sfcrmproducts.cn`,
  `salesforce.mil`, `cloudforce.com`, `crmforce.mil`) or a subdomain of one,
  unless `--allow-custom-host` is set. The path, query, and fragment are dropped.
  `my.salesforce.com`, sandbox, scratch, and enhanced domains match `salesforce.com`.
- TLS verification cannot be turned off. `SSL_CERT_FILE`, then `REQUESTS_CA_BUNDLE`,
  builds the SSL context. A missing bundle file is a config error. `trust_env=True`
  keeps the standard proxy variables.
- A 401 refresh takes a lock. If another worker already replaced the token that
  failed, the waiter reuses that token and does not call `sf org display` again.
- Report directories are mode 0700. Only the leaf directory is chmodded, so a path
  under the home directory does not lock the home directory. Files are written to
  a temp file in that directory and `os.replace`d, mode 0600. A symlink destination
  or symlink parent is refused. A non-empty output directory is refused unless
  `--overwrite` is passed. `KeyboardInterrupt` exits 130. An interrupt before
  `os.replace` deletes the temp file and leaves the previous file in place.
- `analyze` refuses a snapshot larger than 64 MiB (`--max-snapshot-bytes` or
  `SFSEC_MAX_SNAPSHOT_BYTES`), refuses a symlink, and rejects JSON that is not an
  object. There is no `eval` or `pickle`.
- Uncaught tracebacks use Rich with `show_locals=False`. Exception message strings
  are scrubbed before the traceback is rendered. `Credentials` serializes the
  access token as `***`.
- One failed `readMetadata` chunk records the full names and keeps the records
  from the chunks that succeeded. The dataset is `error` only when every chunk
  failed.

## Phase 6 — report escaping

- Console lines go through Rich, so org-controlled text is stripped of ANSI and
  C0 controls and then passed through `rich.markup.escape`. The diff command
  prints with `click.echo`, which does not parse markup, so those titles are
  stripped of controls and otherwise left as literal text.
- Markdown escapes the characters that start a link, image, HTML tag, heading,
  or table cell. Periods, hyphens, and plus signs are left alone so versions
  and sentences stay readable. `@` is followed by U+2060 because a backslash
  does not stop a GitHub mention. Newlines are flattened.
- CSV formula guarding covers `= + - @`, the full-width forms of those
  characters, a full-width space before them, and a cell that starts with tab,
  CR, or LF.
- The HTML report hashes the static stylesheet and the static filter script.
  `img-src` is `data:`. There is no `unsafe-inline` and no external resource.
  Reference links are rendered only for `https` URLs that have a host and no
  username or password. A URL with embedded credentials is omitted. The only
  script element is the static filter; `script_json` is the escape to use if a
  later change embeds JSON in that script (`<`, `&`, `>`, U+2028, U+2029).

## Phase 6 — secrets in snapshots and analyzer bounds

- At the end of collection, each source body is scanned with the CODE-004
  patterns. Hits are stored on the record as `secret_matches`
  (`pattern`, `line`, `masked`). The raw value is replaced in the body
  with the same mask (first four characters, then `***`). The raw secret is
  not stored. CODE-004 uses `secret_matches` when the key is present,
  including an empty list. Fixtures collected before this change omit the key
  and are still scanned. A body with no hits does not gain the key.
- Analyzer regexes are linear (no nested overlapping quantifiers). A body
  longer than 1,000,000 characters is not scanned. `clean_source` returns
  an empty string and `find_secrets` returns no hits. That is a false
  negative, including for secrets in that body: the body is stored unmasked
  because it was not scanned. A 200 KB pathological input finishes in under
  two seconds. An Apex body with no quote and no `/` is returned as-is,
  because it has no comment or string to blank. The method regex bounds an
  unclosed annotation argument at 2,000 characters so `@Annotate(` repeated
  without a `)` does not scan the rest of the file. An annotation argument
  longer than that is not consumed as part of the signature; the visibility
  keyword still starts the method, and the annotation stays in the preamble
  where entry-point detection already looks.
- `@IsTest` and `testmethod` are detected on source with comments and
  string contents blanked. Classes that match are excluded from CODE-002,
  CODE-003, and CODE-009 only. Other CODE rules still see test classes.
  A comment or a string that merely contains `@IsTest` does not exclude
  the class.

## Phase 6 — privacy and data minimisation

Login history `SourceIp` is stored as an IPv4 `/24` or an IPv6 `/64` on every
scan. No rule reads the host bits. Trusted IP ranges and profile login IP
ranges stay exact unless `--redact-pii` is set, because NET and AUTH rules
judge how wide those ranges are. Content distribution URLs stay host-only.

`--redact-pii` replaces `Username`, `Email`, `Name`, and `FederationIdentifier`
with `user-<sha256(org id + user id)[:10]>`. A non-empty federation id stays
non-empty so an SSO user is still excluded from the interactive MFA rule.
Audit `Display` and `DelegateUser` lose those identity strings, email
addresses, and IPv4 addresses. `CreatedBy.Username` uses the same alias.
The redacted snapshot is the only input to analysis, so the console, JSON,
HTML, CSV, Markdown, and SARIF reports show the alias.

Fields dropped because no rule reads them:

| Dataset | Dropped |
| --- | --- |
| organization | `DefaultCalendarAccess`, `DefaultPricebookAccess`, `DefaultCampaignAccess`, `TrialExpirationDate` |
| health_check | `CustomBaselineId` |
| users | `LastPasswordChangeDate`, `UserRoleId`, `IsPortalEnabled` |
| login_history | `AuthenticationServiceId`, `Platform` |
| setup_audit_trail | `DelegateUser` |
| sites | `Subdomain`, `UrlPathPrefix`, `SiteType`, `GuestUserId`, `MasterLabel` |
| networks | `UrlPathPrefix`, `SelfRegProfileId`, `OptionsAllowMembersToFlag`, `OptionsShowAllNetworkSettings` |

Kept, and the rules that read them:

- users: `Id`, `Username`, `Name`, `Email`, `IsActive`, `UserType`, `ProfileId`, `LastLoginDate`, `CreatedDate`, `FederationIdentifier`, `Profile.Name`, `Profile.UserType` — AUTH, USER, PRIV, GUEST, MON.
- login_history: `UserId`, `LoginTime`, `LoginType`, `Status`, `Application`, `TlsProtocol`, `CipherSuite`, and `SourceIp` as a prefix — AUTH-006, USER-004, USER-005, USER-006. `SourceIp` is kept for the person reading the snapshot.
- sites: `Id`, `Name`, `Status` — GUEST-001.
- networks: `Id`, `Name`, `Status`, `OptionsSelfRegistrationEnabled`, `OptionsGuestFileAccessEnabled`, `OptionsGuestChatterEnabled`, `OptionsApiAccessEnabled` — GUEST-001, GUEST-007.
- setup_audit_trail: `Id`, `Action`, `Section`, `Display`, `CreatedDate`, `CreatedById`, `CreatedBy.Username` — MON.
- certificates: `MasterLabel` is kept. INTEG uses it as the display name. It is not the site label.

Info logs do not include record bodies. The log formatter and rule-error
text strip email addresses as well as session ids and bearer tokens.
`docs/PRIVACY.md` is the operator note.

## Phase 6 — large orgs, config, and rule semantics

- SOQL `IN` lists are split so the query text stays under 12 KB. That is inside
  the roughly 16 KB URL limit after the host and the path.
- `TwoFactorMethodsInfo` uses `LIMIT`/`OFFSET` only when the count is 2000 or
  less. Above that, or when OFFSET is rejected, rows are read with `UserId IN`
  chunks. A count larger than the rows collected marks the dataset truncated.
- A finding whose required dataset is truncated gets
  `evidence.partial_data`. The rule result stays FAIL or PASS.
- An unavailable Network, Site, TenantSecret, EventLogFile, Health Check, or
  TwoFactorMethodsInfo dataset stays `NOT_EVALUATED`. The reason names the
  licence or permission. It is not an error. Connected-app metadata that
  returns `UNKNOWN_EXCEPTION` stays an error, matching the live validation.
- `parse_datetime` drops fractional seconds before `fromisoformat` so
  `2026-11-28T10:00:00.000+0000` parses on Python 3.10. Rules do not call
  `datetime.now`.
- A baseline from another org, or from a different sfsec major version, adds
  a warning and the diff still runs. The warning does not contain org ids.
- A suppression whose rule id is not in the catalogue warns and is ignored.
  YAML is loaded with `safe_load` only.
- Health Check risk text is normalised (`High Risk` and `HIGH_RISK` match).
  OWD `ControlledByLeadOrContact` is treated like the other controlled-by
  values and is not a finding.
- AUTH-001 lists active `UserType` Standard users only. Chatter-only, guest,
  portal, SSO (`FederationIdentifier`), API-only
  (`PermissionsApiUserOnly`), and a user whose snapshot already has a
  Salesforce Integration licence name are excluded. The collector does not
  query `UserLicense`; a missing licence is not treated as an integration
  user. Frozen users stay in privilege and administrator findings. Inactive
  users and a permission set with no active assignee do not.

## Phase 6 — quality and supply chain

- mypy runs with `strict = true`. `yaml` stays on an explicit
  `ignore_missing_imports` override because it ships no stubs.
  `types-defusedxml` covers the SOAP parser.
- Ruff adds `S`, `PTH`, `RET`, `PL`, `TRY`, and `ERA`. Ignored as noisy for
  this code: `PLR0911`, `PLR0912`, `PLR0913`, `PLR0915`, `PLR2004`,
  `TRY003`, `TRY300`, `TRY301`, and `PLC0415`. Tests ignore assert and
  fixture-secret rules. Click commands ignore `PLR0917`.
- SOQL built from describe field names, `soql_id`, or `soql_literal` is
  marked `# nosec B608`. Those values are checked before interpolation.
  Bandit still warns that the comment did not match a finding; running with
  `--ignore-nosec` shows the eight `B608` hits, so the comments are what
  keeps `bandit -r src -ll` clean.
- Coverage fails under 90%. The version string lives only in
  `src/sfsec/version.py`. This release is 0.2.0.
- GitHub Actions are pinned to full commit SHAs. The workflow grants
  `contents: read`. `security-events: write` is only on the SARIF upload
  job. Dependabot watches pip and GitHub Actions. CI runs `pip-audit` and
  `bandit -r src -ll`, and the test matrix includes Python 3.14.
- `scan --strict` exits 3. That replaces the earlier note that only
  `collect --strict` did.
- `pip-audit` is run with `--skip-editable` because this package is not on
  PyPI. The pytest dev extra is `>=9.0.3,<10` so PYSEC-2026-1845 is not
  installed. Runtime dependencies were already inside a clean audit.

## Phase 7 — connected apps and external client apps

- `readMetadata` still chunks at 10. When a chunk fails, that chunk is retried
  one full name at a time. A name that fails alone is stored as
  `fullName:ERROR_CODE` on `dataset.failed_names`. The older `failures` list
  stays the bare names. The dataset status is `ok` when at least one name was
  read, and `error` only when every attempted read failed.
- A ConnectedApp is not read when `fullName` starts with a namespace prefix
  (`ns__`) or `manageableState` is `installed` or `installedManaged`
  (case-insensitive). `installedEditable` is still read. Skipped names are
  named in the dataset reason. They are not `failed_names`. Their OAuth
  policy is not available from `readMetadata`; ConnectedApplication SOQL
  still supplies the fields that object has, which do not include scopes or
  IP relaxation. INTEG-004 and INTEG-005 therefore cannot see managed-package
  scopes. That is the platform limit, not a pass on those apps.
- INTEG-001, INTEG-003, INTEG-004, and INTEG-005 also read
  `external_client_apps`. An explicit `isEnabled` false or
  `isOauthPluginEnabled` false drops that app. A disabled flag that is
  missing is not treated as disabled. `ipRelaxationPolicyType` `Bypass` and
  `Bypass_2factor` match connected-app `BYPASS`. `Enforce_RelaxRefresh` does
  not. `refreshTokenPolicyType` `Infinite` matches `infinite`.
  `permittedUsersPolicyType` `AllSelfAuthorized` is self-authorize and still
  needs an OAuth token before INTEG-001 fails. `distributionState` is
  evidence on the finding. It is not a finding by itself.
- A non-empty `failed_names` on `connected_apps_metadata` or
  `external_client_apps` (status `ok`) means those four rules do not pass.
  Findings stay FAIL and gain `evidence.partial_data`. No findings becomes
  `NOT_EVALUATED` with reason `partial data: ...`. An unavailable external
  client app dataset does not block the connected-app rules. The rules do
  not list `external_client_apps` in `requires`.
- External client app metadata types, verified against the Metadata API
  guide: `ExternalClientApplication` (`.eca`), `ExtlClntAppOauthSettings`
  (`.ecaOauth`), `ExtlClntAppGlobalOauthSettings` (`.ecaGlblOauth`, folder
  `extlClntAppGlobalOauthSets`), `ExtlClntAppOauthConfigurablePolicies`
  (`.ecaOauthPlcy`, folder `extlClntAppOauthPolicies`), and
  `ExtlClntAppConfigurablePolicies` (`.ecaPlcy`, folder
  `extlClntAppPolicies`). There is no `ExtlClntAppPolicies` type. Scopes are
  `commaSeparatedOauthScopes`. IP, refresh, and permitted-user policies are
  on `ExtlClntAppOauthConfigurablePolicies`. PKCE and the refresh secret are
  on `ExtlClntAppGlobalOauthSettings`.
- The stored ECA record drops `consumerKey`, `consumerSecret`, certificate
  bodies, `oauthLink`, `orgScopedExternalApp`, `contactEmail`, and
  `contactPhone`. Those values identify the org or the client secret.
- A listMetadata error of `INVALID_TYPE`, `NOT_FOUND`,
  `FUNCTIONALITY_NOT_ENABLED`, or HTTP 403/404 on every ECA type makes the
  dataset `unavailable` with reason `External Client Apps are not enabled in
  this org`. `UNKNOWN_EXCEPTION` stays an error for that type and is recorded
  in `failed_names`. Doctor treats the dataset as available when
  `describeMetadata` lists `ExternalClientApplication`.

## Phase 7 — MFA permission and doctor

- `TwoFactorMethodsInfo` is visible with **Manage Multi-Factor Authentication
  in API**. The object field is `PermissionsManageTwoFactor` and the
  permission-set metadata name is `ManageTwoFactor`. `PermissionsTwoFactorApi`
  / `TwoFactorApi` is **Multi-Factor Authentication for API Logins**. It does
  not reveal the MFA object, and granting it would require MFA on API logins.
  The earlier live scan reported Manage MFA in API as yes because the
  capability flag was true for any permission whose name contained `mfa` or
  `twofactor`, including `PermissionsForceTwoFactor` on the admin profile.
- The flag is now true only for `PermissionsManageTwoFactor`, or for a field
  whose describe label is exactly `Manage Multi-Factor Authentication in API`
  when the API name differs. `ForceTwoFactor` and `TwoFactorApi` do not count.
- `scanner-permset` deploys `SFSEC_Scanner` with the permissions in
  `docs/PERMISSIONS.md`: ApiEnabled, ViewSetup, ViewAllUsers, ManageTwoFactor,
  ModifyAllData, ViewAllData, AuthorApex, CustomizeApplication, ManageUsers,
  ViewEventLogFiles, ManageEncryptionKeys, and ViewRoles (View Roles and Role
  Hierarchy). Modify All Data is included because Health Check requires it.
  `TwoFactorApi` is omitted on purpose. Platform dependencies discovered at
  deploy time are recorded with the live result.
- `sfsec doctor` appends, for every unavailable dataset, the missing
  permission or feature and the deploy-and-assign commands for
  `SFSEC_Scanner`. A dataset that describes successfully does not get that
  sentence. SecuritySettings missing from `describeMetadata` still says a
  scan can read fullName `Security`.

## Phase 7 — Shield and the MFA bypass permission

- DATA-003 stays `NOT_EVALUATED` when `encryption_secrets` is unavailable
  because of `NOT_FOUND`, `INVALID_TYPE`, `FUNCTIONALITY_NOT_ENABLED`, or
  text that already says the feature is not licensed. The reason is
  `Shield Platform Encryption not licensed`, not the raw `NOT_FOUND`.
  `INSUFFICIENT_ACCESS` stays a permission failure and does not use that
  sentence. An `ok` dataset with no active secret is still the informational
  finding.
- PRIV-010 is `NOT_EVALUATED` with reason `permission not present in this
  org's API version/edition` when `PermissionsBypassMFAForUiLogins` is
  absent from every permission-set record. That is what describe-intersect
  does when the field is not on the org. An explicit false is still a pass.
- Scratch feature `TransactionSecurity` is not a valid Features value.
  The Dev Hub returned `INVALID_INPUT: TransactionSecurity is not a valid
  Features value.` The Experience Cloud definition requests `EventLogFile`
  and `PlatformEncryption` without that name. Acceptance of those two is
  recorded with the org.

## Phase 7 — live orgs

- The Dev Hub was at its active scratch-org limit. Two leftover scratch orgs
  had org name `sfsec scratch`, no alias, and the same expiration as
  `sfsec-scratch`. They were deleted so `sfsec-exp` could be created. No other
  alias was touched, and the default org was not changed.
- `sfsec-exp` accepted features `Communities`, `ExperienceBundle`, `Sites`,
  `PlatformEncryption`, and `EventLogFile`, and
  `settings.communitiesSettings.enableNetworksEnabled`. `TransactionSecurity`
  was not requested again.
- Build Your Own (LWR) is in `sf community template list`. Creating it requires
  `templateParams.AuthenticationType`. The site was created with
  `AUTHENTICATED_WITH_PUBLIC_ACCESS_ENABLED` so a guest user exists. The create
  call returns immediately with a BackgroundOperation. The network row appeared
  within the first poll. Publish is also asynchronous. Network metadata
  `status` Live is what made `Network.Status` Live.
- Guest file access, guest Chatter, and self-registration are
  `enableGuestFileAccess`, `enableGuestChatter`, and `selfRegistration` on
  Network metadata. They map to `OptionsGuestFileAccessEnabled`,
  `OptionsGuestChatterEnabled`, and `OptionsSelfRegistrationEnabled`.
  `OptionsApiAccessEnabled` is not a field on Network in this org. The
  retrieved network file contains the org sender address, so it is not
  committed. The applied values are Live, guest file access, guest Chatter,
  and self-registration.
- A guest sharing rule uses `sharingGuestRules` and `includeHVUOwnedRecords`.
  `includeRecordsOwnedByAll` is not valid on that type. `sharedTo/guestUser`
  must be the guest user's community nickname (`SFSEC_Vuln_Site` for this
  site), not the display name. The display name was rejected with `Specify a
  guest user’s nickname for the guestUser field.` SHARE-004 treats the
  `guestUser` element name as the guest audience even when the value is that
  nickname.
- The guest user license accepted API Enabled, Read on Account and Contact,
  field read on Contact, Apex class access, and a flow. It rejected
  `ViewAllUsers` and `ViewAllForeignKeyNames` with `The user license doesn't
  allow the permission: ViewAllUsers` and the same sentence for
  `ViewAllForeignKeyNames`. GUEST-004 therefore stays a pass on this license.
  Site-only metadata is under `testorg/experience` so `seed.sh` does not deploy
  it to `sfsec-scratch`.
- Classic connected-app deploy failed with `You can’t create a connected app.
  To enable connected app creation, contact Salesforce Customer Support.`
  The external client app deployed. The org stored `isPkceRequired` true and
  `isRefreshTokenRotationEnabled` true even though the source asked for PKCE
  false and did not set rotation. `isSecretRequiredForRefreshToken` stayed
  false. Scopes came back as `Api, Full, RefreshToken`. Consumer key, secret,
  `oauthLink`, and `orgScopedExternalApp` are in the retrieve and are not
  stored by the collector. The SOAP fixtures use that element set with fake
  values.
- The only classic connected app on these scratch orgs is the packaged
  `CPQIntegrationUserApp`. `readMetadata` returns `UNKNOWN_EXCEPTION` for it,
  and it has no namespace prefix, so it is not skipped as a managed package.
  When that is the only name, `connected_apps_metadata` stays `error`.
  INTEG-004 and INTEG-005 still run when `external_client_apps` is `ok`.
  A failed name on an `error` dataset is partial data, so a rule with no other
  finding is `NOT_EVALUATED` rather than a pass.
- `SFSEC_Scanner` would not deploy until the platform dependencies were added:
  Author Apex needs `ModifyMetadata`, Customize Application needs
  `ManageCustomPermissions`, Manage Multi-Factor Authentication in API needs
  the user-administration permissions it named, and Modify All Data needs the
  long list it named. Those names are in the permission set. The description
  must be 255 characters or shorter. A root `sfdx-project.json` makes
  `sf project deploy start -d scanner-permset` work from the repository root.
- After that permission set is assigned, `TwoFactorMethodsInfo`,
  `TenantSecret`, and `EventLogFile` are readable on both scratch orgs.
  `TenantSecret` has no rows, so DATA-003 is the informational finding, not
  the unlicensed sentence. `EventLogFile` count is 0, so MON-002 is the
  informational finding. `TransactionSecurityPolicy` is readable without the
  rejected scratch feature and is empty, so MON-003 is the informational
  finding. PRIV-010's live reason is exactly `permission not present in this
  org's API version/edition`.
- The Salesforce CLI OAuth token is app name `Salesforce CLI`. It does not
  match the external client app, and its last-used date is recent, so
  INTEG-001 does not fail and INTEG-002 passes. INTEG-001 is `NOT_EVALUATED`
  on an org whose only connected-app metadata name failed, because that failed
  name is partial data.

## Phase 8 — Platform Health

- The top-level score stays security-only. An old report still loads because
  `Finding.module` defaults to `security` and `Report.modules` defaults to
  an empty object. Fingerprints do not include the module.
- `--fail-on-practices` accepts an omitted value and the string `none`.
  `fail_on` still rejects a YAML null, because its default is `high` and
  null would be ambiguous. The practices default really is off.
- Component API versions are not treated as retired platform APIs. Salesforce
  says the Summer '25 retirement does not retire Apex, trigger, Visualforce,
  Flow, or Process Builder versions. BPA-008, BPF-006, and BPX-002 are
  maintainability findings. A version of 30 or below is medium. Below 45,
  and Flow version 0, is low.
- Org-wide coverage under 75 is the deploy gate and is high. A trigger with
  zero covered lines and some uncovered lines is high. A class under 75
  percent is low, and that class figure is our default, not a published
  per-class gate. No `ApexOrgWideCoverage` row is not evaluated. No retained
  test run is a pass.
- The Apex character denominator stays 6,000,000. Scratch orgs allow 10 MB,
  but a sandbox is not distinguishable from a scratch org in the snapshot.
- Custom-object caps are only the ones the research could verify: Enterprise
  200 and Unlimited 2000. Developer is not evaluated for BPL-008. Field caps
  include Developer and Enterprise at 500. The insecure fixture is Enterprise
  so the object rule can fire. No security rule reads `OrganizationType`.
- Skew uses the published 10,000 line and is not a config threshold, because
  the SOQL `HAVING` clause is a literal. Without `--deep` the dataset is
  `skipped` and the rules are not evaluated. The cost row is copied into
  finding evidence.
- Flow DML-in-loop walks connectors until the path returns to the loop.
  `noMoreValuesConnector` is outside the loop. Subflows are not fault-checked,
  because Flow metadata does not list `faultConnector` on `FlowSubflow`.
  Before-save flows are not fault-checked. Managed flows are skipped.
- SOQL-for loops and `FOR UPDATE` are not DML or SOQL-in-loop violations.
  `@future` matching is same-class only. Test classes are excluded from the
  loop, debug, and character-sum rules. Empty catches include test classes.
- Trace flags stay MON-004. There is no second finding. Packages behind
  latest are skipped because the Tooling package objects do not expose an
  AppExchange latest version. User access policies are skipped because no
  fetched page says an org must have one. Method bytecode is skipped because
  it is not on the class record.
- BPX-001 cites the profile guidance page. No dedicated Classic-preference
  article was in the fetched set. BPX-003 cites the Code Analyzer page as
  the closest fetched modernisation note. BPX-004 uses the Domain object and
  only treats a host ending in `.my.site.com` as an enhanced-domain signal.
  The org login host is not guessed.
- The scanner permission set was not given new user permissions. New
  datasets use View Setup and Configuration, View All Users, or Author Apex.
  `data_skew` names View All Data as its permission and does not add that
  permission to the set. Storage limits that need Manage Users become a
  missing-key not-evaluated, not a new permission.
- Hardened fixtures have no practices findings, including info. Visualforce
  stays on a current API version, and the Aura bundle name matches an LWC.
  The insecure org is the one that fails every practices rule.
- `FieldDefinition` rejects a query that has no filter on `EntityDefinitionId`
  or `DurableId`. The collector queries Account, Contact, Lead, Case, and
  Opportunity, plus up to 40 custom objects from `EntityDefinition`, each
  with `WHERE EntityDefinition.QualifiedApiName = '<object>'`. The object
  name has to match `^[A-Za-z][A-Za-z0-9_]*$`.
- `DuplicateRule` is a REST object. The tooling path returns
  `sObject type 'DuplicateRule' is not supported`.
- `FieldDefinition` on the scratch org's API has `Description` and does not
  have `InlineHelpText`. The collector describes the object and selects only
  columns that exist, so a missing help-text column does not fail the dataset.
  BPD-004 then uses whichever of the two columns was collected.
- `EntityDefinition.QualifiedApiName LIKE '%__c'` is not a custom-object
  filter: `_` is a SOQL single-character wildcard, and a backslash escape
  (`LIKE '%\_\_c'`) returned zero rows on the scratch org. Custom objects
  are names from `IsCustomizable = true AND IsCustomSetting = false` that
  end in `__c`, capped at 40 after a 5,000-row list cap.

## Phase 9 — practices review fixes

- BPD-001 and BPD-002 re-check the stored count. A group of exactly 10,000
  passes; 10,001 fails. The collector still drops groups at or under 10,000,
  so a live snapshot does not contain the passing side. A non-numeric count
  is ignored rather than failed.
- BPL-008's negative case uses Enterprise. The hardened fixture is Developer,
  and that edition has no verified custom-object cap, so the rule is
  `NOT_EVALUATED` there instead of `PASS`.
- Component API cutoffs in the per-rule tests are 30.0 (medium, the retired
  platform generation) and 45.0 (pass). 31.0 and 44.9 stay low. Version 45.0
  is the maintainability ceiling, not a claim that the component API is retired.
- A query in a loop condition is a BPA-001 finding. That covers a `while`
  header, the test clause of a C-style `for (init; test; step)`, and the
  trailing `while (...)` of a do-while. A SOQL for-loop
  (`for (Type name : [SELECT ...])`, no semicolon in the header) is not a
  finding, including when it sits inside another loop. `Database.query` used
  as that for-each iterator is still a finding: only the bracket form is
  excluded.
- `EventBus.publish` inside a loop body counts as DML for BPA-002, with
  `Database.insert`, `upsert`, `delete`, `merge`, `undelete`, and
  `convertLead`. `Database.query` stays SOQL. `FOR UPDATE` is not DML.
  `insert` as part of an identifier such as `insertCount` does not match.
  DML on a list after the loop does not match.
- BPA-011 treats a call as an assertion when it is `Assert.<method>`,
  `System.assert*`, or a call whose name starts with `assert`
  (`assertAccount(` counts, `myAssert(` does not). The helper itself is not
  flagged unless it is a test method.
- `Trigger.new[0]` guarded by `Trigger.new.size() == 1` still fails BPA-005.
  The guard does not make the index bulk-safe. The same token inside a test
  class does not fail: BPA-005 does not scan test classes.
- `@future` calls are matched by method name in the same source. `this.ping(`,
  `Edge.ping(`, and `self.ping(` all match when `ping` is annotated `@future`
  in that source. There is no cross-class type resolution.
- A subflow called from a loop is not a BPF-004 hit. The called flow is
  judged from its own metadata. The iteration path is `nextValueConnector`
  only, so a DML element that is reachable solely through the loop's fault
  connector is not inside the loop. A DML element on the iteration path still
  counts when that element has its own fault connector. A missing or
  non-string connector target is skipped.
- BPA-013's class-coverage reference is the ApexCodeCoverageAggregate
  Tooling object page. A citation counts only when that exact URL ends in
  the research note, so the Tooling API index, which is a prefix of the
  object pages, does not satisfy the check.
- The top-level `score` and `summary` are null when no security rule ran.
  A practices-only scan used to publish 100, which read as a perfect
  security grade. `modules.practices` still holds the Platform Health score.
  Console, HTML, and Markdown then show that module and omit the security
  dial, the security category list, and the `score=` prefix. When both
  modules ran, the top-level fields stay the security module and the quiet
  line stays `score=` plus `health=`. Exit codes are unchanged: `--fail-on`
  still ignores practices findings.

## Local HTML review

- The HTML report stays one file derived from the report model. CSS and one
  review script are inline. Both are hashed into the content-security policy.
  There is no second script element, no `unsafe-inline`, and `connect-src`
  stays `'none'`. The page does not fetch anything.
- The review list is every unsuppressed `FAIL` finding, then suppressed
  findings, then `ERROR` results, then `NOT_EVALUATED` rules. A gap or error
  row uses the catalogue title, severity, remediation, and https references
  when that rule id is registered. The result reason is the gap. A check that
  did not run has no org evidence; the page says so and names the datasets
  the rule requires. An unknown rule id is shown as the id, severity `info`,
  and no feedback.
- The remediation string is the feedback for that row. An empty remediation
  renders "No feedback."
- `scan` and `analyze` open the written HTML file with `webbrowser` and a
  `file:` URI unless `--no-open` is set. The access token is not in the file
  and not in the URI. If the browser cannot be opened, the command prints a
  warning on stderr and keeps the exit code it would have used anyway.
- `analyze` writes HTML by default, with the console summary and JSON. Passing
  `--format` without `html` still writes only the named formats and does not
  open a browser. JSON remains the canonical model.
- Each Security category card and each Platform Health card shows a 0–100
  score and a letter. The page states that scale above those grids: A 90+,
  B 80+, C 70+, D 60+, F below 60, the same floors as `grade_for`. The legend
  is static text in the template. It does not change the score.

## Guest least privilege

Experience Cloud and Sites need a guest user. Salesforce's guest user policy
allows that user Read and Create, and removes View All, Modify All, Edit, and
Delete. Guest org-wide defaults are Private. The only supported record grant
is a criteria-based guest user sharing rule, and its maximum access is Read.
A rule with no criteria shares every record of the object.

`GUEST-002` follows that split. Read on an object outside `sensitive_objects`,
and Create on such an object, are not findings. Read or Create on a sensitive
object is medium. Edit or Delete is high. View All Records or Modify All
Records is critical. `SHARE-004` treats a guest rule with no `criteriaItems`
as critical, guest access above Read as high, and a criteria-based Read rule
on a sensitive object as medium. A criteria-based Read rule on any other
object is not a finding.

`GUEST-005` is unchanged in result: `without sharing` granted to a guest is
critical, and an `@AuraEnabled` or `@RemoteAction` method without `with sharing`
or `inherited sharing` is high. A class that declares either keyword is not a
finding. Salesforce requires `with sharing` on Aura methods a guest can run.

Mandiant's public scanner for this exposure is AuraInspector, repository
[google/aura-inspector](https://github.com/google/aura-inspector), described in
[Auditing Salesforce Aura for Data Exposure](https://cloud.google.com/blog/topics/threat-intelligence/auditing-salesforce-aura-data-exposure/).
It reads the guest Aura context from outside the org. The misconfiguration it
demonstrates is guest access to every record of an object. These rules score
that configuration. They do not call the Aura endpoint. The Salesforce pages
are [Secure guest users](https://help.salesforce.com/s/articleView?id=sf.networks_secure_guest_users.htm&type=5),
[guest user record access](https://help.salesforce.com/s/articleView?id=platform.networks_guest_user_record_best_practices.htm&type=5),
[guest sharing rules](https://help.salesforce.com/s/articleView?id=platform.security_sharing_rules_guest.htm&type=5),
and the [Spring '22 guest permission release note](https://help.salesforce.com/s/articleView?id=release-notes.rn_experiences_guest_user_license_update.htm&language=en_US&release=236&type=5).

`GUEST-009` is the config form of AuraInspector's `get_custom_controllers`
([src/aura_helper.py](https://github.com/google/aura-inspector/blob/main/src/aura_helper.py)).
That function reads `apex://Class/ACTION$method` from the rendered site.
A Visualforce controller runs for a guest when the page is enabled, without
Enabled Apex Class Access, so `GUEST-005` does not see it. The rule reads the
page grant and the class body in the snapshot. Login and error pages Salesforce
adds to the guest profile are ignored. `audit` in
[src/aura_cli.py](https://github.com/google/aura-inspector/blob/main/src/aura_cli.py)
also probes the Aura endpoint, GraphQL, REST, SOAP, list views, and object
home URLs. Those stay out: they are unauthenticated requests, and the
configuration they depend on is already scored (API Enabled, guest API access,
self-registration, CSP trusted sites, object permissions, and guest sharing).
