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
  raises `ReadOnlyViolation` before the request is sent. Redirects are not followed.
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
  finding is at or above `fail_on`.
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
- `GUEST-002`'s declared severity is `critical`, so its score cap is 30 even when an
  individual finding is high (read on a sensitive object).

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
- `GUEST-002`: one finding per guest permission set and object. View All, Modify All,
  Create, Edit, or Delete is critical. Read on a sensitive object is high. No guest
  permission sets is a pass.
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
  `unavailable`. `security_settings` stays `ok` with CSRF enabled so session
  fallbacks in a later phase can still run. Code datasets are `unavailable`, so
  the code rules are `NOT_EVALUATED`.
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
