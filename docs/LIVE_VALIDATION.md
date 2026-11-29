# Live validation

Scratch org alias `sfsec-scratch`, created from Dev Hub alias `DeveloperSF`, Developer
edition, 7-day lifetime, expiration 2026-12-06. The org is still running. Every
`sf` and `sfsec` command used `--target-org sfsec-scratch` or
`--target-dev-hub DeveloperSF`. The default org was not changed.

`sfsec doctor --target-org sfsec-scratch` exits 0. The scanning user has Modify
All Data, View Setup, and Manage MFA in API. Daily API requests were not exhausted.
`sfsec` requested API 62.0.

`sfsec scan --target-org sfsec-scratch --out reports/scratch --format console,json,html,sarif,csv,md`
exits 1 under the default fail threshold `high`. Score 69, grade D, coverage 0.8947.
Findings: critical 0, high 33, medium 41, low 3, info 6.
Rules: FAIL 35, PASS 33, NOT_EVALUATED 23, ERROR 0.
The overall score is the rounded mean of categories that had an evaluated rule,
then capped at 69 because there is an unsuppressed high finding and no critical
finding. Category scores are Authentication 97, Custom Code 45, Data Exposure 100,
Guest Access 100, Health Check 70, Integrations 100, Monitoring 99, Network 75,
Password Policy 100, Privileged Access 77, Session Security 94, Sharing 85,
User Hygiene 89. Password Policy stays 100 because every password rule was
`NOT_EVALUATED` under Health Check, so that category is not in the mean.
Reports written and left untracked: `report.json`, `report.html`, `report.sarif`,
`report.csv`, `report.md`, `snapshot.json`.

## Re-scan with 0.2.0

A wheel of 0.2.0 was installed, not editable, into a fresh virtualenv under
`/tmp`. `sfsec version` printed `sfsec 0.2.0`. The HTML template next to the
installed `html_report` module is 14126 bytes.

`sfsec doctor --target-org sfsec-scratch` exits 0. API version is still 62.0.
The scanning user still has Modify All Data, View Setup, and Manage MFA in API.
Doctor still reports `networks`, `encryption_secrets`, and `mfa_methods` as
`NOT_FOUND`, and `security_settings` as absent from `describeMetadata`.
`connected_apps_metadata` is available to doctor, which only describes the type.

`sfsec scan --target-org sfsec-scratch --out /tmp/sfsec-hardening --format console,json,html,sarif,csv,md`
exits 1. Score 69, grade D, coverage 0.8947. Findings: critical 0, high 33,
medium 41, low 3, info 6. Rules: FAIL 35, PASS 33, NOT_EVALUATED 23, ERROR 0.
Category scores match the list above. The seeded rule statuses in the tables
above are unchanged.

`connected_apps_metadata` is still `error` with `UNKNOWN_EXCEPTION`. The dataset
now also records the failed metadata name `CPQIntegration`. INTEG-004 and
INTEG-005 stay `NOT_EVALUATED`. `networks`, `mfa_methods`, and
`encryption_secrets` stay `unavailable` / `NOT_FOUND`. Those rules stay
`NOT_EVALUATED`, and the reason now names the missing product or permission
(Experience Cloud, Manage Multi-Factor Authentication in API, Shield Platform
Encryption). No rule status is `ERROR`.

The snapshot stores the seeded key prefix masked (`AKIA***`) and two
`secret_matches` entries. The report directory is mode `0700` and each report
file is mode `0600`. SARIF is 2.1.0. The HTML report is 261040 bytes, includes
the hash Content-Security-Policy, and includes the filter script. CSV and
Markdown were written as well. The default org was not changed.

## Seeded weaknesses

| Seed | Rule | Status | Findings | Note |
| --- | --- | --- | --- | --- |
| Apex class without sharing and an entry point | CODE-001 | FAIL | 1 high | `SFSEC_Vuln_GuestController` |
| Dynamic SOQL concatenation | CODE-002 | FAIL | 1 high | `Database.query` |
| SOQL and DML without user mode | CODE-003 | FAIL | 3 medium | Two queries and one DML |
| Hardcoded secret matching the AKIA shape | CODE-004 | FAIL | 1 high | The finding covers 2 secret matches in that class |
| Hardcoded record id | CODE-005 | FAIL | 1 low | |
| `System.debug` of a password | CODE-009 | FAIL | 1 medium | |
| MD5 digest | CODE-010 | FAIL | 1 low | |
| `http://` callout | CODE-008 | FAIL | 1 medium | |
| PageReference from a URL parameter | CODE-011 | FAIL | 1 medium | |
| Visualforce `escape="false"` | CODE-006 | FAIL | 1 high | Same page also has a script merge (medium) and a page action (info) |
| LWC `innerHTML` | CODE-007 | FAIL | 1 medium | |
| LWC `lwc:dom="manual"` | CODE-007 | FAIL | 1 info | On a child element. The platform rejects the attribute on the root template |
| Remote site `http://example.com` with protocol security disabled | NET-003 | FAIL | 1 high | Tooling returns `ProtocolMismatch`. A second NET-003 finding is medium and is the platform sample site |
| CSP trusted site | NET-004 | FAIL | 1 medium | `http://insecure.example.com`. `https://*.com` and script-src were rejected, so this is not high |
| CORS origin | NET-005 | FAIL | 1 medium | `*`, `http://`, and `https://*` were rejected. Seeded origin is `https://*.example.com` |
| Trusted IP range wider than 65536 addresses | NET-001 | FAIL | 1 high | Seeded `0.0.0.0`–`0.1.0.0` (65537 addresses). A full IPv4 range exceeds the platform cap of 2^24, so critical is not seeded |
| Session timeout 24 hours and related weak session flags | HC-002 | FAIL | 23 high | Includes session timeout, content sniffing, HttpOnly, clickjack on customer Visualforce, and password length 5. SESS-001 through SESS-004, SESS-007, and SESS-009 through SESS-011 are NOT_EVALUATED because Health Check risks were collected |
| Clickjack protection off for customer pages | SESS-005 | FAIL | 1 medium | User and headerless clickjack are false. Setup clickjack and non-setup Salesforce clickjack stayed true; the platform did not accept those two `false` values |
| CSRF on GET off | SESS-006 | PASS | 0 | `enableCSRFOnGet` and `enableCSRFOnPost` are true in the collected settings. The deploy sent `false` and the platform kept them enabled |
| Content sniffing protection off | SESS-008 | FAIL | 1 medium | `enableContentSniffingProtection` is false. `enableXssProtection` is absent from `readMetadata` on this org |
| Weak password policy | HC-002, HC-003 | FAIL | included in the 23 HC-002 highs; HC-003 is 4 medium | Length 5, complexity `NoRestriction`, expiration `Never`, history `0`, attempts `NoLimit`, obscure answer false. PWD-001 through PWD-007 are NOT_EVALUATED because Health Check covers them |
| Health Check score | HC-001 | FAIL | 1 high | Score 49. `ORDER BY Id` is rejected by this object; the collector retries without the clause |
| Permission set Modify All Data, View All Data, Author Apex | PRIV-003, PRIV-004 | FAIL | 1 high each | Assigned to 2 active users |
| Password never expires | PRIV-005 | FAIL | 1 medium | 5 active users, including the seeded permission set |
| Two extra Modify All Data users | PRIV-001 | PASS | 0 | The licence allowed 1 extra user. Admin plus that user is 2, and the rule fires only above 3 |
| Account and Contact public read/write | SHARE-001, SHARE-002 | FAIL | 8 medium each | Account and Contact are in both lists. The other six objects are edition defaults |
| `SFSEC_Vuln_Secret__c` external read | SHARE-003 | FAIL | 1 medium | |
| Connected app, Full scope, refresh until revoked, IP relaxation bypass | INTEG-003 | PASS | 0 | The Dev Hub refuses connected-app creation. The metadata file stays in the project and is excluded from deploy. No token was minted |
| Connected app metadata | INTEG-004, INTEG-005 | NOT_EVALUATED | 0 | `listMetadata` of `ConnectedApp` returns `UNKNOWN_EXCEPTION`. The dataset status is `error` with the fault string, not the raw envelope |
| Experience Cloud site and guest Read on Account | GUEST-001, GUEST-007 | NOT_EVALUATED | 0 | `sf community create` failed inside the 180 second cap. The `Network` sObject is `NOT_FOUND`. Guest Read was not applied. GUEST-002 through GUEST-006 and GUEST-008 PASS because there is no guest user |

## Other datasets

| Dataset | Status | Effect |
| --- | --- | --- |
| `security_settings` | ok | `describeMetadata` does not list `SecuritySettings`. `readMetadata` still returns it, which is what the scan uses. Doctor, which only checks describe, reports the dataset unavailable |
| `mfa_methods` | unavailable `NOT_FOUND` | AUTH-001 and AUTH-002 are NOT_EVALUATED. The user capability Manage MFA in API is true and the sObject is still absent |
| `encryption_secrets` | unavailable `NOT_FOUND` | DATA-003 is NOT_EVALUATED. Shield is not on this org |
| `connected_apps_metadata` | error `UNKNOWN_EXCEPTION` | See INTEG-004 and INTEG-005 |
| `networks` | unavailable `NOT_FOUND` | See GUEST-001 and GUEST-007 |

PRIV-009 FAILs with 2 medium findings, one per permission set that an active user
holds. They are the Analytics Cloud Integration User and Analytics Cloud Security
User profiles. Each finding lists Account, Asset, Case, Contact, Contract, Lead,
Opportunity, and Order, all with view all and not modify all. Standard permission
sets with no active assignee are not findings. The seeded permission set is still
excluded because it has Modify All Data, which PRIV-003 already reports.
PRIV-010 is NOT_EVALUATED because `PermissionsBypassMFAForUiLogins` is not on this org.

Regression tests use scrubbed shapes for the Health Check `ORDER BY` error, the
`ProtocolMismatch` field, a SOAP `UNKNOWN_EXCEPTION` fault, and a JSON describe that
contains the label "Product Fault Code".

## Wheel install

`sfsec-0.1.0` was built as a wheel and installed, not editable, into a new virtualenv
under `/tmp`. The installed package loads from that environment's `site-packages`,
not from this repository. The wheel contains `sfsec/report/templates/report.html.j2`
(14117 bytes), and the same file is present next to the installed `html_report` module.

From that environment, `sfsec doctor --target-org sfsec-scratch` exits 0.
`sfsec scan --target-org sfsec-scratch --out /tmp/sfsec-wheel-scan --format json,html,sarif`
exits 1. Score 69, grade D. It wrote `report.json`, `report.html`, and `report.sarif`
(SARIF 2.1.0). The HTML file is 260542 bytes, contains the template's filter script,
and the scan printed no missing-template error.

## Phase 7 re-scan

Coverage on `sfsec-scratch` before this phase was 0.8947 (FAIL 35, PASS 33,
NOT_EVALUATED 23). After assigning `SFSEC_Scanner` and re-scanning:

| Org | Score | Grade | Coverage | FAIL | PASS | NOT_EVALUATED |
| --- | --- | --- | --- | --- | --- | --- |
| sfsec-scratch | 49 | F | 0.9079 | 38 | 31 | 22 |
| sfsec-exp | 49 | F | 0.9737 | 49 | 25 | 17 |

`sfsec-exp` was created from `testorg/config/project-scratch-def-exp.json`
with Communities, ExperienceBundle, Sites, PlatformEncryption, and EventLogFile.
`TransactionSecurity` is not a valid scratch feature. Both scans used
`--target-org` and `--fail-on none`. Reports stayed under `reports/`, which
is gitignored. The default org was not changed.

Rules that did not fail on either org are validated by the insecure and
hardened fixtures and by `docs/LIVE_TESTING_GUIDE.md`.

This table is that scan. `GUEST-002` and `SHARE-004` were scored before the
shipped least-privilege change, so their `top critical` cells are not the
current severities. The note column states what the shipped rules do.
`GUEST-009` was added after this scan and has no row. A guest-enabled
Visualforce page whose controller or extension is `without sharing` is
critical. An `@AuraEnabled` or `@RemoteAction` method without `with sharing`
or `inherited sharing` is high. A class that declares either keyword, a page
with no controller or extension, and the platform login and error pages are
not findings. The check reads the page grant and the class body. It does not
request the site.

| Rule | Scratch expected | Scratch actual | Exp expected | Exp actual | Note |
| --- | --- | --- | --- | --- | --- |
| AUTH-002 | FAIL x1 (top critical) | FAIL x1 (top critical) | FAIL x1 (top critical) | FAIL x1 (top critical) | Same MFA dataset. An admin without a method is the top severity. |
| GUEST-002 | PASS | PASS | FAIL x3 (top critical) | FAIL x3 (top critical) | Phase 7 count, before least privilege. Shipped: Read or Create on a sensitive object is medium; Edit or Delete is high; View All or Modify All is critical. Read, and Create on any other object, is not a finding. The seed grants Read on Account and Contact. |
| GUEST-005 | PASS | PASS | FAIL x1 (top critical) | FAIL x1 (top critical) | Shipped: `without sharing` is critical. An `@AuraEnabled` or `@RemoteAction` method without `with sharing` or `inherited sharing` is high. A class that declares either keyword is not a finding. The seed runs SFSEC_Vuln_GuestController, which is `without sharing`. |
| SHARE-004 | PASS | PASS | FAIL x1 (top critical) | FAIL x1 (top critical) | Phase 7 count, before least privilege. Shipped: no criteria is critical; access above Read is high; criteria-based Read on a sensitive object is medium; criteria-based Read on any other object is not a finding. The seed is criteria-based Read on Account. The guestUser value is the site nickname. |
| AUTH-001 | FAIL x1 (top high) | FAIL x1 (top high) | FAIL x1 (top high) | FAIL x1 (top high) | mfa_methods is ok after SFSEC_Scanner. Seeded users have no MFA method. |
| CODE-001 | FAIL x1 (top high) | FAIL x1 (top high) | FAIL x1 (top high) | FAIL x1 (top high) |  |
| CODE-002 | FAIL x1 (top high) | FAIL x1 (top high) | FAIL x1 (top high) | FAIL x1 (top high) |  |
| CODE-004 | FAIL x1 (top high) | FAIL x1 (top high) | FAIL x4 (top high) | FAIL x4 (top high) |  |
| CODE-006 | FAIL x3 (top high) | FAIL x3 (top high) | FAIL x9 (top high) | FAIL x9 (top high) |  |
| GUEST-003 | PASS | PASS | FAIL x1 (top high) | FAIL x1 (top high) | API Enabled was accepted on the guest license. |
| HC-001 | FAIL x1 (top high) | FAIL x1 (top high) | FAIL x1 (top high) | FAIL x1 (top high) |  |
| HC-002 | FAIL x23 (top high) | FAIL x23 (top high) | FAIL x24 (top high) | FAIL x24 (top high) |  |
| INTEG-004 | NOT_EVALUATED | NOT_EVALUATED | FAIL x1 (top high) | FAIL x1 (top high) | External client app has Full, Api, RefreshToken, and IP Bypass. Classic connected-app create was refused. |
| NET-001 | FAIL x1 (top high) | FAIL x1 (top high) | FAIL x1 (top high) | FAIL x1 (top high) | High, not critical. The platform will not store a full IPv4 range. |
| NET-003 | FAIL x2 (top high) | FAIL x2 (top high) | FAIL x2 (top high) | FAIL x2 (top high) |  |
| PRIV-003 | FAIL x2 (top high) | FAIL x2 (top high) | FAIL x1 (top high) | FAIL x1 (top high) |  |
| PRIV-004 | FAIL x1 (top high) | FAIL x1 (top high) | FAIL x1 (top high) | FAIL x1 (top high) |  |
| SHARE-001 | FAIL x8 (top medium) | FAIL x8 (top medium) | FAIL x8 (top high) | FAIL x8 (top high) | External organization-wide default is public read/write. High on sfsec-exp because a site is active. |
| SHARE-003 | FAIL x1 (top medium) | FAIL x1 (top medium) | FAIL x1 (top high) | FAIL x1 (top high) | Custom object external read. High on sfsec-exp because a site is active. |
| USER-002 | FAIL x1 (top high) | FAIL x1 (top high) | FAIL x1 (top high) | FAIL x1 (top high) |  |
| AUTH-003 | FAIL x1 (top medium) | FAIL x1 (top medium) | FAIL x1 (top medium) | FAIL x1 (top medium) |  |
| CODE-003 | FAIL x3 (top medium) | FAIL x3 (top medium) | FAIL x3 (top medium) | FAIL x3 (top medium) |  |
| CODE-007 | FAIL x2 (top medium) | FAIL x2 (top medium) | FAIL x2 (top medium) | FAIL x2 (top medium) |  |
| CODE-008 | FAIL x1 (top medium) | FAIL x1 (top medium) | FAIL x1 (top medium) | FAIL x1 (top medium) |  |
| CODE-009 | FAIL x1 (top medium) | FAIL x1 (top medium) | FAIL x1 (top medium) | FAIL x1 (top medium) |  |
| CODE-011 | FAIL x1 (top medium) | FAIL x1 (top medium) | FAIL x1 (top medium) | FAIL x1 (top medium) |  |
| GUEST-006 | PASS | PASS | FAIL x24 (top medium) | FAIL x24 (top medium) | Contact field reads, including Email and Phone. |
| GUEST-007 | NOT_EVALUATED | NOT_EVALUATED | FAIL x2 (top medium) | FAIL x2 (top medium) | Guest file access and guest Chatter are medium. Self-registration is info. |
| GUEST-008 | PASS | PASS | FAIL x1 (top medium) | FAIL x1 (top medium) | Guest profile can run SFSEC_Vuln_Guest_Flow. |
| HC-003 | FAIL x4 (top medium) | FAIL x4 (top medium) | FAIL x4 (top medium) | FAIL x4 (top medium) |  |
| INTEG-003 | NOT_EVALUATED | NOT_EVALUATED | FAIL x1 (top medium) | FAIL x1 (top medium) | External client app refresh policy is Infinite. sfsec-scratch has no external client app and no readable connected-app metadata. |
| MON-001 | FAIL x3 (top medium) | FAIL x3 (top medium) | FAIL x3 (top medium) | FAIL x3 (top medium) |  |
| NET-004 | FAIL x1 (top medium) | FAIL x1 (top medium) | FAIL x1 (top medium) | FAIL x1 (top medium) |  |
| NET-005 | FAIL x1 (top medium) | FAIL x1 (top medium) | FAIL x1 (top medium) | FAIL x1 (top medium) |  |
| PRIV-005 | FAIL x1 (top medium) | FAIL x1 (top medium) | FAIL x1 (top medium) | FAIL x1 (top medium) |  |
| PRIV-009 | FAIL x2 (top medium) | FAIL x2 (top medium) | FAIL x2 (top medium) | FAIL x2 (top medium) |  |
| SESS-005 | FAIL x1 (top medium) | FAIL x1 (top medium) | FAIL x1 (top medium) | FAIL x1 (top medium) |  |
| SESS-008 | FAIL x1 (top medium) | FAIL x1 (top medium) | FAIL x1 (top medium) | FAIL x1 (top medium) |  |
| SHARE-002 | FAIL x8 (top medium) | FAIL x8 (top medium) | FAIL x8 (top medium) | FAIL x8 (top medium) |  |
| USER-001 | FAIL x1 (top medium) | FAIL x1 (top medium) | FAIL x1 (top medium) | FAIL x1 (top medium) |  |
| CODE-005 | FAIL x1 (top low) | FAIL x1 (top low) | FAIL x2 (top low) | FAIL x2 (top low) |  |
| CODE-010 | FAIL x1 (top low) | FAIL x1 (top low) | FAIL x1 (top low) | FAIL x1 (top low) |  |
| INTEG-005 | NOT_EVALUATED | NOT_EVALUATED | FAIL x1 (top low) | FAIL x1 (top low) | The org stored PKCE as required. The refresh secret stayed optional, which is the low finding. |
| MON-003 | FAIL x1 (top low) | FAIL x1 (top low) | FAIL x1 (top low) | FAIL x1 (top low) | TransactionSecurity was rejected as a scratch feature. The policy object is readable and empty. |
| DATA-003 | FAIL x1 (top info) | FAIL x1 (top info) | FAIL x1 (top info) | FAIL x1 (top info) | TenantSecret is readable and empty, so this is the info finding. PlatformEncryption was accepted on sfsec-exp. |
| GUEST-001 | NOT_EVALUATED | NOT_EVALUATED | FAIL x1 (top info) | FAIL x1 (top info) | sfsec-exp network is Live. sfsec-scratch has no Network object. |
| MON-002 | FAIL x1 (top info) | FAIL x1 (top info) | FAIL x1 (top info) | FAIL x1 (top info) | EventLogFile is readable and the 7 day count is 0. |
| MON-005 | FAIL x1 (top info) | FAIL x1 (top info) | FAIL x1 (top info) | FAIL x1 (top info) |  |
| PRIV-011 | FAIL x1 (top info) | FAIL x1 (top info) | FAIL x1 (top info) | FAIL x1 (top info) |  |
| AUTH-004 | PASS | PASS | PASS | PASS |  |
| AUTH-005 | PASS | PASS | PASS | PASS |  |
| AUTH-006 | PASS | PASS | PASS | PASS |  |
| CODE-012 | PASS | PASS | PASS | PASS |  |
| DATA-001 | PASS | PASS | PASS | PASS |  |
| DATA-002 | PASS | PASS | PASS | PASS |  |
| GUEST-004 | PASS | PASS | FAIL | PASS | Expected a fail. The guest license rejected ViewAllUsers and ViewAllForeignKeyNames. |
| INTEG-001 | FAIL | NOT_EVALUATED | FAIL | NOT_EVALUATED | Expected a fail from the CLI token. That token does not match the external client app, and the unread CPQ app is partial data. |
| INTEG-002 | PASS | PASS | PASS | PASS | The CLI token was used the same day, so it is inside the 90 day window. |
| INTEG-006 | PASS | PASS | PASS | PASS |  |
| INTEG-007 | PASS | PASS | PASS | PASS |  |
| INTEG-008 | PASS | PASS | PASS | PASS |  |
| MON-004 | PASS | PASS | PASS | PASS |  |
| NET-002 | PASS | PASS | PASS | PASS |  |
| NET-006 | PASS | PASS | PASS | PASS |  |
| PRIV-001 | PASS | PASS | PASS | PASS |  |
| PRIV-002 | PASS | PASS | PASS | PASS |  |
| PRIV-006 | PASS | PASS | PASS | PASS |  |
| PRIV-007 | PASS | PASS | PASS | PASS |  |
| PRIV-008 | PASS | PASS | PASS | PASS |  |
| PRIV-010 | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | PermissionsBypassMFAForUiLogins is absent. The reason names the API version and edition. |
| PWD-001 | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | Not evaluated because Health Check risks were collected. See the testing guide. |
| PWD-002 | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | Not evaluated because Health Check risks were collected. See the testing guide. |
| PWD-003 | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | Not evaluated because Health Check risks were collected. See the testing guide. |
| PWD-004 | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | Not evaluated because Health Check risks were collected. See the testing guide. |
| PWD-005 | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | Not evaluated because Health Check risks were collected. See the testing guide. |
| PWD-006 | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | Not evaluated because Health Check risks were collected. See the testing guide. |
| PWD-007 | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | Not evaluated because Health Check risks were collected. See the testing guide. |
| SESS-001 | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | Not evaluated because Health Check risks were collected. See the testing guide. |
| SESS-002 | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | Not evaluated because Health Check risks were collected. See the testing guide. |
| SESS-003 | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | Not evaluated because Health Check risks were collected. See the testing guide. |
| SESS-004 | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | Not evaluated because Health Check risks were collected. See the testing guide. |
| SESS-006 | FAIL | PASS | FAIL | PASS | Expected a fail. The platform kept CSRF on GET and POST enabled. |
| SESS-007 | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | Not evaluated because Health Check risks were collected. See the testing guide. |
| SESS-009 | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | Not evaluated because Health Check risks were collected. See the testing guide. |
| SESS-010 | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | Not evaluated because Health Check risks were collected. See the testing guide. |
| SESS-011 | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | NOT_EVALUATED | Not evaluated because Health Check risks were collected. See the testing guide. |
| USER-003 | PASS | PASS | PASS | PASS |  |
| USER-004 | PASS | PASS | PASS | PASS |  |
| USER-005 | PASS | PASS | PASS | PASS |  |
| USER-006 | PASS | PASS | PASS | PASS |  |
| USER-007 | PASS | PASS | PASS | PASS |

## Platform health (0.3.0)

Metadata under `testorg/practices/` was deployed only to `sfsec-scratch`. The
first deploy was refused: the two record-triggered flows had nothing connected
to Start, the Process Builder flow used `RecordAfterSave` (Workflow flows
cannot), and the workflow rule used a task action this object does not
support. The second deploy, 15 components, succeeded. It includes an active
workflow rule, an active Process Builder (`processType` Workflow), two
record-triggered flows on `SFSEC_Practices__c` with no trigger order, a
record-triggered flow whose loop contains a record create, two Apex triggers
on that object (one with `Trigger.new[0]` and an assignment, one that calls
the handler), a class with SOQL and DML inside a loop, and an `@IsTest(SeeAllData=true)`
method with no assertion.

`sf apex run test --target-org sfsec-scratch` completed with 2 methods passed
and 0 failed. The tooling test-run row matches that: `MethodsFailed` 0,
`MethodsCompleted` 2, both results `Pass`. Org-wide `PercentCovered` on that
scan is 0.

`sfsec scan --target-org sfsec-scratch --deep --out /tmp/sfsec-practices-scan --format json`
exits 1. Platform Health is 69, grade D, coverage 0.9800. Practices findings:
critical 0, high 8, medium 8, low 50, info 0. Practices rules: FAIL 16, PASS 33,
NOT_EVALUATED 1, ERROR 0. Category scores: Access Model 98, Apex Quality 45,
Automation 67, Data Model 100, Experience 100, Limits 100, Operations 100.
The same report's security score is 49, grade F, coverage 0.9079. That score
is the security module only. It includes one critical AUTH-002 finding
(two administrators have no MFA method), which the earlier 0.2.0 scan did not
have. The top-level `score` stays the security score because security ran.

A review re-run of `sfsec scan --target-org sfsec-scratch --deep` reproduced
those figures, including ERROR 0. `sfsec scan --target-org sfsec-exp --deep`
exits 1 with no ERROR. Its security result is unchanged from the phase 7
table: score 49, grade F, coverage 0.9737, FAIL 49, PASS 25, NOT_EVALUATED 17.
Platform Health on that org is 69, grade D, coverage 0.9800. Practices
findings: critical 0, high 1, medium 11, low 70, info 0. Practices rules:
FAIL 5, PASS 44, NOT_EVALUATED 1, ERROR 0. The fails are BPA-012, BPA-010,
BPA-011, BPA-013, and BPU-002. Practices metadata was not deployed there.
BPL-008 is NOT_EVALUATED for the same Developer Edition reason. Category
scores: Access Model 98, Apex Quality 72, Automation 100, Data Model 100,
Experience 100, Limits 100, Operations 100.

On `sfsec-scratch`, `data_skew` ran 8 aggregate queries (cap 20 groups, threshold 10,000) and
returned no groups. `field_definitions` is ok. Describe selected `DurableId`,
`QualifiedApiName`, and `Description`. `InlineHelpText` is not a column on
this API. Seven objects were queried (the five standard objects plus the two
custom objects) and none of them is near a field cap or the documentation
threshold. `duplicate_rules` is a REST query and is ok. BPL-008 is
NOT_EVALUATED because the fetched edition page does not give a Developer
Edition custom-object cap.

| Seed | Rule | Status | Note |
| --- | --- | --- | --- |
| SOQL inside a loop | BPA-001 | FAIL | 1 high, `SFSEC_Practices_Bulk` |
| DML inside a loop | BPA-002 | FAIL | 1 high, same class |
| Two triggers on one object | BPA-003 | FAIL | 1 medium, `SFSEC_Practices_Logic` and `SFSEC_Practices_Other` |
| Logic in the trigger body | BPA-004 | FAIL | 1 medium, `SFSEC_Practices_Logic` |
| `Trigger.new[0]` | BPA-005 | FAIL | 1 medium, same trigger |
| `SeeAllData=true` | BPA-010 | FAIL | 1 medium, `SFSEC_Practices_Tests` |
| Test method with no assertion | BPA-011 | FAIL | 1 medium, same class |
| Org-wide coverage under 75% | BPA-012 | FAIL | 1 high, `PercentCovered` 0 |
| Per-class coverage | BPA-013 | FAIL | 2 high, 2 low |
| Latest test run has failures | BPA-014 | PASS | The run completed with 0 failures, so a passing SeeAllData test does not fire this rule |
| Active workflow rule | BPF-001 | FAIL | 1 high |
| Active Process Builder | BPF-002 | FAIL | 1 high |
| Record-triggered flows with no trigger order | BPF-003 | FAIL | 1 medium, the two after-save flows and the loop flow |
| DML inside a flow loop | BPF-004 | FAIL | 1 high, the loop flow |
| Record-triggered flow DML without a fault path | BPF-005 | FAIL | 1 medium, the loop flow |
| Apex, flow, and workflow on one object | BPF-008 | FAIL | 1 medium, `SFSEC_Practices__c` |
| Permission sets with no assignment | BPU-002 | FAIL | 48 low. These are sets already in the scratch org, not a seeded user |
| Custom-object edition cap | BPL-008 | NOT_EVALUATED | Developer Edition cap was not on the fetched limits page |
| Ownership and account skew | BPD-001, BPD-002 | PASS | `--deep` ran; no group exceeded 10,000 |
| Field counts, descriptions, duplicate rules, inactive validation | BPD-003 through BPD-006, BPL-009 | PASS | Field queries succeeded after the describe filter |

Empty-catch, `@future` in a loop, old API versions, oversized classes, Apex
character usage, `System.debug` volume, obsolete flow versions, flow API
version, every `/limits` rule, role depth, inactive job owners, Classic
users, Visualforce and Aura inventory, enhanced domain, and async job
failures are PASS. The seeded classes are small, on API 62.0, and the org is
not near a limit. No practices rule is ERROR.
