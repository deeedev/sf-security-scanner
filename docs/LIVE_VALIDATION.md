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
