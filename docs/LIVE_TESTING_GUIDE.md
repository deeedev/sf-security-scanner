# Live testing guide

These rules did not fail on either scratch org (`sfsec-scratch` or `sfsec-exp`).
Each one already has a positive case on the insecure fixture and a negative case
on the hardened fixture (`tests/org_factory.py`, run by `tests/rules`). The
steps below are how to make the same finding appear in a sandbox you control.

Scan with an explicit org and do not change the default org:

```bash
sfsec scan --target-org YOUR_SANDBOX --fail-on none
```

Revert each change before you rely on the sandbox again. Assign
`SFSEC_Scanner` first if `sfsec doctor` says a dataset is missing. Password
and session rules in the Health Check fallback list stay `NOT_EVALUATED`
while the scanning user can read Health Check risks.

## AUTH-004 — medium

Setup > Identity > Single Sign-On Settings. Edit the SAML configuration and
set the request signature method to a SHA-1 value, or set the SAML version
below 2.0. Scan. Expect AUTH-004 FAIL, medium.

Revert: set the request signature method to RSA-SHA256 and the SAML version
to 2.0. These scratch orgs have no SAML configuration, so the rule passes.

## AUTH-005 — low

Setup > Identity > Auth. Providers. Create a provider with a registration
handler and no execution user, or a Facebook, Google, LinkedIn, or Twitter
provider while an Experience Cloud site is active. Scan. Expect AUTH-005
FAIL, low.

Revert: set an execution user, or delete the provider. These orgs have no
auth provider, so the rule passes.

## AUTH-006 — medium

From a client, sign in with the username-password SOAP or REST login so
Login History records that login type. Scan. Expect AUTH-006 FAIL, medium.

Revert: stop using that login type. New sessions should use OAuth. These
orgs' login history did not contain that login type.

## CODE-012 — low

Setup > Custom Code > Apex Classes. On a class that has an entry point
(`@AuraEnabled`, a webservice, or a Visualforce controller), set the API
version below 45.0. Scan. Expect CODE-012 FAIL, low.

Revert: set the API version to 45.0 or newer. The seeded guest controller
is on a current API version, so the rule passes.

## DATA-001 — medium

Salesforce Files. Create a public link (content delivery) with no password
and no expiry. Scan. Expect DATA-001 FAIL, medium.

Revert: delete the link, or edit it so it requires a password and an expiry
date. No public link was created in the scratch orgs.

## DATA-002 — medium

Setup > Files, or the Documents tab. Mark a document Externally Available.
Scan. Expect DATA-002 FAIL, medium.

Revert: clear Externally Available. No document was marked that way.

## GUEST-004 — critical

Setup > Digital Experiences > All Sites. Open the guest user profile. Enable
View All Users, View All Data, Modify All Data, or View All Lookup Record
Names. Scan. Expect GUEST-004 FAIL, critical.

On the `sfsec-exp` guest license the deploy was rejected with
`The user license doesn't allow the permission: ViewAllUsers` and the same
sentence for `ViewAllForeignKeyNames`. The rule stays PASS when those
permissions are absent or false.

Revert: clear the permission on the guest profile.

## INTEG-001 — medium

Setup > External Client App Manager (or Setup > App Manager). Leave the app
as "all users can self-authorize" and complete a login that creates an
OAuth token whose app name matches the app. Scan. Expect INTEG-001 FAIL,
medium.

The scratch orgs have a Salesforce CLI token. Its app name does not match
the external client app, and the only classic connected app cannot be read
(`CPQIntegrationUserApp`, `UNKNOWN_EXCEPTION`). With that failed name and no
other finding, the rule is `NOT_EVALUATED` (partial data), not a pass.

Revert: set permitted users to admin-approved and revoke the token.

## INTEG-002 — low

Setup > Security > Session Management, or the user's connected apps. Leave
an OAuth token unused for longer than `oauth_token_unused_days` (default
90). A missing last-used date counts as never used. Scan. Expect INTEG-002
FAIL, low.

Revert: revoke the token. The CLI token on these orgs was used the same day,
so the rule passes.

## INTEG-006 — high

Setup > Security > Certificate and Key Management. Create a certificate that
expires within 30 days, is already expired, uses a key shorter than 2048
bits, or has an exportable private key. Scan. Expect INTEG-006 FAIL. Expiry
inside the window is high, an already expired certificate or a short key is
medium, and an exportable key is low.

Revert: delete the test certificate after moving any consumer off it. These
orgs have no certificate in that state.

## INTEG-007 — info, or low for an unmanaged package

Setup > Apps > Packaging > Installed Packages. Install a managed package
(info) or an unmanaged package (low). No installed package is a pass, which
is what these scratch orgs returned. Scan. Expect INTEG-007 FAIL.

Revert: uninstall the package.

## INTEG-008 — low

Setup > Security > Named Credentials. Create a named credential that uses a
password or a per-user principal rather than a named principal. Scan. Expect
INTEG-008 FAIL, low.

Revert: delete the named credential or switch it to a named principal.

## MON-004 — low

Setup > Debug Logs. Add a trace flag that is older than 24 hours, or a trace
flag on a guest or integration user. Scan. Expect MON-004 FAIL, low.

Revert: delete the trace flag. These orgs have no matching flag.

## NET-001 critical — the high finding did fire

Setup > Security > Network Access. A range larger than 65536 addresses is
high and did fail on both scratch orgs (`0.0.0.0`–`0.1.0.0`). The entire
IPv4 space is critical, and the platform rejects a range that big (the cap
is 2^24). Critical is covered by the insecure fixture only.

Revert: delete the broad range and keep the networks you use.

## NET-002 — high

Setup > Users > Profiles. Edit Login IP Ranges and add a range larger than
65536 addresses on a profile an active user holds. Scan. Expect NET-002
FAIL, high (critical only for the full address space).

Revert: delete that profile range. The seeded profiles do not have one.

## NET-006 — medium

Setup > Security > Named Credentials. Point a named credential at an `http://`
endpoint or another endpoint the rule treats as weak. Scan. Expect NET-006
FAIL, medium.

Revert: delete the named credential or switch the URL to HTTPS.

## PRIV-001 — high

Setup > Users > Permission Sets and Setup > Users > Profiles. Give Modify All
Data to more than three active users. Scan. Expect PRIV-001 FAIL, high.

Revert: remove Modify All Data from the extra users. This Developer edition
would not create enough extra users, so the count stayed at or below three
and the rule passes.

## PRIV-002 — medium

Same screens. Give View All Data to more active users than the rule's
threshold. Scan. Expect PRIV-002 FAIL, medium.

Revert: remove View All Data from those users. The seeded count does not
cross the threshold.

## PRIV-006 — medium

Setup > Users > Permission Sets. Assign a permission set that can manage
users, assign permission sets, or manage profiles to an active user who is
not already the watched admin. Scan. Expect PRIV-006 FAIL, medium.

Revert: remove that assignment. The seeded admin already holds those rights
through the profile the rule excludes.

## PRIV-007 — medium

Setup > Users > Profiles. Clone System Administrator, leave Modify All Data
on the clone, and assign it to a user. Scan. Expect PRIV-007 FAIL, medium.

Revert: move the user back to a profile without Modify All Data and delete
the clone. No cloned admin profile was seeded.

## PRIV-008 — low

Setup > Users > Profiles and Setup > Users > Permission Sets. Grant Export
Reports to an active user. Scan. Expect PRIV-008 FAIL, low.

Revert: clear Export Reports. The seeded users did not add that grant beyond
what the rule ignores.

## PRIV-010 — high, not evaluated on these editions

Setup > Users > Permission Sets. Grant Bypass MFA for UI Logins
(`PermissionsBypassMFAForUiLogins`) and assign it. Scan. Expect PRIV-010
FAIL, high.

On these orgs the field is absent from PermissionSet describe. The rule is
`NOT_EVALUATED` with reason `permission not present in this org's API
version/edition`. That is the result to expect here. Revert, on an edition
that has the field: remove the permission.

## PWD-001 through PWD-007

These stay `NOT_EVALUATED` while Health Check risks are collected. The same
weaknesses are the HC-002 and HC-003 findings.

To see the password rules themselves: scan as a user who has API Enabled and
View Setup and Configuration and does not have Modify All Data, so
`health_check_risks` is unavailable. Setup > Security > Password Policies.
Use a short minimum length, no complexity, no expiry, no history, unlimited
attempts, and an answer that is not obscured.

Expect PWD-001 high, PWD-002 medium, PWD-003 high, PWD-004 low, PWD-005 low,
PWD-006 low, and PWD-007 info, using the thresholds in `docs/RULES.md`.

Revert: restore the password policy, and assign `SFSEC_Scanner` again if you
removed it. The System Administrator profile still has Modify All Data, so
that user will keep showing the Health Check result instead.

## SESS-001, SESS-002, SESS-003, SESS-004, SESS-007, SESS-009, SESS-010, SESS-011

Same Health Check fallback as the password rules. To see them, scan as a
user who cannot read Health Check risks. Setup > Security > Session
Settings. Use a long timeout, leave the session unlocked to IP and domain,
and turn off the protections each rule names in `docs/RULES.md`.

Expect SESS-001 medium, SESS-002 low, SESS-003 medium, SESS-004 low,
SESS-007 medium, SESS-009 low, SESS-010 low, and SESS-011 medium when the
matching setting is weak.

Revert: restore the session settings.

## SESS-006 — high

Setup > Security > Session Settings. Turn off CSRF protection for GET and
POST requests. Scan. Expect SESS-006 FAIL, high.

On these orgs the deploy sent `false` and the platform kept
`enableCSRFOnGet` and `enableCSRFOnPost` true, so the rule passes. Revert is
leaving both values true.

## USER-003 — low

Setup > Users > Users. Leave an active user who was created more than 30
days ago and has never signed in. A scratch org that is only a week old
cannot produce that user. Scan an older sandbox. Expect USER-003 FAIL, low.

Revert: deactivate the user.

## USER-004 — low

Setup > Users > Users. Freeze a user and leave that user active. Scan.
Expect USER-004 FAIL, low.

Revert: deactivate the user, or unfreeze them after the access is reviewed.
No seeded user was frozen.

## USER-005 — medium

Setup > Users > Users, then Login History. Produce enough failed logins for
one active user to cross the rule's threshold. Scan. Expect USER-005 FAIL,
medium.

Revert: none beyond waiting for the history window to pass. These orgs did
not have that many failures.

## USER-006 — medium

Setup > Security > Session Settings. Allow a TLS version the rule treats as
too old, and produce a login that used it. Scan. Expect USER-006 FAIL,
medium.

Revert: require TLS 1.2 or newer. These orgs did not record an old TLS login.

## USER-007 — low

Setup > Users > Users. Use an active user whose username local-part is
admin, test, temp, shared, generic, demo, or training (optionally plus
digits) and sign in with an Application login in the last 30 days. Scan.
Expect USER-007 FAIL, low. The word has to match on a boundary, so
`administrator` is not `admin`.

Revert: deactivate that user or stop the interactive login. The seeded
usernames did not match.
