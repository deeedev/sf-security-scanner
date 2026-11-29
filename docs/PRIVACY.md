# Privacy

`sfsec` reads a Salesforce org and writes the result to your machine. It does not
phone home. This note is what a scan keeps, where it goes, and how to share it.

## What is collected

A scan reads setup and configuration the rules need: users, profiles, permission
sets, sessions, password and network policy, sharing, sites, connected apps,
certificates, and (unless `--no-source`) Apex, Visualforce, Aura, and LWC source.
The field list is the `desired_fields` on each dataset in
`src/sfsec/collect/datasets/`. Fields no rule reads are not requested.

LoginHistory addresses are stored as an IPv4 /24 or IPv6 /64. The host bits are
dropped even without `--redact-pii`. Content distribution URLs keep the host
only. The path, which is the public token, is never stored.

Hardcoded secrets found in source are replaced with a mask (the first four
characters, then `***`) before the snapshot is written. The raw secret is not
stored. See `docs/DECISIONS.md`.

## Where it is stored

`--out` is a directory on the machine that ran the scan (mode `0700`, files
mode `0600`). `snapshot.json` is the collected org. The other files are reports
derived from it. Nothing is uploaded unless you upload those files yourself
(for example a SARIF file in GitHub code scanning).

## Retention

Delete the output directory when the review is done. A snapshot is a copy of
the org's security configuration and stays useful only until the next scan.
Do not commit snapshots from a real org. The fixtures in this repository are
synthetic.

## Sharing

Prefer a report over the snapshot. The snapshot has source and user records.
`--redact-pii` replaces usernames, emails, names, and federation identifiers
with a stable `user-` alias, rewrites those values out of audit-trail display
text, and prefixes IP addresses in the snapshot. The same redacted text is what
the console, JSON, HTML, CSV, Markdown, and SARIF reports show.

Do not post a report from an unredacted scan into a ticket or a pull request
if it names employees. Markdown escaping stops org text from becoming a link
or a mention. It does not hide a name that was left in the snapshot.

## Logs

Info logs do not include record bodies. Debug logs and rule-error text are
passed through a scrubber that removes session ids, bearer tokens, and email
addresses. The access token is not written to a report, a snapshot, or a
traceback (`show_locals` is off).
