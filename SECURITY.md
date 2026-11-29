# Security

## Reporting a vulnerability in sfsec

Report a vulnerability in this tool through the repository's private GitHub
security advisories (Security tab → Report a vulnerability). Do not open a
public issue that contains a snapshot, a report, an access token, a session
id, a username, or an org id.

Please describe the version (`sfsec version`), the command you ran, and the
impact. Redact the snapshot before you attach anything. `--redact-pii`
replaces usernames, emails, names, and IP addresses.

## Data this tool handles

A snapshot is a copy of org security configuration: users, permissions,
session and password settings, network endpoints, and the org's own Apex,
Visualforce, Aura, and LWC source. It can contain usernames and other
identifiers. Treat snapshot files and reports as confidential.

- Share a snapshot only after `sfsec collect --redact-pii` or
  `sfsec scan --redact-pii`.
- Reports and snapshots are written mode `0600`.
- Do not commit `reports/`, `sfsec-report-*/`, or `*.snapshot.json`. Those
  paths are gitignored.
- Access tokens are read from the Salesforce CLI or from
  `SFSEC_ACCESS_TOKEN` / stdin. They are scrubbed from exceptions and logs.
  There is no flag that puts a token in the command line.
- The client cannot send a write. A request that is not a read fails before
  it is sent.

`sfsec` does not phone home. After `collect` or `scan` finishes, `analyze`
and `diff` do not use the network.
