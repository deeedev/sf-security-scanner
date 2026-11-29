# Changelog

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
