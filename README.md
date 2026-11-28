# sfsec

`sfsec` is a read-only command line scanner for Salesforce org security configuration.
It collects a snapshot, then analyses that snapshot offline. Rules never call the network.
The HTTP client refuses every write: only `GET`, plus SOAP metadata `listMetadata`,
`readMetadata`, and `describeMetadata`, can leave the process.

## Install

```bash
python3.12 -m venv .venv
.venv/bin/pip install -e '.[dev]'
```

Authentication uses the Salesforce CLI (`sf org display`) or an access token supplied
outside shell history:

```bash
sfsec collect --target-org my-org --out snapshot.json
sfsec analyze snapshot.json --fail-on high
sfsec doctor --target-org my-org
sfsec rules list
```

Token auth (no `--access-token` flag):

```bash
export SFSEC_ACCESS_TOKEN="..."
sfsec collect --instance-url https://example.my.salesforce.com --out snapshot.json
```

Or `sfsec collect --instance-url URL --access-token-stdin` and pipe the token on stdin.

## This tree

Phase 1 ships collection, the rule engine, console and JSON reports, and the seed rules
HC-001, PRIV-001, USER-001, NET-003, SESS-006, GUEST-002, CODE-001, CODE-004, INTEG-006,
and DATA-001. HTML, SARIF, CSV, and Markdown reports are later phases.

Snapshots and reports are written with mode `0600`. Pass `--redact-pii` before sharing a
snapshot. Access tokens are scrubbed from exceptions and logs.

See `docs/PLAN.md` for the full specification and `sfsec.example.yaml` for configuration.
