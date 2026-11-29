# Contributing

`sfsec` is a read-only scanner. A change that sends a write to Salesforce, or
that prints an access token, does not belong in the tree.

## Setup

```bash
python3.12 -m venv .venv
.venv/bin/pip install -e '.[dev]'
```

Run tools from `.venv/bin/`. Tests must not call the network and must not use
a real org. Do not put tokens, usernames, email addresses, or org ids in
committed files or fixtures.

## Checks

```bash
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/mypy src/sfsec
.venv/bin/pytest -q --cov=sfsec
.venv/bin/pip-audit --skip-editable
.venv/bin/bandit -r src -ll
```

`mypy` is strict. Ruff includes the security, path, and exception rules
configured in `pyproject.toml`. Coverage fails under 90%.

Optional, once [pre-commit](https://pre-commit.com/) is installed:

```bash
pre-commit install
pre-commit run --all-files
```

The hook file runs Ruff and mypy on `src/sfsec`.

## Changes

Keep commits focused. Record a non-obvious choice in `docs/DECISIONS.md`.
A behaviour change that the audit tracked should update the status row in
`docs/AUDIT.md`. Do not weaken or delete a test to make a change pass. Add a
test that would have failed before the fix.
