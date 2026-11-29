# Contributing

`sfsec` is a read-only scanner. A change that sends a write to Salesforce, or
that prints an access token, does not belong in the tree.

## Setup

```bash
python3.12 -m venv .venv
.venv/bin/pip install -e '.[dev]'
```

Run tools from `.venv/bin/`. Tests must not call the network and must not use
a real org. Do not put tokens, usernames, email addresses, org ids, snapshots,
or HTML reports in committed files or fixtures.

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

## Pull requests

Open a pull request against `main`. Keep the change focused. Describe what
changed and how you tested it. The pull request template lists the checks
that matter.

`main` is meant to accept changes only through a pull request with one
approving review, and force-pushes to `main` are meant to be blocked. That
ruleset was not applied. The token available to this change returned HTTP 403
`Resource not accessible by integration` for both of these calls:

- `PUT /repos/deeedev/sf-security-scanner/branches/main/protection`
- `POST /repos/deeedev/sf-security-scanner/rulesets`

Apply this ruleset in the repository settings (Rules → Rulesets → New branch
ruleset), or send the same body with a token that can administer the
repository:

```json
{
  "name": "Protect main",
  "target": "branch",
  "enforcement": "active",
  "conditions": {
    "ref_name": {
      "include": ["refs/heads/main"],
      "exclude": []
    }
  },
  "rules": [
    {
      "type": "pull_request",
      "parameters": {
        "required_approving_review_count": 1,
        "dismiss_stale_reviews_on_push": false,
        "require_code_owner_review": false,
        "require_last_push_approval": false,
        "required_review_thread_resolution": false
      }
    },
    {
      "type": "non_fast_forward"
    }
  ]
}
```

`pull_request` requires a pull request and one approving review.
`non_fast_forward` blocks force-pushes. There is no bypass list, so the rule
applies to administrators. The equivalent classic branch protection is
`required_pull_request_reviews.required_approving_review_count` of 1,
`allow_force_pushes` false, and `enforce_admins` true. That call was not
applied either.

## Changes

Keep commits focused. Record a non-obvious choice in `docs/DECISIONS.md`.
A behaviour change that the audit tracked should update the status row in
`docs/AUDIT.md`. Do not weaken or delete a test to make a change pass. Add a
test that would have failed before the fix.

`docs/RULES.md` is the output of `sfsec rules list --format md`. Regenerate
it when a rule changes. Do not edit it by hand.

Report a vulnerability in the tool through GitHub private security advisories,
as [SECURITY.md](SECURITY.md) describes. Do not open a public issue that
contains a snapshot, a report, a token, a session id, a username, or an org id.

## Releases

Pushing a tag `vX.Y.Z` that matches `__version__` in `src/sfsec/version.py`
runs `.github/workflows/publish.yml`. That workflow builds the wheel the same
way CI does (`python -m build --wheel`) and uploads it to PyPI. It does not
run on a branch push.

Authentication is trusted publishing when `PYPI_API_TOKEN` is unset, and that
token when the secret is set. For trusted publishing, add a pending publisher
on the PyPI project `sfsec`:

- Owner: `deeedev`
- Repository: `sf-security-scanner`
- Workflow name: `publish.yml`
- Environment name: leave blank

The job grants `id-token: write` so the trusted publisher can mint a token.
Do not create a release tag from a pull request, and do not publish while the
repository is still private unless that is intentional.
