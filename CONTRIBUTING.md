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

## Issues

Open a GitHub issue for a bug, a rule idea, or a docs correction. Include the
version from `sfsec version`, the command you ran, and what you expected.
Redact the snapshot first. `--redact-pii` replaces usernames, emails, names,
and IP addresses.

A vulnerability in the tool goes through GitHub private security advisories,
as [SECURITY.md](SECURITY.md) describes. Do not open a public issue that
contains a snapshot, a report, an access token, a session id, a username, or
an org id.

## Pull requests

Branch from `main`. One change per pull request. The pull request template
asks for the summary and the checks below.

`main` is meant to take a change only through a pull request that has at
least one approving review. Force-push to `main` is meant to be blocked.
That ruleset is not active yet. The API calls on 29 November 2026
(Asia/Singapore) did not apply it, and the repository was left private.
The exact setting is under [Branch protection](#branch-protection).

Keep commits focused. Record a non-obvious choice in `docs/DECISIONS.md`.
A behaviour change that the audit tracked should update the status row in
`docs/AUDIT.md`. Do not weaken or delete a test to make a change pass. Add a
test that would have failed before the fix.

`docs/RULES.md` is generated. After a catalogue change, regenerate it and
commit the result:

```bash
.venv/bin/sfsec rules list --format md > docs/RULES.md
```

Do not hand-edit that file.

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

CI (`.github/workflows/ci.yml`) runs Ruff, mypy, and pytest on Python 3.10
through 3.14, then pip-audit and bandit, then builds the wheel. The
`upload-sarif` job runs only when the event is a push and
`github.ref` is `refs/heads/main`.

## Release

A version tag publishes the wheel that the package job already builds. It
does not publish on a branch push.

1. Set `__version__` in `src/sfsec/version.py` and add the entry in
   `CHANGELOG.md`.
2. Merge that change to `main` through a pull request.
3. Tag the merge commit `vX.Y.Z`, matching the version string, and push the
   tag: `git tag vX.Y.Z && git push origin vX.Y.Z`.

`.github/workflows/publish.yml` checks the tag against `sfsec version`,
builds the wheel with `python -m build --wheel`, smokes the installed
command, and uploads `dist/*.whl`.

PyPI authentication is a trusted publisher when the `PYPI_API_TOKEN`
repository secret is unset. The publish action treats an empty password as
OpenID Connect. When that secret is set, the action uses it and does not
use the trusted publisher. This repository does not contain a token.

Trusted publisher, on the PyPI project `sfsec`:

| Field | Value |
| --- | --- |
| Owner | `deeedev` |
| Repository | `sf-security-scanner` |
| Workflow | `publish.yml` |
| Environment | `pypi` |

The name `sfsec` was not registered on PyPI when this workflow was added.
Register the project, or adopt it, before the first tag.

## Branch protection

Apply this ruleset to `main` once the account can use rulesets. A public
repository on the free plan can. A private repository needs GitHub Pro.
Do not mark the repository public just to flip this switch.

`POST /repos/deeedev/sf-security-scanner/rulesets`:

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
  "bypass_actors": [],
  "rules": [
    {"type": "deletion"},
    {"type": "non_fast_forward"},
    {
      "type": "pull_request",
      "parameters": {
        "required_approving_review_count": 1,
        "dismiss_stale_reviews_on_push": false,
        "require_code_owner_review": false,
        "require_last_push_approval": false,
        "required_review_thread_resolution": false
      }
    }
  ]
}
```

`non_fast_forward` blocks force-push. `deletion` blocks deleting `main`.
The pull-request rule requires one approving review. There is no bypass
actor, so admins are included. `.github/CODEOWNERS` requests `@deeedev` on
every pull request. The ruleset does not require that approval to come from
the code owner, so a collaborator with write access can approve.

The same intent as classic branch protection, if a ruleset is still
unavailable:

`PUT /repos/deeedev/sf-security-scanner/branches/main/protection`

- `required_pull_request_reviews.required_approving_review_count`: 1
- `required_pull_request_reviews.require_code_owner_reviews`: false
- `enforce_admins`: true
- `allow_force_pushes`: false
- `allow_deletions`: false
- `restrictions`: null

Not applied. On 29 November 2026 (Asia/Singapore):

- `GET /repos/deeedev/sf-security-scanner/rulesets` returned 403:
  `Upgrade to GitHub Pro or make this repository public to enable this feature.`
- `POST` of the ruleset above, and `PUT` of branch protection, returned 403:
  `Resource not accessible by integration.`
- `GET /repos/deeedev/sf-security-scanner/branches/main/protection` returned
  the same integration 403.

The calls used the GitHub App token available in this environment. The
repository stayed private.
