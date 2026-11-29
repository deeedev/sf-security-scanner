## Summary

<!-- What changed, and why. Link an issue if there is one. -->

## Checks

- [ ] `ruff check .` and `ruff format --check .`
- [ ] `mypy src/sfsec`
- [ ] `pytest -q --cov=sfsec`
- [ ] No tokens, usernames, emails, or org ids in the diff
- [ ] A non-obvious choice is recorded in `docs/DECISIONS.md`
- [ ] A catalogue change regenerated `docs/RULES.md` from `sfsec rules list --format md`

## Security

- [ ] This change does not send a write to Salesforce
- [ ] This change does not print an access token
