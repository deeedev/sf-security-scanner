"""Rule registry. Duplicate ids fail at import time."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from sfsec.engine.rule import Rule

_RULES: dict[str, Rule] = {}


def register_rule(rule: Rule) -> None:
    """Store a rule. A second registration of the same id is a programming error."""
    existing = _RULES.get(rule.id)
    if existing is not None:
        raise RuntimeError(f"duplicate rule id {rule.id}")
    if not rule.references:
        raise RuntimeError(f"{rule.id} needs at least one reference URL")
    for field_name in ("description", "risk", "remediation", "title", "category"):
        if not getattr(rule, field_name, ""):
            raise RuntimeError(f"{rule.id} is missing {field_name}")
    for reference in rule.references:
        if not str(reference).startswith("https://"):
            raise RuntimeError(f"{rule.id} reference is not an https URL: {reference}")
    if rule.module not in {"security", "practices"}:
        raise RuntimeError(f"{rule.id} module must be security or practices")
    _RULES[rule.id] = rule


def all_rules() -> list[Rule]:
    """Rules sorted by id so report order does not depend on import order."""
    return [_RULES[key] for key in sorted(_RULES)]


def get_rule(rule_id: str) -> Rule | None:
    """Return one registered rule, or None when the id is unknown."""
    return _RULES.get(rule_id)


def rule_ids() -> list[str]:
    """Registered rule ids in sorted order."""
    return sorted(_RULES)
