"""Rule registry. Duplicate ids fail at import time."""

from __future__ import annotations

from typing import Any

_RULES: dict[str, Any] = {}


def register_rule(rule: Any) -> None:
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
    _RULES[rule.id] = rule


def all_rules() -> list[Any]:
    """Rules sorted by id so report order does not depend on import order."""
    return [_RULES[key] for key in sorted(_RULES)]


def get_rule(rule_id: str) -> Any | None:
    return _RULES.get(rule_id)


def rule_ids() -> list[str]:
    return sorted(_RULES)
