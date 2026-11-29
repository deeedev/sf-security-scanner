"""Describe-driven SOQL. Only fields present on describe are selected.

Interpolated SOQL uses describe field names, ``soql_id``, or ``soql_literal``.
Those lines carry ``# nosec B608`` because the values are not raw user text.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

ID_RE = re.compile(r"^[A-Za-z0-9]{10,18}$")
NAMESPACE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,14}$")


@dataclass
class SoqlPlan:
    """A query that is safe to send, or a reason the dataset cannot run."""

    soql: str
    selected: list[str]
    missing_fields: list[str]
    unavailable_reason: str | None


def plan_soql(
    *,
    sobject: str,
    describe: dict[str, Any] | None,
    describe_reason: str | None,
    desired_fields: Sequence[str],
    required_fields: Sequence[str],
    relationship_fields: Sequence[str],
    where: str | None,
    where_fields: Sequence[str],
    order_by: str | None,
    include_permission_fields: bool = False,
    field_check_reason: str | None = None,
) -> SoqlPlan:
    """Intersect desired fields with describe. Missing required fields make the dataset unavailable."""
    if describe is None:
        reason = describe_reason or f"{sobject} is not available"
        return SoqlPlan("", [], [], reason)
    field_names = _field_names(describe)
    rel_names = _relationship_names(describe)
    if field_check_reason:
        return SoqlPlan("", [], [], field_check_reason)
    missing: list[str] = []
    selected: list[str] = []
    required = set(required_fields)
    for field in desired_fields:
        if field in field_names:
            selected.append(field)
        else:
            missing.append(field)
            if field in required:
                return SoqlPlan(
                    "",
                    [],
                    _unique(missing),
                    f"required field {field} is not available on {sobject}",
                )
    for field in relationship_fields:
        root = field.split(".", 1)[0]
        if root in rel_names:
            selected.append(field)
        else:
            missing.append(field)
    if include_permission_fields:
        for name in sorted(field_names):
            if name.startswith("Permissions") and name not in selected:
                selected.append(name)
    for field in where_fields:
        if not _token_available(field, field_names, rel_names):
            return SoqlPlan(
                "",
                selected,
                _unique(missing),
                f"required filter field {field} is not available on {sobject}",
            )
    if not selected:
        return SoqlPlan("", [], _unique(missing), f"no queryable fields on {sobject}")
    soql = f"SELECT {', '.join(selected)} FROM {sobject}"  # nosec B608
    if where:
        soql += f" WHERE {where}"
    order = _order_clause(order_by, field_names, selected)
    if order:
        soql += f" ORDER BY {order}"
    return SoqlPlan(soql, selected, _unique(missing), None)


def project_records(records: list[dict[str, Any]], selected: Sequence[str]) -> list[dict[str, Any]]:
    """Keep declared fields and drop REST attributes, including nested ones."""
    return [project_record(record, selected) for record in records]


def project_record(record: dict[str, Any], selected: Sequence[str]) -> dict[str, Any]:
    """Project one record. Dotted fields keep only the requested sub-field."""
    cleaned = strip_attributes(record)
    projected: dict[str, Any] = {}
    for field in selected:
        if "." in field:
            relation, sub = field.split(".", 1)
            raw = cleaned.get(relation)
            if isinstance(raw, dict) and sub in raw:
                bucket = projected.setdefault(relation, {})
                if isinstance(bucket, dict):
                    bucket[sub] = raw[sub]
        elif field in cleaned:
            projected[field] = cleaned[field]
    return projected


def strip_attributes(value: Any) -> Any:
    """Remove Salesforce REST `attributes` keys recursively."""
    if isinstance(value, list):
        return [strip_attributes(item) for item in value]
    if not isinstance(value, dict):
        return value
    cleaned: dict[str, Any] = {}
    for key, item in value.items():
        if key == "attributes":
            continue
        cleaned[key] = strip_attributes(item)
    return cleaned


def soql_literal(value: str) -> str:
    """Quote a string for SOQL. Backslashes and quotes are escaped."""
    escaped = value.replace("\\", "\\\\").replace("'", "\\'")
    return f"'{escaped}'"


def soql_id(value: str) -> str:
    """Return a quoted id, or raise ValueError when the id is not a simple token."""
    if not ID_RE.fullmatch(value):
        raise ValueError(f"refusing to interpolate id {value!r}")
    return f"'{value}'"


def chunk_ids(ids: Sequence[str], *, prefix: str, budget: int = 12_000) -> list[list[str]]:
    """Split ids so ``prefix + quoted ids`` stays under the URL budget.

    Salesforce rejects query URLs around 16 KB. 12 KB leaves room for the
    host, the API path, and encoding.
    """
    chunks: list[list[str]] = []
    current: list[str] = []
    used = len(prefix)
    for value in ids:
        if not ID_RE.fullmatch(value):
            continue
        token = f"'{value}'"
        extra = len(token) if not current else len(token) + 2
        if current and used + extra > budget:
            chunks.append(current)
            current = [value]
            used = len(prefix) + len(token)
            continue
        current.append(value)
        used += extra
    if current:
        chunks.append(current)
    return chunks


def namespace_clause(field: str, namespace: str | None) -> str:
    """Org-owned filter: null namespace, plus the org namespace when it is a safe token."""
    if namespace and NAMESPACE_RE.fullmatch(namespace):
        return f"({field} = null OR {field} = '{namespace}')"
    return f"{field} = null"


def _field_names(describe: dict[str, Any]) -> set[str]:
    names: set[str] = set()
    fields = describe.get("fields")
    if not isinstance(fields, list):
        return names
    for field in fields:
        if isinstance(field, dict) and isinstance(field.get("name"), str):
            names.add(field["name"])
    return names


def _relationship_names(describe: dict[str, Any]) -> set[str]:
    names: set[str] = set()
    fields = describe.get("fields")
    if not isinstance(fields, list):
        return names
    for field in fields:
        if isinstance(field, dict) and isinstance(field.get("relationshipName"), str):
            names.add(field["relationshipName"])
    return names


def _token_available(token: str, field_names: set[str], rel_names: set[str]) -> bool:
    root = token.split(".", 1)[0]
    return root in field_names or root in rel_names


def _order_clause(order_by: str | None, field_names: set[str], selected: list[str]) -> str | None:
    if order_by:
        kept: list[str] = []
        for piece in order_by.split(","):
            text = piece.strip()
            if not text:
                continue
            root = text.split()[0].split(".", 1)[0]
            if root in field_names:
                kept.append(text)
        if kept:
            return ", ".join(kept)
    if "Id" in selected:
        return "Id"
    return None


def _unique(values: list[str]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for value in values:
        if value not in seen:
            seen.add(value)
            ordered.append(value)
    return sorted(ordered)
