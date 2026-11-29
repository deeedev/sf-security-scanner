"""Walk a Flow metadata record. The collector stores the projection, not the raw graph."""

from __future__ import annotations

from typing import Any

_DML = ("recordCreates", "recordUpdates", "recordDeletes", "recordLookups")
_FAULT = (*_DML, "actionCalls", "apexPluginCalls")
_NODE_KEYS = (*_FAULT, "assignments", "decisions", "loops", "subflows", "screens", "waits")
_CONNECTORS = ("connector", "defaultConnector", "nextValueConnector", "faultConnector")

RECORD_TRIGGERS = frozenset({"RecordBeforeSave", "RecordAfterSave", "RecordBeforeDelete"})


def as_list(value: object) -> list[dict[str, Any]]:
    """SOAP returns one child as a dict and several as a list."""
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    return []


def elements_in_loops(flow: dict[str, Any]) -> list[dict[str, str]]:
    """Create, update, delete, or lookup elements reached from a loop's iteration path.

    A subflow on that path is not a hit. The called flow is judged from its own metadata,
    because this graph does not contain the subflow's elements.
    """
    nodes = _nodes(flow)
    hits: list[dict[str, str]] = []
    seen_pairs: set[tuple[str, str]] = set()
    for name, (kind, item) in nodes.items():
        if kind != "loops":
            continue
        start = _target(item.get("nextValueConnector"))
        if start is None:
            continue
        for element, element_kind in _reachable(nodes, start, stop=name):
            if element_kind not in _DML:
                continue
            pair = (name, element)
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            hits.append({"loop": name, "element": element, "kind": element_kind})
    return hits


def missing_faults(flow: dict[str, Any]) -> list[dict[str, str]]:
    """DML and action elements with no fault connector. Before-save flows are not judged."""
    if _trigger_type(flow) == "RecordBeforeSave":
        return []
    hits: list[dict[str, str]] = []
    for key in _FAULT:
        for item in as_list(flow.get(key)):
            name = item.get("name")
            if not isinstance(name, str) or not name:
                continue
            if _target(item.get("faultConnector")) is None:
                hits.append({"element": name, "kind": key})
    return hits


def summarize_flow(record: dict[str, Any]) -> dict[str, Any]:
    """Fields the flow rules read. Raw connectors are not stored."""
    start = _start(record)
    return {
        "fullName": _text(record.get("fullName")),
        "label": _text(record.get("label")),
        "processType": _text(record.get("processType")),
        "status": _text(record.get("status")),
        "apiVersion": record.get("apiVersion"),
        "triggerOrder": record.get("triggerOrder")
        if record.get("triggerOrder") is not None
        else start.get("triggerOrder"),
        "triggerType": _text(start.get("triggerType")),
        "object": _text(start.get("object")),
        "loops_with_dml": elements_in_loops(record),
        "missing_faults": missing_faults(record),
    }


def _nodes(flow: dict[str, Any]) -> dict[str, tuple[str, dict[str, Any]]]:
    nodes: dict[str, tuple[str, dict[str, Any]]] = {}
    for key in _NODE_KEYS:
        for item in as_list(flow.get(key)):
            name = item.get("name")
            if isinstance(name, str) and name and name not in nodes:
                nodes[name] = (key, item)
    return nodes


def _reachable(
    nodes: dict[str, tuple[str, dict[str, Any]]],
    start: str,
    *,
    stop: str,
) -> list[tuple[str, str]]:
    """Elements reached from start before returning to the loop named stop."""
    found: list[tuple[str, str]] = []
    seen = {stop}
    stack = [start]
    while stack:
        current = stack.pop()
        if current in seen:
            continue
        seen.add(current)
        node = nodes.get(current)
        if node is None:
            continue
        kind, item = node
        found.append((current, kind))
        for target in _targets(item):
            stack.append(target)
    return found


def _targets(item: dict[str, Any]) -> list[str]:
    found: list[str] = []
    for key in _CONNECTORS:
        target = _target(item.get(key))
        if target is not None:
            found.append(target)
    for rule in as_list(item.get("rules")):
        target = _target(rule.get("connector"))
        if target is not None:
            found.append(target)
    return found


def _target(value: object) -> str | None:
    if isinstance(value, list):
        value = value[0] if value else None
    if not isinstance(value, dict):
        return None
    target = value.get("targetReference")
    if isinstance(target, str) and target:
        return target
    return None


def _start(record: dict[str, Any]) -> dict[str, Any]:
    value = record.get("start")
    if isinstance(value, list):
        value = value[0] if value else None
    if isinstance(value, dict):
        return value
    return {}


def _trigger_type(flow: dict[str, Any]) -> str | None:
    return _text(_start(flow).get("triggerType"))


def _text(value: object) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None
