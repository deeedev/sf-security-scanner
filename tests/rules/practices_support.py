"""Snapshot overlays for practices rule tests. Analysis stays offline."""

from __future__ import annotations

from functools import lru_cache

from sfsec.engine.models import RuleResult, Status
from sfsec.engine.registry import get_rule
from sfsec.engine.runner import analyze
from sfsec.rules import load_rules
from sfsec.snapshot import Snapshot
from tests.org_factory import build_snapshot
from tests.rules.harness import GENERATED, WHEN, hide_dataset

EDGE = "01pEDGE00000001"
TRIGGER = "01qEDGE0000001"


@lru_cache(maxsize=4)
def base(kind: str) -> Snapshot:
    """Cached fixture. Callers copy before they change records."""
    return build_snapshot(kind)


def overlay(kind: str = "hardened_org", **datasets: list[dict[str, object]]) -> Snapshot:
    """Replace named datasets on a copy. Status stays ok."""
    snapshot = base(kind).model_copy(deep=True)
    for name, records in datasets.items():
        current = snapshot.datasets[name]
        snapshot.datasets[name] = current.model_copy(
            update={"status": "ok", "reason": None, "records": records, "truncated": False}
        )
    return snapshot


def set_edition(snapshot: Snapshot, edition: str) -> Snapshot:
    """Set OrganizationType on a copy."""
    clone = snapshot.model_copy(deep=True)
    clone.datasets["organization"].records[0]["OrganizationType"] = edition
    return clone


def evaluate(rule_id: str, snapshot: Snapshot) -> RuleResult:
    """Run one practices rule."""
    load_rules()
    report = analyze(snapshot, now=WHEN, generated_at=GENERATED, modules=["practices"], only=[rule_id])
    found = [item for item in report.results if item.rule_id == rule_id]
    assert len(found) == 1, rule_id
    return found[0]


def signature(result: RuleResult) -> list[tuple[str, tuple[str, ...]]]:
    """Severity and sorted affected ids, ordered for a stable comparison."""
    return sorted(
        (finding.severity.value, tuple(sorted(item.id for item in finding.affected))) for finding in result.findings
    )


def assert_fail(rule_id: str, snapshot: Snapshot, expected: list[tuple[str, tuple[str, ...]]]) -> None:
    """FAIL with these severities and affected ids."""
    result = evaluate(rule_id, snapshot)
    assert result.status == Status.FAIL, (rule_id, result.status, result.reason)
    assert signature(result) == sorted((severity, tuple(sorted(ids))) for severity, ids in expected)


def assert_pass(rule_id: str, snapshot: Snapshot) -> None:
    """PASS and no findings."""
    result = evaluate(rule_id, snapshot)
    assert result.status == Status.PASS, (rule_id, result.status, result.reason)
    assert not result.findings


def assert_skipped(rule_id: str, snapshot: Snapshot, reason: str) -> None:
    """NOT_EVALUATED with the exact reason."""
    result = evaluate(rule_id, snapshot)
    assert result.status == Status.NOT_EVALUATED, (rule_id, result.status, result.reason)
    assert result.reason == reason


def assert_each_dataset_unavailable(rule_id: str) -> None:
    """Hiding any required dataset is not evaluated, and the reason names that dataset."""
    load_rules()
    rule = get_rule(rule_id)
    assert rule is not None
    snapshot = base("insecure_org")
    for name in rule.requires:
        hidden = hide_dataset(snapshot, name, "hidden for test")
        assert_skipped(rule_id, hidden, f"not evaluated; missing dataset {name}: hidden for test")


def cls(body: str = "public class Edge {}", **fields: object) -> dict[str, object]:
    """One Apex class. Extra fields overwrite the defaults."""
    record: dict[str, object] = {
        "Id": EDGE,
        "Name": "Edge",
        "Body": body,
        "ApiVersion": "62.0",
        "Status": "Active",
        "LengthWithoutComments": len(body),
    }
    record.update(fields)
    return record


def trig(body: str, record_id: str = TRIGGER, **fields: object) -> dict[str, object]:
    """One Apex trigger."""
    record: dict[str, object] = {
        "Id": record_id,
        "Name": "EdgeTrigger",
        "Body": body,
        "TableEnumOrId": "Account",
        "ApiVersion": "62.0",
        "Status": "Active",
    }
    record.update(fields)
    return record


def code_snapshot(
    classes: list[dict[str, object]],
    triggers: list[dict[str, object]] | None = None,
) -> Snapshot:
    """Classes and triggers, with triggers empty unless the caller passes them."""
    return overlay("hardened_org", apex_classes=classes, apex_triggers=[] if triggers is None else triggers)


def limit_row(name: str, *, remaining: int, maximum: int = 10_000) -> dict[str, object]:
    """One limits block. Remaining is chosen so the percent is exact."""
    return {"Name": name, "Max": maximum, "Remaining": remaining}


def custom_fields(obj: str, count: int, *, documented: int = 0) -> list[dict[str, object]]:
    """Custom fields on one object. The first `documented` rows have a description."""
    rows: list[dict[str, object]] = []
    for index in range(count):
        rows.append(
            {
                "QualifiedApiName": f"Field_{index:04d}__c",
                "Description": "documented" if index < documented else None,
                "InlineHelpText": None,
                "EntityDefinition": {"QualifiedApiName": obj},
            }
        )
    return rows


def custom_objects(count: int) -> list[dict[str, object]]:
    """Custom object rows for the sharing-model dataset."""
    return [{"QualifiedApiName": f"Obj_{index:04d}__c"} for index in range(count)]


def roles(depth: int) -> list[dict[str, object]]:
    """A single parent chain. Depth is the number of roles."""
    rows: list[dict[str, object]] = []
    for index in range(depth):
        record_id = f"00E{index:012d}"
        parent = None if index == 0 else f"00E{index - 1:012d}"
        rows.append({"Id": record_id, "Name": f"Role {index}", "ParentRoleId": parent})
    return rows
