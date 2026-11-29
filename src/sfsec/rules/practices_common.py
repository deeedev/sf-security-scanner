"""Shared constants for the practices module. URLs are pages fetched for the research note."""

from __future__ import annotations

from typing import Any

from sfsec.coerce import as_int
from sfsec.engine.context import RuleContext

MODULE = "practices"

TRIGGERS = "https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/apex_triggers_bestpract.htm"
LIMITS_TIPS = "https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/apex_limits_tips.htm"
GOV = "https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/apex_gov_limits.htm"
ASYNC = "https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/apex_async_overview.htm"
TESTING = "https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/apex_testing_best_practices.htm"
SEEALL = "https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/apex_testing_seealldata_using.htm"
ORDER = "https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/apex_triggers_order_of_execution.htm"
WORKFLOW_EOS = "https://help.salesforce.com/s/articleView?id=001096524&language=en_US&type=1"
WORKFLOW_NEW = "https://help.salesforce.com/s/articleView?id=sf.workflow_rules_new.htm&language=en_US&type=5"
MIGRATE = "https://help.salesforce.com/s/articleView?id=sf.migrate_to_flow.htm&language=en_US"
FLOW_CONSIDER = "https://help.salesforce.com/s/articleView?id=flow_considerations.htm&language=en_US&type=5"
FLOW_TYPE = "https://help.salesforce.com/s/articleView?id=flow_concepts_type&language=en_US"
FLOW_META = "https://developer.salesforce.com/docs/atlas.en-us.api_meta.meta/api_meta/meta_visual_workflow.htm"
FLOW_TOOLING = (
    "https://developer.salesforce.com/docs/atlas.en-us.api_tooling.meta/api_tooling/tooling_api_objects_flow.htm"
)
API_EOL = "https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/api_rest_eol.htm"
RETIREMENT = "https://help.salesforce.com/s/articleView?id=000389618&language=en_US&type=1"
LIMITS_REST = "https://developer.salesforce.com/docs/atlas.en-us.api_rest.meta/api_rest/resources_limits.htm"
APEX_CHARS = "https://help.salesforce.com/s/articleView?id=000382172&language=en_US&type=1"
FIELD_LIMITS = "https://help.salesforce.com/s/articleView?id=005223994&language=en_US&type=1"
OBJECT_LIMITS = (
    "https://help.salesforce.com/s/articleView?id=xcloud.overview_limits_enterprise.htm&language=en_US&type=5"
)
SKEW_OWNER = "https://developer.salesforce.com/docs/atlas.en-us.draes.meta/draes/draes_group_membership_data_skew.htm"
SKEW_PARENT = "https://developer.salesforce.com/docs/atlas.en-us.draes.meta/draes/draes_object_relationships_parent_child_data_skew.htm"
ORG_COVERAGE = "https://developer.salesforce.com/docs/atlas.en-us.api_tooling.meta/api_tooling/tooling_api_objects_apexorgwidecoverage.htm"
CLASS_COVERAGE = (
    "https://developer.salesforce.com/docs/atlas.en-us.api_tooling.meta/api_tooling/"
    "tooling_api_objects_apexcodecoverageaggregate.htm"
)
ASYNC_JOB = "https://developer.salesforce.com/docs/atlas.en-us.object_reference.meta/object_reference/sforce_api_objects_asyncapexjob.htm"
PERMSETS = "https://help.salesforce.com/s/articleView?id=sf.perm_sets_best_practices.htm&language=en_US&type=5"
PROFILES = "https://help.salesforce.com/s/articleView?id=platform.admin_userprofiles.htm&language=en_US&type=5"
DUPLICATES = "https://help.salesforce.com/s/articleView?id=sf.duplicate_rules_overview.htm&language=en_US&type=5"
DOMAIN = "https://developer.salesforce.com/docs/atlas.en-us.object_reference.meta/object_reference/sforce_api_objects_domain.htm"
PMD = "https://developer.salesforce.com/docs/platform/salesforce-code-analyzer/guide/engine-pmd.html"
CODE_ANALYZER = (
    "https://developer.salesforce.com/blogs/2025/07/elevate-your-teams-code-quality-with-salesforce-code-analyzer-v5"
)
SFGE = "https://developer.salesforce.com/docs/platform/salesforce-code-analyzer/guide/rules-sfge.html"
FLOW_SCANNER = "https://developer.salesforce.com/docs/platform/salesforce-code-analyzer/guide/rules-flow.html"

# Only editions whose caps were on a fetched page. Developer object cap was not.
OBJECT_CAPS = {"enterprise": 200, "unlimited": 2000}
FIELD_CAPS = {
    "personal": 5,
    "contact manager": 25,
    "group": 100,
    "essentials": 100,
    "professional": 100,
    "enterprise": 500,
    "developer": 500,
    "unlimited": 800,
    "performance": 800,
}
ORG_APEX_CHARS = 6_000_000
CLASS_CHARS = 1_000_000
SKEW_THRESHOLD = 10_000


def number(value: object) -> float | None:
    """Parse an API version or a percent. Booleans are not numbers."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


def edition_name(ctx: RuleContext) -> str:
    """OrganizationType, lowercased. Empty when the organization dataset has no row."""
    rows = ctx.records("organization")
    if not rows:
        return ""
    value = rows[0].get("OrganizationType")
    return value.strip().lower() if isinstance(value, str) else ""


def object_cap(edition: str) -> int | None:
    """Custom-object cap for an edition we could verify. Other editions are unknown."""
    if "unlimited" in edition:
        return OBJECT_CAPS["unlimited"]
    if "enterprise" in edition:
        return OBJECT_CAPS["enterprise"]
    return None


def field_cap(edition: str) -> int | None:
    """Custom fields per object. The first matching edition word wins."""
    for name, cap in FIELD_CAPS.items():
        if name in edition:
            return cap
    return None


def limit_map(ctx: RuleContext) -> dict[str, tuple[int, int]]:
    """Name to (Max, Remaining) for blocks that have both integers."""
    found: dict[str, tuple[int, int]] = {}
    for row in ctx.records("org_limits"):
        name = row.get("Name")
        maximum = as_int(row.get("Max"))
        remaining = as_int(row.get("Remaining"))
        if isinstance(name, str) and maximum is not None and remaining is not None:
            found[name] = (maximum, remaining)
    return found


def usage_percent(maximum: int, remaining: int) -> float | None:
    """(Max - Remaining) / Max as a percent. Max of 0 is not a usage figure."""
    if maximum <= 0:
        return None
    return (maximum - remaining) * 100 / maximum


def cost_record(records: list[dict[str, Any]]) -> dict[str, Any]:
    """The collector's cost row, or an empty dict when this snapshot has none."""
    for row in records:
        if row.get("kind") == "cost":
            return {key: value for key, value in row.items() if key != "kind"}
    return {}


def data_rows(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Drop collector bookkeeping rows."""
    return [row for row in records if row.get("kind") not in {"cost", "result_unavailable"}]
