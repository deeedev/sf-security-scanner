"""Datasets whose SOQL is not a single static query.

Interpolated SOQL uses describe field names, ``soql_id``, or ``soql_literal``.
Those lines carry ``# nosec B608`` because the values are not raw user text.
"""

from __future__ import annotations

from typing import Any

from sfsec.client.http import SalesforceClient
from sfsec.coerce import as_true
from sfsec.collect.datasets.base import from_api_error, make_dataset, unavailable
from sfsec.collect.soql import (
    ID_RE,
    chunk_ids,
    plan_soql,
    project_records,
    soql_id,
    soql_literal,
)
from sfsec.errors import DailyApiLimitExceeded, SalesforceApiError
from sfsec.snapshot import DatasetSnapshot

_USER_FIELDS = (
    "Id",
    "Username",
    "Name",
    "Email",
    "IsActive",
    "UserType",
    "ProfileId",
)
_USER_RELATIONSHIPS = ("Profile.Name", "Profile.UserType")
_MFA_PAGE = 200


class ScanningUserDataset:
    """The user running the scan, plus Modify All Data / View Setup / Manage MFA flags."""

    name = "scanning_user"
    source = "rest"
    sobject = "User"
    metadata_type = None
    requires_permission = "API Enabled"
    depends_on: tuple[str, ...] = ()

    def collect(self, client: SalesforceClient, ctx: Any) -> DatasetSnapshot:
        """Read this dataset. A failure is stored on the snapshot and is not raised."""
        if not ctx.user_id and not ctx.username:
            return unavailable("rest", "scanning user id and username are unknown")
        describe, reason = client.describe_with_reason("User")
        plan = plan_soql(
            sobject="User",
            describe=describe,
            describe_reason=reason,
            desired_fields=_USER_FIELDS,
            required_fields=("Id",),
            relationship_fields=_USER_RELATIONSHIPS,
            where=None,
            where_fields=(),
            order_by=None,
        )
        if plan.unavailable_reason:
            return unavailable("rest", plan.unavailable_reason)
        try:
            where = _user_filter(ctx.user_id, ctx.username)
        except ValueError as exc:
            return unavailable("rest", str(exc))
        soql = f"SELECT {', '.join(plan.selected)} FROM User WHERE {where}"  # nosec B608
        try:
            rows = client.query(soql, cap=2)
        except SalesforceApiError as exc:
            return from_api_error("rest", exc, query=soql)
        records = project_records(rows, plan.selected)
        if not records:
            return unavailable("rest", "scanning user was not returned by User", query=soql)
        user = records[0]
        flags, perm_ids, missing = _capability_flags(client, user)
        user.update(flags)
        user["permission_set_ids"] = perm_ids
        return make_dataset(
            status="ok",
            source="rest",
            records=[user],
            query=soql,
            missing_fields=sorted(set(plan.missing_fields + missing)),
        )


class FieldPermissionsGuestDataset:
    """Field permissions for guest permission sets. Runs after permission_sets."""

    name = "field_permissions_guest"
    source = "rest"
    sobject = "FieldPermissions"
    metadata_type = None
    requires_permission = "View Setup and Configuration"
    depends_on = ("permission_sets",)

    def collect(self, client: SalesforceClient, ctx: Any) -> DatasetSnapshot:
        """Read this dataset. A failure is stored on the snapshot and is not raised."""
        guest_ids = _guest_permission_set_ids(ctx)
        describe, reason = client.describe_with_reason("FieldPermissions")
        plan = plan_soql(
            sobject="FieldPermissions",
            describe=describe,
            describe_reason=reason,
            desired_fields=("ParentId", "SobjectType", "Field", "PermissionsRead", "PermissionsEdit"),
            required_fields=("ParentId", "Field"),
            relationship_fields=(),
            where=None,
            where_fields=(),
            order_by=None,
        )
        if plan.unavailable_reason:
            return unavailable("rest", plan.unavailable_reason)
        if not guest_ids:
            return make_dataset(
                status="ok",
                source="rest",
                records=[],
                query=None,
                missing_fields=plan.missing_fields,
            )
        records: list[dict[str, Any]] = []
        queries: list[str] = []
        truncated = False
        fields = ", ".join(plan.selected)
        prefix = f"SELECT {fields} FROM FieldPermissions WHERE ParentId IN ("  # nosec B608
        for chunk in chunk_ids(guest_ids, prefix=prefix):
            quoted = ", ".join(soql_id(value) for value in chunk)
            soql = f"{prefix}{quoted}) ORDER BY Id"
            queries.append(soql)
            remaining = ctx.max_records - len(records)
            try:
                result = client.execute_query(soql, cap=remaining)
            except SalesforceApiError as exc:
                return from_api_error("rest", exc, query=soql)
            records.extend(project_records(result.records, plan.selected))
            if result.truncated or len(records) >= ctx.max_records:
                truncated = True
                records = records[: ctx.max_records]
                break
        query = queries[0] if len(queries) == 1 else f"{len(queries)} FieldPermissions ParentId IN queries"
        return make_dataset(
            status="ok",
            source="rest",
            records=records,
            query=query,
            missing_fields=plan.missing_fields,
            truncated=truncated,
        )


class MfaMethodsDataset:
    """TwoFactorMethodsInfo, paged with LIMIT/OFFSET. Falls back to UserId chunks."""

    name = "mfa_methods"
    source = "rest"
    sobject = "TwoFactorMethodsInfo"
    metadata_type = None
    requires_permission = "Manage Multi-Factor Authentication in API"
    depends_on = ("users",)

    def collect(self, client: SalesforceClient, ctx: Any) -> DatasetSnapshot:
        """Read this dataset. A failure is stored on the snapshot and is not raised."""
        describe, reason = client.describe_with_reason("TwoFactorMethodsInfo")
        desired = (
            "UserId",
            "HasTotp",
            "HasSecurityKey",
            "HasU2F",
            "HasSalesforceAuthenticator",
            "HasVerifiedMobileNumber",
            "HasUserVerifiedMobileNumber",
            "HasBuiltInAuthenticator",
        )
        plan = plan_soql(
            sobject="TwoFactorMethodsInfo",
            describe=describe,
            describe_reason=reason,
            desired_fields=desired,
            required_fields=("UserId",),
            relationship_fields=(),
            where=None,
            where_fields=(),
            order_by="UserId",
        )
        if plan.unavailable_reason:
            return unavailable("rest", plan.unavailable_reason)
        try:
            total = client.query_count("SELECT COUNT() FROM TwoFactorMethodsInfo")
        except SalesforceApiError as exc:
            return from_api_error("rest", exc, query="SELECT COUNT() FROM TwoFactorMethodsInfo")
        if total > 2000:
            # OFFSET is rejected above 2000. UserId IN chunks cover the rest of the org.
            collected = self._by_user_id(
                client,
                ctx,
                plan,
                SalesforceApiError(400, "NUMBER_OUTSIDE_VALID_RANGE", "OFFSET"),
            )
            if collected.status == "ok" and total > len(collected.records):
                collected.truncated = True
            return collected
        records: list[dict[str, Any]] = []
        offset = 0
        truncated = total > ctx.max_records
        while len(records) < ctx.max_records and offset < max(total, 0):
            soql = f"{plan.soql} LIMIT {_MFA_PAGE} OFFSET {offset}"
            try:
                batch = client.query(soql)
            except SalesforceApiError as exc:
                if _offset_rejected(exc):
                    fallback = self._by_user_id(client, ctx, plan, exc)
                    if records and fallback.status == "ok":
                        seen = {row.get("UserId") for row in records}
                        records.extend(row for row in fallback.records if row.get("UserId") not in seen)
                        truncated = True
                        break
                    return fallback
                return from_api_error("rest", exc, query=soql)
            if not batch:
                break
            records.extend(project_records(batch, plan.selected))
            if len(batch) < _MFA_PAGE:
                break
            offset += _MFA_PAGE
        return make_dataset(
            status="ok",
            source="rest",
            records=records[: ctx.max_records],
            query=plan.soql,
            missing_fields=plan.missing_fields,
            truncated=truncated or len(records) > ctx.max_records,
        )

    def _by_user_id(
        self,
        client: SalesforceClient,
        ctx: Any,
        plan: Any,
        original: SalesforceApiError,
    ) -> DatasetSnapshot:
        users = ctx.results.get("users")
        if users is None or users.status != "ok":
            return from_api_error("rest", original, query=plan.soql)
        user_ids = [
            row.get("Id") for row in users.records if isinstance(row.get("Id"), str) and ID_RE.fullmatch(row["Id"])
        ]
        records: list[dict[str, Any]] = []
        fields = ", ".join(plan.selected)
        prefix = f"SELECT {fields} FROM TwoFactorMethodsInfo WHERE UserId IN ("  # nosec B608
        for chunk in chunk_ids([value for value in user_ids if isinstance(value, str)], prefix=prefix):
            quoted = ", ".join(soql_id(value) for value in chunk)
            soql = f"{prefix}{quoted})"
            try:
                batch = client.query(soql, cap=ctx.max_records - len(records))
            except SalesforceApiError as exc:
                return from_api_error("rest", exc, query=soql)
            records.extend(project_records(batch, plan.selected))
            if len(records) >= ctx.max_records:
                break
        return make_dataset(
            status="ok",
            source="rest",
            records=records[: ctx.max_records],
            query="TwoFactorMethodsInfo WHERE UserId IN (...)",
            missing_fields=plan.missing_fields,
            truncated=len(records) > ctx.max_records,
        )


class SharingModelsDataset:
    """EntityDefinition via QualifiedApiName keyset pages.

    EntityDefinition does not paginate reliably with nextRecordsUrl. Each page is
    `QualifiedApiName > last ORDER BY QualifiedApiName LIMIT 200`. If that filter is
    rejected, one unfiltered query is used instead.
    """

    name = "sharing_models"
    source = "tooling"
    sobject = "EntityDefinition"
    metadata_type = None
    requires_permission = "View Setup and Configuration"
    depends_on: tuple[str, ...] = ()

    def collect(self, client: SalesforceClient, ctx: Any) -> DatasetSnapshot:
        """Read this dataset. A failure is stored on the snapshot and is not raised."""
        describe, reason = client.describe_with_reason("EntityDefinition", tooling=True)
        desired = (
            "QualifiedApiName",
            "InternalSharingModel",
            "ExternalSharingModel",
            "IsCustomizable",
        )
        plan = plan_soql(
            sobject="EntityDefinition",
            describe=describe,
            describe_reason=reason,
            desired_fields=desired,
            required_fields=("QualifiedApiName",),
            relationship_fields=(),
            where="IsCustomizable = true AND IsCustomSetting = false",
            where_fields=("IsCustomizable", "IsCustomSetting"),
            order_by="QualifiedApiName",
        )
        if plan.unavailable_reason:
            return unavailable("tooling", plan.unavailable_reason)
        logical = plan.soql
        records: list[dict[str, Any]] = []
        seen: set[str] = set()
        last: str | None = None
        truncated = False
        while len(records) < ctx.max_records:
            where = "IsCustomizable = true AND IsCustomSetting = false"
            if last is not None:
                where += f" AND QualifiedApiName > {soql_literal(last)}"
            fields = ", ".join(plan.selected)
            soql = (
                f"SELECT {fields} FROM EntityDefinition WHERE {where} "  # nosec B608
                "ORDER BY QualifiedApiName LIMIT 200"
            )
            try:
                batch = client.tooling_query(soql)
            except SalesforceApiError as exc:
                if not records and last is None:
                    return self._single_query(client, ctx, plan, logical, exc)
                if records:
                    truncated = True
                    break
                return from_api_error("tooling", exc, query=logical)
            if not batch:
                break
            page_last = last
            for row in project_records(batch, plan.selected):
                name = row.get("QualifiedApiName")
                if not isinstance(name, str) or name in seen:
                    continue
                seen.add(name)
                records.append(row)
                page_last = name
            if len(batch) < 200 or page_last == last:
                break
            last = page_last if isinstance(page_last, str) else last
            if last is None:
                break
        if len(records) > ctx.max_records:
            truncated = True
            records = records[: ctx.max_records]
        return make_dataset(
            status="ok",
            source="tooling",
            records=records,
            query=logical,
            missing_fields=plan.missing_fields,
            truncated=truncated,
        )

    def _single_query(
        self,
        client: SalesforceClient,
        ctx: Any,
        plan: Any,
        logical: str,
        original: SalesforceApiError,
    ) -> DatasetSnapshot:
        fields = ", ".join(plan.selected)
        soql = (
            f"SELECT {fields} FROM EntityDefinition "  # nosec B608
            "WHERE IsCustomizable = true AND IsCustomSetting = false"
        )
        try:
            result = client.execute_query(soql, tooling=True, cap=ctx.max_records)
        except SalesforceApiError as exc:
            return from_api_error("tooling", exc, query=logical)
        return make_dataset(
            status="ok",
            source="tooling",
            records=project_records(result.records, plan.selected),
            query=soql,
            missing_fields=plan.missing_fields,
            truncated=result.truncated,
        )


class EventLogFilesDataset:
    """Presence check only: the number of EventLogFile rows in the last 7 days."""

    name = "event_log_files"
    source = "rest"
    sobject = "EventLogFile"
    metadata_type = None
    requires_permission = "View Event Log Files"
    depends_on: tuple[str, ...] = ()

    def collect(self, client: SalesforceClient, ctx: Any) -> DatasetSnapshot:
        """Read this dataset. A failure is stored on the snapshot and is not raised."""
        del ctx
        describe, reason = client.describe_with_reason("EventLogFile")
        if describe is None:
            return unavailable("rest", reason or "EventLogFile is not available")
        query = "SELECT COUNT() FROM EventLogFile WHERE LogDate = LAST_N_DAYS:7"
        try:
            count = client.query_count(query)
        except SalesforceApiError as exc:
            return from_api_error("rest", exc, query=query)
        return make_dataset(
            status="ok",
            source="rest",
            records=[{"count": count}],
            query=query,
        )


def special_datasets() -> list[Any]:
    """Custom collectors that cannot be expressed as one static SOQL string."""
    return [
        ScanningUserDataset(),
        FieldPermissionsGuestDataset(),
        MfaMethodsDataset(),
        SharingModelsDataset(),
        EventLogFilesDataset(),
    ]


def _user_filter(user_id: str | None, username: str | None) -> str:
    if user_id and ID_RE.fullmatch(user_id):
        return f"Id = {soql_id(user_id)}"
    if username:
        return f"Username = {soql_literal(username)}"
    raise ValueError("scanning user id is not usable and username is missing")


def _capability_flags(client: SalesforceClient, user: dict[str, Any]) -> tuple[dict[str, bool], list[str], list[str]]:
    flags = {
        "has_modify_all_data": False,
        "has_view_setup": False,
        "has_manage_mfa_api": False,
    }
    missing: list[str] = []
    user_id = user.get("Id")
    if not isinstance(user_id, str) or not ID_RE.fullmatch(user_id):
        return flags, [], ["PermissionSet"]
    describe, _reason = client.describe_with_reason("PermissionSet")
    if describe is None:
        return flags, [], ["PermissionSet"]
    field_names = {
        field["name"]
        for field in describe.get("fields") or []
        if isinstance(field, dict) and isinstance(field.get("name"), str)
    }
    manage_mfa = _manage_mfa_field(describe.get("fields") or [])
    selected = ["Id"]
    for name in ("IsOwnedByProfile", "ProfileId", "PermissionsModifyAllData", "PermissionsViewSetup"):
        if name in field_names:
            selected.append(name)
        elif name.startswith("Permissions"):
            missing.append(name)
    if manage_mfa and manage_mfa not in selected:
        selected.append(manage_mfa)
    elif manage_mfa is None:
        missing.append("PermissionsManageTwoFactor")
    assignment_ids = _assignment_ids(client, user_id, missing)
    profile_id = user.get("ProfileId")
    clauses: list[str] = []
    for chunk in chunk_ids(assignment_ids, prefix="SELECT Id FROM PermissionSet WHERE Id IN ("):
        quoted = ", ".join(soql_id(value) for value in chunk)
        clauses.append(f"Id IN ({quoted})")
    if isinstance(profile_id, str) and ID_RE.fullmatch(profile_id) and "ProfileId" in field_names:
        clauses.append(f"(IsOwnedByProfile = true AND ProfileId = {soql_id(profile_id)})")
    if not clauses:
        return flags, assignment_ids, missing
    for clause in clauses:
        soql = f"SELECT {', '.join(selected)} FROM PermissionSet WHERE {clause}"  # nosec B608
        try:
            rows = client.query(soql)
        except SalesforceApiError:
            missing.append("PermissionSet")
            continue
        for row in rows:
            if as_true(row.get("PermissionsModifyAllData")):
                flags["has_modify_all_data"] = True
            if as_true(row.get("PermissionsViewSetup")):
                flags["has_view_setup"] = True
            if manage_mfa and as_true(row.get(manage_mfa)):
                flags["has_manage_mfa_api"] = True
    return flags, assignment_ids, missing


def _manage_mfa_field(fields: list[Any]) -> str | None:
    """The field that grants Manage Multi-Factor Authentication in API.

    The verified name is PermissionsManageTwoFactor. TwoFactorApi is a different
    permission (MFA required for API logins) and does not count. A describe that
    uses another API name is accepted only when its label is exact.
    """
    labelled: str | None = None
    for field in fields:
        if not isinstance(field, dict):
            continue
        name = field.get("name")
        if not isinstance(name, str):
            continue
        if name == "PermissionsManageTwoFactor":
            return name
        if field.get("label") == "Manage Multi-Factor Authentication in API":
            labelled = name
    return labelled


def _assignment_ids(client: SalesforceClient, user_id: str, missing: list[str]) -> list[str]:
    assignee = soql_id(user_id)
    soql = f"SELECT PermissionSetId FROM PermissionSetAssignment WHERE AssigneeId = {assignee}"  # nosec B608
    try:
        rows = client.query(soql)
    except SalesforceApiError:
        missing.append("PermissionSetAssignment")
        return []
    ids: list[str] = []
    for row in rows:
        value = row.get("PermissionSetId")
        if isinstance(value, str) and ID_RE.fullmatch(value):
            ids.append(value)
    return ids


def _guest_permission_set_ids(ctx: Any) -> list[str]:
    permsets = ctx.results["permission_sets"].records
    ids: set[str] = set()
    for permset in permsets:
        profile = permset.get("Profile") if isinstance(permset.get("Profile"), dict) else {}
        if profile.get("UserType") == "Guest" and isinstance(permset.get("Id"), str):
            ids.add(permset["Id"])
    users = ctx.results.get("users")
    assignments = ctx.results.get("permission_set_assignments")
    if users is not None and users.status == "ok" and assignments is not None and assignments.status == "ok":
        guest_users = {row.get("Id") for row in users.records if row.get("UserType") == "Guest"}
        for row in assignments.records:
            if row.get("AssigneeId") in guest_users and isinstance(row.get("PermissionSetId"), str):
                ids.add(row["PermissionSetId"])
    return sorted(value for value in ids if ID_RE.fullmatch(value))


def _offset_rejected(exc: SalesforceApiError) -> bool:
    if isinstance(exc, DailyApiLimitExceeded):
        return False
    text = f"{exc.error_code} {exc.message}".lower()
    return "offset" in text or exc.error_code in {"NUMBER_OUTSIDE_VALID_RANGE", "EXCEEDED_ID_LIMIT"}
