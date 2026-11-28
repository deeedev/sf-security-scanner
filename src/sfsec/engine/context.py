"""Precomputed permission indexes. Built once per analysis run."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sfsec.coerce import as_true
from sfsec.config import Config
from sfsec.snapshot import Snapshot


class RuleContext:
    """Read-only view of a snapshot. Network access is not available from here."""

    def __init__(self, snapshot: Snapshot, config: Config, now: datetime) -> None:
        self.snapshot = snapshot
        self.config = config
        self.now = now
        self._users = _ok_records(snapshot, "users")
        self._permsets = _ok_records(snapshot, "permission_sets")
        self._assignments = _ok_records(snapshot, "permission_set_assignments")
        self._users_by_id = {user["Id"]: user for user in self._users if isinstance(user.get("Id"), str)}
        self._effective = _effective_permissions(self._users, self._permsets, self._assignments)
        self._by_permission = _invert(self._effective)
        self._guest_sets = _guest_permission_sets(self._users, self._permsets, self._assignments)

    def records(self, name: str) -> list[dict[str, Any]]:
        """Records when the dataset is ok, otherwise an empty list."""
        return list(_ok_records(self.snapshot, name))

    def dataset_status(self, name: str) -> tuple[str, str | None]:
        """Status and reason. A missing dataset is unavailable."""
        dataset = self.snapshot.datasets.get(name)
        if dataset is None:
            return "unavailable", "dataset missing from snapshot"
        return dataset.status, dataset.reason

    def effective_permissions(self, user_id: str) -> set[str]:
        """Union of profile, assigned permission sets, and permission-set-group aggregates."""
        return set(self._effective.get(user_id, set()))

    def users_with_permission(self, permission: str) -> list[dict[str, Any]]:
        """Users who have the permission, ordered by id. Includes inactive users."""
        ids = self._by_permission.get(permission, [])
        return [self._users_by_id[user_id] for user_id in ids if user_id in self._users_by_id]

    def guest_permission_sets(self) -> list[dict[str, Any]]:
        """Profile permission sets for guest profiles, plus sets assigned to guest users."""
        by_id = {permset["Id"]: permset for permset in self._permsets if isinstance(permset.get("Id"), str)}
        return [by_id[perm_id] for perm_id in self._guest_sets if perm_id in by_id]

    def active_internal_users(self) -> list[dict[str, Any]]:
        """Active users whose UserType is Standard. Portal and guest users are excluded."""
        return [user for user in self._users if user.get("IsActive") is True and user.get("UserType") == "Standard"]


def _ok_records(snapshot: Snapshot, name: str) -> list[dict[str, Any]]:
    dataset = snapshot.datasets.get(name)
    if dataset is None or dataset.status != "ok":
        return []
    return list(dataset.records)


def _true_permissions(permset: dict[str, Any]) -> set[str]:
    granted: set[str] = set()
    for key, value in permset.items():
        if not key.startswith("Permissions"):
            continue
        if value is True or (isinstance(value, str) and value.strip().lower() == "true"):
            granted.add(key)
    return granted


def _effective_permissions(
    users: list[dict[str, Any]],
    permsets: list[dict[str, Any]],
    assignments: list[dict[str, Any]],
) -> dict[str, set[str]]:
    """Profile permset plus assignments. Type=Group rows are the PSG aggregate."""
    by_id = {permset["Id"]: permset for permset in permsets if isinstance(permset.get("Id"), str)}
    profile_sets: dict[str, dict[str, Any]] = {}
    group_sets: dict[str, list[dict[str, Any]]] = {}
    for permset in permsets:
        if as_true(permset.get("IsOwnedByProfile")) and isinstance(permset.get("ProfileId"), str):
            profile_sets[permset["ProfileId"]] = permset
        group_id = permset.get("PermissionSetGroupId")
        if permset.get("Type") == "Group" and isinstance(group_id, str):
            group_sets.setdefault(group_id, []).append(permset)
    assigned: dict[str, list[dict[str, Any]]] = {}
    for row in assignments:
        assignee = row.get("AssigneeId")
        if isinstance(assignee, str):
            assigned.setdefault(assignee, []).append(row)
    effective: dict[str, set[str]] = {}
    for user in users:
        user_id = user.get("Id")
        if not isinstance(user_id, str):
            continue
        granted: set[str] = set()
        profile_id = user.get("ProfileId")
        if isinstance(profile_id, str) and profile_id in profile_sets:
            granted |= _true_permissions(profile_sets[profile_id])
        for row in assigned.get(user_id, []):
            permset_id = row.get("PermissionSetId")
            if isinstance(permset_id, str) and permset_id in by_id:
                granted |= _true_permissions(by_id[permset_id])
            group_id = row.get("PermissionSetGroupId")
            if isinstance(group_id, str):
                for aggregate in group_sets.get(group_id, []):
                    granted |= _true_permissions(aggregate)
        effective[user_id] = granted
    return effective


def _invert(effective: dict[str, set[str]]) -> dict[str, list[str]]:
    inverted: dict[str, list[str]] = {}
    for user_id in sorted(effective):
        for permission in effective[user_id]:
            inverted.setdefault(permission, []).append(user_id)
    return inverted


def _guest_permission_sets(
    users: list[dict[str, Any]],
    permsets: list[dict[str, Any]],
    assignments: list[dict[str, Any]],
) -> list[str]:
    ids: set[str] = set()
    for permset in permsets:
        raw_profile = permset.get("Profile")
        profile = raw_profile if isinstance(raw_profile, dict) else {}
        if profile.get("UserType") == "Guest" and isinstance(permset.get("Id"), str):
            ids.add(permset["Id"])
    guest_users = {user.get("Id") for user in users if user.get("UserType") == "Guest"}
    for row in assignments:
        if row.get("AssigneeId") in guest_users and isinstance(row.get("PermissionSetId"), str):
            ids.add(row["PermissionSetId"])
    return sorted(ids)
