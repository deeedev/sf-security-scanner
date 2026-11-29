"""Precomputed permission indexes. Built once per analysis run."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sfsec.coerce import as_true
from sfsec.config import Config
from sfsec.snapshot import Snapshot

# Metadata API fullName -> profile label. Standard profiles use a short file
# name that is not the label shown on User.Profile. The map is the set this
# build knows; an unknown fullName is not treated as unassigned.
_PROFILE_METADATA_LABELS: dict[str, str] = {
    "Admin": "System Administrator",
    "ContractManager": "Contract Manager",
    "MarketingProfile": "Marketing User",
    "ReadOnly": "Read Only",
    "SolutionManager": "Solution Manager",
    "Standard": "Standard User",
    "StandardAul": "Standard Platform User",
}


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
        self._assignees = _assignees_by_permset(self._users, self._permsets, self._assignments)
        self._guest_sets = _guest_permission_sets(
            self._users,
            self._permsets,
            self._assignments,
            _ok_records(snapshot, "sites"),
            _ok_records(snapshot, "networks"),
        )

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
        """Guest profiles that can expose the org, plus sets an active guest user holds.

        A guest profile counts when any active guest user exists or any site or
        network is active. Any other permission set counts only when an active
        guest user is assigned to it.
        """
        by_id = {permset["Id"]: permset for permset in self._permsets if isinstance(permset.get("Id"), str)}
        return [by_id[perm_id] for perm_id in self._guest_sets if perm_id in by_id]

    def active_assignees(self, permset: dict[str, Any]) -> list[dict[str, Any]]:
        """Active users who hold this permission set, ordered by user id.

        A profile-owned set is held when an active user's ProfileId matches, or
        when a permission-set assignment names the set. Any other set is held
        through an assignment, including a permission set group assignment.
        """
        permset_id = permset.get("Id")
        if not isinstance(permset_id, str):
            return []
        return [self._users_by_id[user_id] for user_id in self._assignees.get(permset_id, [])]

    def profile_is_unassigned(self, full_name: str) -> bool:
        """True when this metadata profile is tied to a set no active user holds.

        False when users were not collected, the profile is held, or the
        fullName cannot be tied to a profile-owned permission set. An unknown
        name is not treated as empty, so a finding is not dropped on a guess.
        """
        status, _reason = self.dataset_status("users")
        if status != "ok" or not full_name:
            return False
        wanted = _profile_keys(full_name)
        if wanted & self._held_profile_names():
            return False
        matched = False
        for permset in self._permsets:
            if not as_true(permset.get("IsOwnedByProfile")):
                continue
            if not wanted & _permset_profile_keys(permset):
                continue
            if self.active_assignees(permset):
                return False
            matched = True
        return matched

    def experience_active(self) -> bool:
        """True when a site is Active or a network is Live, Active, or under construction."""
        return _experience_active(_ok_records(self.snapshot, "sites"), _ok_records(self.snapshot, "networks"))

    def active_internal_users(self) -> list[dict[str, Any]]:
        """Active users whose UserType is Standard. Portal and guest users are excluded."""
        return [user for user in self._users if user.get("IsActive") is True and user.get("UserType") == "Standard"]

    def _held_profile_names(self) -> set[str]:
        names: set[str] = set()
        for user in self._users:
            if user.get("IsActive") is not True:
                continue
            names |= _permset_profile_keys({"Profile": user.get("Profile")})
        for permset in self._permsets:
            if as_true(permset.get("IsOwnedByProfile")) and self.active_assignees(permset):
                names |= _permset_profile_keys(permset)
        expanded = set(names)
        for full_name, label in _PROFILE_METADATA_LABELS.items():
            if label in names or full_name in names:
                expanded.add(full_name)
                expanded.add(label)
        return expanded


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


def _assignees_by_permset(
    users: list[dict[str, Any]],
    permsets: list[dict[str, Any]],
    assignments: list[dict[str, Any]],
) -> dict[str, list[str]]:
    """Permission set id to active user ids. ProfileId and assignments both count."""
    active_ids = {user["Id"] for user in users if user.get("IsActive") is True and isinstance(user.get("Id"), str)}
    profile_sets: dict[str, str] = {}
    group_sets: dict[str, list[str]] = {}
    for permset in permsets:
        permset_id = permset.get("Id")
        if not isinstance(permset_id, str):
            continue
        profile_id = permset.get("ProfileId")
        if as_true(permset.get("IsOwnedByProfile")) and isinstance(profile_id, str):
            profile_sets[profile_id] = permset_id
        group_id = permset.get("PermissionSetGroupId")
        if isinstance(group_id, str) and group_id:
            group_sets.setdefault(group_id, []).append(permset_id)
    holders: dict[str, set[str]] = {}
    for user in users:
        user_id = user.get("Id")
        profile_id = user.get("ProfileId")
        if not isinstance(user_id, str) or user_id not in active_ids or not isinstance(profile_id, str):
            continue
        permset_id = profile_sets.get(profile_id)
        if permset_id is not None:
            holders.setdefault(permset_id, set()).add(user_id)
    for row in assignments:
        assignee = row.get("AssigneeId")
        if not isinstance(assignee, str) or assignee not in active_ids:
            continue
        permset_id = row.get("PermissionSetId")
        if isinstance(permset_id, str):
            holders.setdefault(permset_id, set()).add(assignee)
        group_id = row.get("PermissionSetGroupId")
        if isinstance(group_id, str):
            for aggregate_id in group_sets.get(group_id, []):
                holders.setdefault(aggregate_id, set()).add(assignee)
    return {permset_id: sorted(user_ids) for permset_id, user_ids in holders.items()}


def _guest_permission_sets(
    users: list[dict[str, Any]],
    permsets: list[dict[str, Any]],
    assignments: list[dict[str, Any]],
    sites: list[dict[str, Any]],
    networks: list[dict[str, Any]],
) -> list[str]:
    """Guest profile ids when a guest or a site is active, plus sets active guests hold."""
    active_guests = {
        user["Id"]
        for user in users
        if user.get("IsActive") is True and user.get("UserType") == "Guest" and isinstance(user.get("Id"), str)
    }
    profiles_count = bool(active_guests) or _experience_active(sites, networks)
    ids: set[str] = set()
    for permset in permsets:
        raw_profile = permset.get("Profile")
        profile = raw_profile if isinstance(raw_profile, dict) else {}
        if profile.get("UserType") == "Guest" and profiles_count and isinstance(permset.get("Id"), str):
            ids.add(permset["Id"])
    for row in assignments:
        if row.get("AssigneeId") in active_guests and isinstance(row.get("PermissionSetId"), str):
            ids.add(row["PermissionSetId"])
    return sorted(ids)


def _experience_active(sites: list[dict[str, Any]], networks: list[dict[str, Any]]) -> bool:
    for site in sites:
        if str(site.get("Status") or "").lower() == "active":
            return True
    for network in networks:
        if str(network.get("Status") or "").lower() in {"live", "active", "underconstruction"}:
            return True
    return False


def _profile_keys(full_name: str) -> set[str]:
    keys = {full_name}
    label = _PROFILE_METADATA_LABELS.get(full_name)
    if label:
        keys.add(label)
    for metadata_name, metadata_label in _PROFILE_METADATA_LABELS.items():
        if full_name == metadata_label:
            keys.add(metadata_name)
    return keys


def _permset_profile_keys(permset: dict[str, Any]) -> set[str]:
    keys: set[str] = set()
    profile = permset.get("Profile")
    if isinstance(profile, dict):
        name = profile.get("Name")
        if isinstance(name, str) and name:
            keys.add(name)
    for field in ("Label", "Name"):
        value = permset.get(field)
        if isinstance(value, str) and value:
            keys.add(value)
    return keys
