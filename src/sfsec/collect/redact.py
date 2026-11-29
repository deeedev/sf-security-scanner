"""PII redaction applied before a snapshot is written."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from typing import Any

from sfsec.snapshot import DatasetSnapshot

_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IDENTITY_FIELDS = ("Username", "Email", "Name", "FederationIdentifier")


def redact_datasets(datasets: dict[str, DatasetSnapshot], org_id: str | None) -> None:
    """Replace user names and IP addresses in place. The hash is stable for a user id."""
    org = org_id or ""
    identities = _identities(datasets.get("users")) | _identities(datasets.get("scanning_user"))
    _redact_users(datasets.get("users"), org)
    _redact_users(datasets.get("scanning_user"), org)
    _redact_audit(datasets.get("setup_audit_trail"), org, identities)
    _redact_login_ips(datasets.get("login_history"))
    _redact_security_ips(datasets.get("security_settings"))
    _redact_profile_ips(datasets.get("profiles_metadata"))
    for dataset in datasets.values():
        # Stored SOQL text and failure reasons can embed literals such as the scanning username.
        if dataset.query:
            dataset.query = _scrub_free_text(dataset.query, identities)
        if dataset.reason:
            dataset.reason = _scrub_free_text(dataset.reason, identities)


def user_alias(org_id: str, user_id: str) -> str:
    """Stable placeholder user-<sha256(org_id + id)[:10]>."""
    digest = hashlib.sha256(f"{org_id}{user_id}".encode()).hexdigest()[:10]
    return f"user-{digest}"


def redact_ip(value: str) -> str:
    """Replace an IP with its network prefix. IPv4 uses /24 and IPv6 uses /64."""
    if "-" in value and value.count(":") == 0:
        left, right = value.split("-", 1)
        return f"{redact_ip(left)}-{redact_ip(right)}"
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return value
    prefix = 24 if isinstance(address, ipaddress.IPv4Address) else 64
    network = ipaddress.ip_network(f"{address}/{prefix}", strict=False)
    return str(network)


def _redact_users(dataset: DatasetSnapshot | None, org_id: str) -> None:
    if dataset is None or dataset.status != "ok":
        return
    for record in dataset.records:
        user_id = record.get("Id")
        if not isinstance(user_id, str) or not user_id:
            user_id = str(record.get("Username") or record.get("Name") or "unknown")
        token = user_alias(org_id, user_id)
        for field in _IDENTITY_FIELDS:
            if record.get(field):
                record[field] = token


def _identities(dataset: DatasetSnapshot | None) -> set[str]:
    found: set[str] = set()
    if dataset is None or dataset.status != "ok":
        return found
    for record in dataset.records:
        for field in _IDENTITY_FIELDS:
            value = record.get(field)
            if isinstance(value, str) and len(value.strip()) >= 3:
                found.add(value)
    return found


def _redact_audit(dataset: DatasetSnapshot | None, org_id: str, identities: set[str]) -> None:
    if dataset is None or dataset.status != "ok":
        return
    for record in dataset.records:
        for field in ("Display", "DelegateUser"):
            value = record.get(field)
            if isinstance(value, str) and value:
                record[field] = _scrub_free_text(value, identities)
        created_by = record.get("CreatedBy")
        if not isinstance(created_by, dict) or not created_by.get("Username"):
            continue
        user_id = record.get("CreatedById")
        if not isinstance(user_id, str) or not user_id:
            user_id = str(created_by.get("Username"))
        created_by["Username"] = user_alias(org_id, user_id)


def _redact_login_ips(dataset: DatasetSnapshot | None) -> None:
    if dataset is None or dataset.status != "ok":
        return
    for record in dataset.records:
        source = record.get("SourceIp")
        if isinstance(source, str) and source:
            record["SourceIp"] = redact_ip(source)


def _redact_security_ips(dataset: DatasetSnapshot | None) -> None:
    if dataset is None or dataset.status != "ok":
        return
    for record in dataset.records:
        network = record.get("networkAccess")
        if not isinstance(network, dict):
            continue
        ranges = network.get("ipRanges")
        if isinstance(ranges, dict):
            ranges = [ranges]
        if not isinstance(ranges, list):
            continue
        for item in ranges:
            if isinstance(item, dict):
                _redact_range(item)


def _redact_profile_ips(dataset: DatasetSnapshot | None) -> None:
    if dataset is None or dataset.status != "ok":
        return
    for record in dataset.records:
        ranges = record.get("loginIpRanges")
        if isinstance(ranges, dict):
            ranges = [ranges]
        if not isinstance(ranges, list):
            continue
        for item in ranges:
            if isinstance(item, dict):
                _redact_range(item)


def _scrub_free_text(text: str, identities: set[str]) -> str:
    """Replace emails, known names, and IPv4 addresses in audit text."""
    updated = _EMAIL.sub("[redacted-email]", text)
    updated = _IPV4.sub(lambda match: redact_ip(match.group(0)), updated)
    for value in sorted(identities, key=len, reverse=True):
        if value in updated:
            updated = updated.replace(value, "[redacted]")
    return updated


def _redact_range(item: dict[str, Any]) -> None:
    for key in ("start", "end", "startAddress", "endAddress"):
        value = item.get(key)
        if isinstance(value, str) and value:
            item[key] = redact_ip(value)
