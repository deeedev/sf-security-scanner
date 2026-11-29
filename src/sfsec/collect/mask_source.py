"""Mask hardcoded secrets before source is stored in a snapshot.

CODE-004 reads ``secret_matches`` when that key is present. The raw secret is
not written to the snapshot. A body with no matches keeps the key absent so
older fixtures still scan. A body over the analyzer cap is left unchanged and
is not scanned offline, because the analyzers refuse it.
"""

from __future__ import annotations

from typing import Any

from sfsec.analyzers.limits import over_source_limit
from sfsec.analyzers.secrets import find_secrets, mask_secret
from sfsec.analyzers.source_cleaner import line_of
from sfsec.rules.support import SOURCE_FIELDS
from sfsec.snapshot import DatasetSnapshot


def mask_source_secrets(datasets: dict[str, DatasetSnapshot]) -> None:
    """Replace secret values in source bodies and store masked match records."""
    for name, field, _type_name, _name_field, _kind in SOURCE_FIELDS:
        dataset = datasets.get(name)
        if dataset is None or dataset.status != "ok":
            continue
        for record in dataset.records:
            _mask_record(record, field)


def _mask_record(record: dict[str, Any], field: str) -> None:
    text = record.get(field)
    if not isinstance(text, str) or over_source_limit(text):
        return
    hits = find_secrets(text)
    if not hits:
        return
    matches: list[dict[str, Any]] = []
    secrets: list[str] = []
    for hit in hits:
        line_number, _snippet = line_of(text, hit["start"])
        matches.append({"pattern": hit["pattern"], "line": line_number, "masked": hit["masked"]})
        secrets.append(hit["secret"])
    record["secret_matches"] = matches
    record[field] = _replace_secrets(text, secrets)


def _replace_secrets(text: str, secrets: list[str]) -> str:
    updated = text
    for secret in sorted(set(secrets), key=len, reverse=True):
        if secret:
            updated = updated.replace(secret, mask_secret(secret))
    return updated
