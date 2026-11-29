"""Dataset registration. Importing the datasets package fills this registry."""

from __future__ import annotations

from typing import Any, Protocol

from sfsec.client.http import SalesforceClient
from sfsec.snapshot import DatasetSnapshot


class Dataset(Protocol):
    """A named collector. Doctor uses sobject or metadata_type; it does not read rows."""

    name: str
    source: str
    requires_permission: str
    depends_on: tuple[str, ...]
    sobject: str | None
    metadata_type: str | None

    def collect(self, client: SalesforceClient, ctx: Any) -> DatasetSnapshot:
        """Read this dataset. A failure is stored on the snapshot and is not raised."""
        ...


_DATASETS: dict[str, Dataset] = {}
_ORDER: list[str] = []


def register_dataset(dataset: Dataset) -> None:
    """Register a dataset. Duplicate names fail at import time."""
    if dataset.name in _DATASETS:
        raise RuntimeError(f"duplicate dataset {dataset.name}")
    _DATASETS[dataset.name] = dataset
    _ORDER.append(dataset.name)


def all_datasets() -> list[Dataset]:
    """Datasets in registration order, which is also snapshot key order."""
    return [_DATASETS[name] for name in _ORDER]


def get_dataset(name: str) -> Dataset:
    """Return the collector registered under this name."""
    return _DATASETS[name]


def permission_map() -> dict[str, str]:
    """Dataset name to the permission doctor and NOT_EVALUATED hints quote."""
    return {dataset.name: dataset.requires_permission for dataset in all_datasets()}


def clear_datasets() -> None:
    """Test helper. Production code registers once at import."""
    _DATASETS.clear()
    _ORDER.clear()
