"""Load every dataset into the registry exactly once."""

from __future__ import annotations

from sfsec.collect.datasets.metadata import metadata_datasets
from sfsec.collect.datasets.practices import practices_datasets
from sfsec.collect.datasets.special import special_datasets
from sfsec.collect.datasets.standard import standard_datasets
from sfsec.collect.registry import all_datasets, register_dataset

_LOADED = False


def load_datasets() -> None:
    """Register section 5 datasets. Safe to call more than once."""
    global _LOADED  # noqa: PLW0603
    if _LOADED and all_datasets():
        return
    if not all_datasets():
        for dataset in [*standard_datasets(), *special_datasets(), *metadata_datasets(), *practices_datasets()]:
            register_dataset(dataset)
    _LOADED = True
