"""Collection package."""

from sfsec.collect.collector import collect_snapshot
from sfsec.collect.datasets import load_datasets

__all__ = ["collect_snapshot", "load_datasets"]
