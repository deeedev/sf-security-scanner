"""The committed permissions doc matches the dataset registry."""

from __future__ import annotations

from pathlib import Path

from sfsec.collect.datasets import load_datasets
from sfsec.collect.permissions_doc import render_permissions_markdown
from sfsec.collect.registry import all_datasets

DOC = Path(__file__).resolve().parents[1] / "docs" / "PERMISSIONS.md"
_REQUIRED = (
    "View Setup and Configuration",
    "API Enabled",
    "Modify All Data",
    "Manage MFA in API",
    "View All Users",
    "Author Apex",
    "View All Data",
)


def test_permissions_doc_matches_dataset_declarations() -> None:
    load_datasets()
    rendered = render_permissions_markdown()
    assert DOC.read_text(encoding="utf-8") == rendered
    for phrase in _REQUIRED:
        assert phrase in rendered
    for dataset in all_datasets():
        assert f"| {dataset.name} |" in rendered
        assert dataset.requires_permission in rendered
