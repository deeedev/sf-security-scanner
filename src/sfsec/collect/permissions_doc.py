"""Permissions document. The intro is written here; the table comes from the registry."""

from __future__ import annotations

from sfsec.collect.datasets import load_datasets
from sfsec.collect.registry import all_datasets

_INTRO = """\
# Scanning permissions

`sfsec` only sends read requests. The permissions below are what Salesforce
requires before it will return each dataset. Holding one of them does not let
this tool create, update, or delete org data.

## Minimum

**API Enabled** lets the scanning user call the API. **View Setup and
Configuration** covers most setup objects and metadata. With those two, a scan
finishes even when other datasets are unavailable. Rules that needed the
missing data are `NOT_EVALUATED`, the score ignores them, and coverage shows
how much of the catalogue ran.

## Full coverage

These are the extra permissions behind the datasets that the minimum pair
cannot read. The table is generated from the collectors. It is the list the
tool checks.

- **Modify All Data** — Health Check score and Health Check risks. Salesforce
  requires it to read those objects. `sfsec` still cannot send a write.
- **Manage MFA in API** — the MFA dataset asks for **Manage Multi-Factor
  Authentication in API**.
- **View All Users** — the user list.
- **Author Apex** — Apex class and trigger bodies.
- **View All Data** — content distributions and public documents. Visualforce,
  Aura, and LWC bodies are collected under **Customize Application**.
- **Manage Users** — login history and user-login rows.
- **View Event Log Files**, **Transaction Security**, and **Manage Encryption
  Keys** — those three datasets.

A profile or permission set with the minimum pair plus the rows above can
evaluate the catalogue, subject to licences and features the org does not
have. A missing feature becomes `unavailable` rather than a finding.
"""


def render_permissions_markdown() -> str:
    """Intro plus one row per dataset, sorted by name."""
    load_datasets()
    lines = [
        _INTRO.rstrip(),
        "",
        "## Datasets",
        "",
        "Generated from the dataset declarations. Do not edit the table by hand.",
        "A test compares this file with the registry.",
        "",
        "| Dataset | Source | Permission |",
        "| --- | --- | --- |",
    ]
    for dataset in sorted(all_datasets(), key=lambda item: item.name):
        lines.append(f"| {dataset.name} | {dataset.source} | {dataset.requires_permission} |")
    lines.append("")
    return "\n".join(lines)
