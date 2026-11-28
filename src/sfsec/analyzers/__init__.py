"""Analyser package."""

from sfsec.analyzers.apex import guest_apex_issue, has_entry_point, sharing_kind
from sfsec.analyzers.patterns import (
    crud_hits,
    crypto_hits,
    debug_hits,
    dom_hits,
    hardcoded_id_hits,
    http_callout_hits,
    redirect_hits,
    soql_injection_hits,
    visualforce_hits,
)
from sfsec.analyzers.secrets import find_secrets
from sfsec.analyzers.source_cleaner import clean_source

__all__ = [
    "clean_source",
    "crud_hits",
    "crypto_hits",
    "debug_hits",
    "dom_hits",
    "find_secrets",
    "guest_apex_issue",
    "hardcoded_id_hits",
    "has_entry_point",
    "http_callout_hits",
    "redirect_hits",
    "sharing_kind",
    "soql_injection_hits",
    "visualforce_hits",
]
