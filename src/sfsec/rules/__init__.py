"""Importing this package registers the seed rules."""

from __future__ import annotations

_LOADED = False


def load_rules() -> None:
    """Import rule modules once so their decorators register them."""
    global _LOADED
    if _LOADED:
        return
    from sfsec.rules import (  # noqa: F401
        code,
        data,
        guest,
        hc,
        integ,
        net,
        priv,
        sess,
        user,
    )

    _LOADED = True
