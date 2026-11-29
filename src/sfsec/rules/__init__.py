"""Importing this package registers the seed rules."""

from __future__ import annotations

_LOADED = False


def load_rules() -> None:
    """Import rule modules once so their decorators register them."""
    global _LOADED  # noqa: PLW0603
    if _LOADED:
        return
    from sfsec.rules import (  # noqa: F401
        auth,
        code,
        data,
        guest,
        hc,
        integ,
        mon,
        net,
        practices_access,
        practices_apex,
        practices_data,
        practices_flow,
        practices_limits,
        priv,
        pwd,
        sess,
        share,
        user,
    )

    _LOADED = True
