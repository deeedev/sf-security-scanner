"""Logging setup. Every formatted line is passed through the token scrubber."""

from __future__ import annotations

import logging

from sfsec.scrub import scrub_text


class ScrubFormatter(logging.Formatter):
    """Formatter that scrubs session ids and bearer tokens from the final line."""

    def format(self, record: logging.LogRecord) -> str:
        return scrub_text(super().format(record))


def configure_logging(*, debug: bool, quiet: bool) -> None:
    """Attach a single scrubbing handler to the sfsec logger."""
    level = logging.DEBUG if debug else logging.WARNING if quiet else logging.INFO
    logger = logging.getLogger("sfsec")
    logger.handlers.clear()
    logger.propagate = False
    logger.setLevel(level)
    handler = logging.StreamHandler()
    handler.setFormatter(ScrubFormatter("%(levelname)s %(name)s: %(message)s"))
    logger.addHandler(handler)


def get_logger(name: str) -> logging.Logger:
    """Return a logger under the sfsec hierarchy."""
    if name.startswith("sfsec"):
        return logging.getLogger(name)
    return logging.getLogger(f"sfsec.{name}")
