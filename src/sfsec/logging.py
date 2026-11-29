"""Logging setup. Every formatted line is passed through the token scrubber."""

from __future__ import annotations

import contextlib
import logging
import sys
from types import TracebackType

from sfsec.scrub import scrub_text


class ScrubFormatter(logging.Formatter):
    """Formatter that scrubs session ids and bearer tokens from the final line."""

    def format(self, record: logging.LogRecord) -> str:
        """Scrub secrets out of the formatted log line."""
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


def install_safe_traceback() -> None:
    """Render uncaught tracebacks with Rich and never include local variables.

    Locals would include the access token on the client and the credentials
    object. The hook also scrubs token-shaped text in the exception message.
    """
    import rich.traceback

    rich.traceback.install(show_locals=False)
    previous = sys.excepthook

    def _hook(etype: type[BaseException], value: BaseException, tb: TracebackType | None) -> None:
        if value.args:
            with contextlib.suppress(AttributeError, TypeError):
                value.args = tuple(scrub_text(arg) if isinstance(arg, str) else arg for arg in value.args)
        previous(etype, value, tb)

    sys.excepthook = _hook


def get_logger(name: str) -> logging.Logger:
    """Return a logger under the sfsec hierarchy."""
    if name.startswith("sfsec"):
        return logging.getLogger(name)
    return logging.getLogger(f"sfsec.{name}")
