"""Make org-controlled text safe for a terminal, Markdown, CSV, and a script tag."""

from __future__ import annotations

import re

from rich.markup import escape as markup_escape

# CSI / OSC sequences. Org names must not be able to clear the screen.
_ANSI = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b[@-_]"
)
# Drop C0 controls except tab and newline. Callers that flatten lines do that themselves.
_CONTROLS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
# Characters that start a link, image, HTML tag, heading, or table cell.
# Periods, hyphens, and plus signs stay so versions and sentences remain readable.
_MARKDOWN = re.compile(r"([\\`*_{}\[\]()#!|<>])")
_FORMULA = frozenset("=+-@\uff1d\uff0b\uff0d\uff20")
_LEADING_BREAK = frozenset("\t\r\n")
_FORMULA_SPACE = " \t\r\n\u3000\ufeff"


def plain_text(value: object) -> str:
    """Strip ANSI and control characters. Markup is left for the caller to escape."""
    return _plain(value)


def terminal_text(value: object) -> str:
    """Strip ANSI and controls, then escape Rich markup.

    A class name such as ``[red]x[/red]`` is shown literally. ``\\x1b[2J`` cannot
    clear the terminal.
    """
    return markup_escape(_plain(value))


def markdown_text(value: object) -> str:
    """Escape org text so a PR comment cannot gain a link, image, table, or mention.

    ``@`` is followed by a word joiner so GitHub does not treat the tail as a
    username. Newlines are flattened so a value cannot break out of a table row.
    """
    if value is None:
        return ""
    text = _plain(value, keep_tab=False)
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\n", " ").replace("\t", " ")
    text = _MARKDOWN.sub(r"\\\1", text)
    return text.replace("@", "@\u2060").strip()


def guard_formula(value: object) -> str:
    """Prefix a quote when a spreadsheet would treat the cell as a formula.

    Covers ``= + - @``, the full-width forms of those characters, a full-width
    space before them, and a cell that starts with tab, CR, or LF.
    """
    if value is None:
        return ""
    text = str(value)
    if text[:1] in _LEADING_BREAK:
        return "'" + text
    stripped = text.lstrip(_FORMULA_SPACE)
    if stripped and stripped[0] in _FORMULA:
        return "'" + text
    return text


def script_json(payload: str) -> str:
    """Escape a JSON text so it can sit inside an HTML script element.

    ``<`` becomes ``\\u003c`` so ``</script>`` and ``<!--`` cannot close the
    element. U+2028 and U+2029 are escaped because they are line breaks in JS.
    """
    return (
        payload.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _plain(value: object, *, keep_tab: bool = True) -> str:
    text = "" if value is None else str(value)
    text = _ANSI.sub("", text)
    if not keep_tab:
        text = text.replace("\t", " ")
    return _CONTROLS.sub("", text)
