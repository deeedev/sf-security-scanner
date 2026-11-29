"""Blank comments and string contents without moving the rest of the source.

Offsets and newlines stay put so a match index is still the right line in the original.
Apex strings treat a doubled quote as an escaped quote. JavaScript also blanks template
literals, leaving ``${...}`` expressions in place so code inside them is still visible.
Markup blanks HTML comments only; ``//`` is not a comment there because URLs contain it.
"""

from __future__ import annotations

from sfsec.analyzers.limits import over_source_limit

Language = str


def clean_source(source: str, *, language: str = "apex", strings: bool = True) -> str:
    """Return source with comments and, by default, string contents replaced by spaces.

    A body over the source cap is returned empty so later regexes do not run.
    """
    if not source or over_source_limit(source):
        return ""
    if language not in {"apex", "javascript", "markup"}:
        language = "apex"
    if _has_nothing_to_blank(source, language):
        return source
    chars = list(source)
    index = 0
    length = len(source)
    while index < length:
        if language == "markup" and source.startswith("<!--", index):
            end = source.find("-->", index + 4)
            stop = length if end == -1 else end + 3
            _blank(chars, index, stop)
            index = stop
            continue
        if language != "markup" and source.startswith("/*", index):
            end = source.find("*/", index + 2)
            stop = length if end == -1 else end + 2
            _blank(chars, index, stop)
            index = stop
            continue
        if language != "markup" and source.startswith("//", index):
            end = source.find("\n", index)
            stop = length if end == -1 else end
            _blank(chars, index, stop)
            index = stop
            continue
        if language == "javascript" and source[index] == "`":
            index = _consume_template(source, chars, index, blank=strings)
            continue
        if source[index] in {"'", '"'}:
            index = _consume_string(source, chars, index, language, blank=strings)
            continue
        index += 1
    return "".join(chars)


def line_of(source: str, index: int) -> tuple[int, str]:
    """1-based line number and a snippet of at most 160 characters."""
    index = max(index, 0)
    index = min(index, len(source))
    line_number = source.count("\n", 0, index) + 1
    start = source.rfind("\n", 0, index) + 1
    end = source.find("\n", index)
    if end == -1:
        end = len(source)
    snippet = source[start:end].strip()
    if len(snippet) > 160:
        snippet = snippet[:157] + "..."
    return line_number, snippet


def _consume_string(source: str, chars: list[str], index: int, language: str, *, blank: bool = True) -> int:
    quote = source[index]
    index += 1
    length = len(source)
    while index < length:
        if language == "apex" and quote == "'" and source.startswith("''", index):
            if blank:
                _blank(chars, index, index + 2)
            index += 2
            continue
        if source[index] == "\\" and index + 1 < length:
            if blank:
                _blank(chars, index, index + 2)
            index += 2
            continue
        if source[index] == quote:
            return index + 1
        if blank:
            _blank(chars, index, index + 1)
        index += 1
    return index


def _consume_template(source: str, chars: list[str], index: int, *, blank: bool = True) -> int:
    """Blank a template literal. ``${...}`` is scanned as code, including nested templates."""
    index += 1
    length = len(source)
    while index < length:
        if source[index] == "\\" and index + 1 < length:
            if blank:
                _blank(chars, index, index + 2)
            index += 2
            continue
        if source.startswith("${", index):
            index += 2
            index = _consume_until_brace(source, chars, index, blank=blank)
            continue
        if source[index] == "`":
            return index + 1
        if blank:
            _blank(chars, index, index + 1)
        index += 1
    return index


def _consume_until_brace(source: str, chars: list[str], index: int, *, blank: bool = True) -> int:
    """Scan code that began after ``${`` until the closing brace. Returns the index after it."""
    depth = 0
    length = len(source)
    while index < length:
        if source.startswith("/*", index):
            end = source.find("*/", index + 2)
            stop = length if end == -1 else end + 2
            _blank(chars, index, stop)
            index = stop
            continue
        if source.startswith("//", index):
            end = source.find("\n", index)
            stop = length if end == -1 else end
            _blank(chars, index, stop)
            index = stop
            continue
        if source[index] in {"'", '"'}:
            index = _consume_string(source, chars, index, "javascript", blank=blank)
            continue
        if source[index] == "`":
            index = _consume_template(source, chars, index, blank=blank)
            continue
        if source[index] == "{":
            depth += 1
            index += 1
            continue
        if source[index] == "}":
            if depth == 0:
                return index + 1
            depth -= 1
            index += 1
            continue
        index += 1
    return index


def _has_nothing_to_blank(source: str, language: str) -> bool:
    """True when the body cannot contain a comment or a string for this language."""
    if language == "markup":
        return "<!--" not in source
    if "'" in source or '"' in source or "/" in source:
        return False
    return language != "javascript" or "`" not in source


def _blank(chars: list[str], start: int, stop: int) -> None:
    for index in range(start, min(stop, len(chars))):
        if chars[index] != "\n":
            chars[index] = " "
