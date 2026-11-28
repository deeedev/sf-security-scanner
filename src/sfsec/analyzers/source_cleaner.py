"""Blank comments and string contents without moving the rest of the source.

Offsets and newlines stay put so a match index is still the right line in the original.
"""

from __future__ import annotations


def clean_source(source: str) -> str:
    """Return source with comment and string contents replaced by spaces."""
    if not source:
        return source
    chars = list(source)
    index = 0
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
            quote = source[index]
            index += 1
            while index < length:
                if source[index] == "\\" and index + 1 < length:
                    _blank(chars, index, index + 2)
                    index += 2
                    continue
                if source[index] == quote:
                    index += 1
                    break
                _blank(chars, index, index + 1)
                index += 1
            continue
        index += 1
    return "".join(chars)


def line_of(source: str, index: int) -> tuple[int, str]:
    """1-based line number and a snippet of at most 160 characters."""
    if index < 0:
        index = 0
    if index > len(source):
        index = len(source)
    line_number = source.count("\n", 0, index) + 1
    start = source.rfind("\n", 0, index) + 1
    end = source.find("\n", index)
    if end == -1:
        end = len(source)
    snippet = source[start:end].strip()
    if len(snippet) > 160:
        snippet = snippet[:157] + "..."
    return line_number, snippet


def _blank(chars: list[str], start: int, stop: int) -> None:
    for index in range(start, min(stop, len(chars))):
        if chars[index] != "\n":
            chars[index] = " "
