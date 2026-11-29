"""Apex best-practice patterns on cleaned source. Offsets match the original body."""

from __future__ import annotations

import re
from dataclasses import dataclass

_FOR = re.compile(r"\bfor\s*\(", re.IGNORECASE)
_WHILE = re.compile(r"\bwhile\s*\(", re.IGNORECASE)
_DO = re.compile(r"\bdo\b", re.IGNORECASE)
_SOQL = re.compile(r"\[\s*(?:select|find)\b", re.IGNORECASE)
_DB_QUERY = re.compile(r"\bDatabase\s*\.\s*(?:query|countQuery|getQueryLocator)\s*\(", re.IGNORECASE)
_SEARCH = re.compile(r"\bSearch\s*\.\s*query\s*\(", re.IGNORECASE)
_DML_WORD = re.compile(
    r"\b(insert|update|upsert|delete|undelete|merge)\b(?:\s+as\s+(?:user|system))?",
    re.IGNORECASE,
)
_DB_DML = re.compile(
    r"\bDatabase\s*\.\s*(?:insert|update|upsert|delete|undelete|merge|convertLead)\s*\(",
    re.IGNORECASE,
)
_EVENT = re.compile(r"\bEventBus\s*\.\s*publish\s*\(", re.IGNORECASE)
_TRIGGER_INDEX = re.compile(r"\bTrigger\s*\.\s*(?:new|old)\s*\[\s*0\s*\]", re.IGNORECASE)
_CATCH = re.compile(r"\bcatch\s*\(", re.IGNORECASE)
_FUTURE = re.compile(r"@future\b", re.IGNORECASE)
_SEEALL = re.compile(r"@isTest\s*\(([^)]*)\)", re.IGNORECASE)
_SEEALL_TRUE = re.compile(r"\bSeeAllData\s*=\s*true\b", re.IGNORECASE)
_ISTEST = re.compile(r"@isTest\b", re.IGNORECASE)
_TESTMETHOD = re.compile(r"\btestmethod\b", re.IGNORECASE)
# Assert.<method>, System.assert*, or a call whose name starts with "assert".
# `myAssert(` does not count: the word boundary has to sit before "assert".
_ASSERT = re.compile(
    r"\bAssert\s*\.|\bSystem\s*\.\s*assert|\bassert[A-Za-z0-9_]*\s*\(",
    re.IGNORECASE,
)
_DEBUG = re.compile(r"\bSystem\s*\.\s*debug\s*\(", re.IGNORECASE)
_TRIGGER = re.compile(r"\btrigger\b", re.IGNORECASE)
_IF = re.compile(r"\bif\s*\(", re.IGNORECASE)
_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_METHOD = re.compile(r"\bvoid\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_TRIGGER_IS = re.compile(r"\bTrigger\s*\.\s*is[A-Za-z]+\b", re.IGNORECASE)
_BOOL = re.compile(r"\b(?:true|false)\b", re.IGNORECASE)
_OPS = re.compile(r"[&|!()\s]+")


@dataclass(frozen=True)
class Loop:
    """One for, while, or do body. A SOQL for-loop header is not a violation."""

    header_start: int
    header_end: int
    body_start: int
    body_end: int
    soql_for: bool


def matching_paren(text: str, open_index: int) -> int | None:
    """Index of the ')' that closes the '(' at open_index."""
    return _match(text, open_index, "(", ")")


def matching_brace(text: str, open_index: int) -> int | None:
    """Index of the '}' that closes the '{' at open_index."""
    return _match(text, open_index, "{", "}")


def loops(text: str) -> list[Loop]:
    """Every loop. Nested loops are included. The scan moves forward only."""
    found: list[Loop] = []
    index = 0
    while index < len(text):
        match = _next_keyword(text, index)
        if match is None:
            break
        parsed = _parse_loop(text, match)
        if parsed is None:
            index = match.end()
            continue
        found.append(parsed)
        index = parsed.body_start if parsed.body_start > match.start() else match.end()
    return found


def soql_indexes(text: str) -> list[int]:
    """Starts of inline SOQL, SOSL, Database query calls, and Search.query."""
    hits: list[int] = []
    for pattern in (_SOQL, _DB_QUERY, _SEARCH):
        hits.extend(match.start() for match in pattern.finditer(text))
    return sorted(set(hits))


def dml_indexes(text: str) -> list[int]:
    """DML statements and EventBus.publish. `FOR UPDATE` inside a query is not a statement."""
    hits: list[int] = []
    for match in _DML_WORD.finditer(text):
        if _preceded_by(text, match.start(), "for"):
            continue
        hits.append(match.start())
    hits.extend(match.start() for match in _DB_DML.finditer(text))
    hits.extend(match.start() for match in _EVENT.finditer(text))
    return sorted(set(hits))


def soql_in_loops(text: str) -> list[int]:
    """SOQL in a loop body or condition. The header of a SOQL for-loop is excluded."""
    spans = loops(text)
    protected = [(item.header_start, item.header_end) for item in spans if item.soql_for]
    hits: list[int] = []
    for item in spans:
        if not item.soql_for:
            header = text[item.header_start : item.header_end]
            hits.extend(item.header_start + relative for relative in soql_indexes(header))
        chunk = text[item.body_start : item.body_end]
        for relative in soql_indexes(chunk):
            absolute = item.body_start + relative
            if any(start <= absolute < end for start, end in protected):
                continue
            hits.append(absolute)
    return sorted(set(hits))


def dml_in_loops(text: str) -> list[int]:
    """DML statements whose start falls inside a loop body."""
    hits: list[int] = []
    for item in loops(text):
        chunk = text[item.body_start : item.body_end]
        hits.extend(item.body_start + relative for relative in dml_indexes(chunk))
    return sorted(set(hits))


def empty_catches(text: str) -> list[int]:
    """catch blocks whose body has no tokens after comment and string blanking."""
    hits: list[int] = []
    for match in _CATCH.finditer(text):
        paren = text.find("(", match.end() - 1)
        close = matching_paren(text, paren) if paren >= 0 else None
        if close is None:
            continue
        body = _brace_body(text, close + 1)
        if body is None:
            continue
        if not text[body[0] : body[1]].strip():
            hits.append(match.start())
    return hits


def future_calls_in_loops(text: str) -> list[int]:
    """Calls, inside a loop, of a method annotated @future in this same class."""
    names = _future_names(text)
    if not names:
        return []
    call = re.compile(r"\b(" + "|".join(re.escape(name) for name in sorted(names)) + r")\s*\(")
    hits: list[int] = []
    for item in loops(text):
        chunk = text[item.body_start : item.body_end]
        hits.extend(item.body_start + match.start() for match in call.finditer(chunk))
    return sorted(set(hits))


def trigger_index_zero(text: str) -> list[int]:
    """Trigger.new[0] and Trigger.old[0]."""
    return [match.start() for match in _TRIGGER_INDEX.finditer(text)]


def see_all_data_true(text: str) -> list[int]:
    """@IsTest annotations whose arguments set SeeAllData=true."""
    hits: list[int] = []
    for match in _SEEALL.finditer(text):
        if _SEEALL_TRUE.search(match.group(1) or ""):
            hits.append(match.start())
    return hits


def methods_without_assert(text: str) -> list[int]:
    """@IsTest or testmethod methods whose own body has no assertion call.

    An assertion is `Assert.<method>`, `System.assert*`, or any call whose
    name starts with `assert` (a helper such as `assertAccount(`).
    """
    hits: list[int] = []
    for match in _METHOD.finditer(text):
        prefix = _method_prefix(text, match.start())
        if not (_ISTEST.search(prefix) or _TESTMETHOD.search(prefix)):
            continue
        paren = text.find("(", match.end() - 1)
        close = matching_paren(text, paren) if paren >= 0 else None
        if close is None:
            continue
        body = _statement_span(text, close + 1)
        if body is None:
            continue
        if not _ASSERT.search(text[body[0] : body[1]]):
            hits.append(match.start())
    return hits


def debug_calls(text: str) -> list[int]:
    """System.debug( call sites."""
    return [match.start() for match in _DEBUG.finditer(text)]


def trigger_inline_logic(text: str) -> int | None:
    """First inline-logic token in a trigger body, or None when the body only delegates."""
    match = _TRIGGER.search(text)
    if match is None:
        return None
    brace = text.find("{", match.end())
    if brace < 0:
        return None
    close = matching_brace(text, brace)
    if close is None:
        return None
    body = text[brace + 1 : close]
    relative = _first_logic(body)
    if relative is None:
        return None
    return brace + 1 + relative


def _first_logic(body: str) -> int | None:
    candidates: list[int] = []
    candidates.extend(soql_indexes(body))
    candidates.extend(dml_indexes(body))
    candidates.extend(item.body_start for item in loops(body))
    candidates.extend(trigger_index_zero(body))
    assigned = _assignment_index(body)
    if assigned is not None:
        candidates.append(assigned)
    bad_if = _non_context_if(body)
    if bad_if is not None:
        candidates.append(bad_if)
    if not candidates:
        return None
    return min(candidates)


def _assignment_index(text: str) -> int | None:
    for index, char in enumerate(text):
        if char != "=":
            continue
        previous = text[index - 1] if index else ""
        nxt = text[index + 1] if index + 1 < len(text) else ""
        if previous in "=!<>" or nxt in "=>":
            continue
        return index
    return None


def _non_context_if(text: str) -> int | None:
    for match in _IF.finditer(text):
        paren = text.find("(", match.end() - 1)
        close = matching_paren(text, paren) if paren >= 0 else None
        if close is None:
            continue
        condition = text[paren + 1 : close]
        stripped = _TRIGGER_IS.sub("", condition)
        stripped = _BOOL.sub("", stripped)
        stripped = _OPS.sub("", stripped)
        if stripped:
            return match.start()
    return None


def _future_names(text: str) -> set[str]:
    names: set[str] = set()
    for match in _FUTURE.finditer(text):
        start = match.end()
        if text[start:].lstrip().startswith("("):
            paren = text.find("(", start)
            close = matching_paren(text, paren) if paren >= 0 else None
            if close is None:
                continue
            start = close + 1
        brace = text.find("{", start)
        if brace < 0:
            continue
        header = text[start:brace]
        paren = header.rfind("(")
        if paren < 0:
            continue
        words = _WORD.findall(header[:paren])
        if words:
            names.add(words[-1])
    return names


def _method_prefix(text: str, void_index: int) -> str:
    """Modifiers immediately before `void`, stopping at a brace or semicolon."""
    index = void_index - 1
    while index >= 0 and text[index] not in "{};":
        index -= 1
    return text[index + 1 : void_index]


def _next_keyword(text: str, start: int) -> re.Match[str] | None:
    matches = [match for pattern in (_FOR, _WHILE, _DO) if (match := pattern.search(text, start))]
    if not matches:
        return None
    return min(matches, key=lambda item: item.start())


def _parse_loop(text: str, match: re.Match[str]) -> Loop | None:
    if match.re is _DO:
        return _parse_do(text, match.start())
    paren = text.find("(", match.end() - 1)
    close = matching_paren(text, paren) if paren >= 0 else None
    if close is None:
        return None
    header = text[paren : close + 1]
    body = _statement_span(text, close + 1)
    if body is None:
        return None
    return Loop(paren, close + 1, body[0], body[1], _soql_for_header(match, header))


def _soql_for_header(match: re.Match[str], header: str) -> bool:
    """True only for `for (Type name : [SELECT ...])`.

    A while condition and a C-style `for (init; test; step)` are ordinary
    headers, so a query there is a finding. The semicolon test is safe on
    cleaned source, where a semicolon inside a string has already been blanked.
    """
    return match.re is _FOR and ";" not in header and bool(_SOQL.search(header))


def _parse_do(text: str, start: int) -> Loop | None:
    body = _brace_body(text, start + 2)
    if body is None:
        return None
    header_start, header_end = start, start + 2
    after = _skip_space(text, body[1] + 1)
    if re.match(r"while\b", text[after:], re.IGNORECASE):
        paren = text.find("(", after)
        close = matching_paren(text, paren) if paren >= 0 else None
        if close is not None:
            header_start, header_end = paren, close + 1
    return Loop(header_start, header_end, body[0], body[1], False)


def _brace_body(text: str, index: int) -> tuple[int, int] | None:
    cursor = _skip_space(text, index)
    if cursor >= len(text) or text[cursor] != "{":
        return None
    close = matching_brace(text, cursor)
    if close is None:
        return None
    return cursor + 1, close


def _statement_span(text: str, index: int) -> tuple[int, int] | None:
    cursor = _skip_space(text, index)
    if cursor >= len(text):
        return None
    if text[cursor] == "{":
        close = matching_brace(text, cursor)
        if close is None:
            return None
        return cursor + 1, close
    return _until_semicolon(text, cursor)


def _until_semicolon(text: str, start: int) -> tuple[int, int] | None:
    depth_paren = 0
    depth_brace = 0
    for index in range(start, len(text)):
        char = text[index]
        if char == "(":
            depth_paren += 1
        elif char == ")":
            depth_paren -= 1
        elif char == "{":
            depth_brace += 1
        elif char == "}":
            depth_brace -= 1
        elif char == ";" and depth_paren == 0 and depth_brace == 0:
            return start, index
    return None


def _skip_space(text: str, index: int) -> int:
    while index < len(text) and text[index].isspace():
        index += 1
    return index


def _preceded_by(text: str, index: int, word: str) -> bool:
    prefix = text[:index].rstrip()
    return bool(re.search(rf"\b{word}$", prefix, re.IGNORECASE))


def _match(text: str, open_index: int, opener: str, closer: str) -> int | None:
    if open_index >= len(text) or text[open_index] != opener:
        return None
    depth = 0
    for index in range(open_index, len(text)):
        char = text[index]
        if char == opener:
            depth += 1
        elif char == closer:
            depth -= 1
            if depth == 0:
                return index
    return None
