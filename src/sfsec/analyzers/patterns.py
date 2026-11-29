"""Structural checks for the CODE rules. Regexes run on cleaned source.

String contents are blanked for checks whose signal is code (queries, DML, debug
arguments, sharing). Checks whose signal lives in a literal (endpoints, algorithms,
record ids, Visualforce attributes) keep string contents and drop comments only.
"""

from __future__ import annotations

import re
from typing import TypedDict

from sfsec.analyzers.source_cleaner import clean_source

_QUERY_CALL = re.compile(
    r"\b(?:Database\.(query|countQuery|getQueryLocator)|Search\.query)\s*\(",
    re.IGNORECASE,
)
_SOQL_BRACKET = re.compile(r"\[\s*(?:select|find)\b", re.IGNORECASE)
_DML_STMT = re.compile(r"\b(?:insert|update|delete|upsert|undelete)\s+[A-Za-z_]", re.IGNORECASE)
_DML_CALL = re.compile(r"\bDatabase\.(?:insert|update|delete|upsert|undelete)\s*\(", re.IGNORECASE)
_METHOD = re.compile(
    # The bound stops an unclosed annotation '(' from scanning the rest of the file.
    r"(?:@\w+\b(?:\s*\([^)]{0,2000}\))?\s*)*"
    r"(?:(?:public|private|protected|global|webservice)\s+)+"
    r"(?:(?:static|override|virtual|abstract|testmethod)\s+)*"
    r"(?:[\w.<>,\[\]]+\s+)*"
    r"(\w+)\s*\(([^;{}]*)\)\s*\{",
    re.IGNORECASE,
)
_ENTRY_NEAR = re.compile(
    r"@AuraEnabled\b|@RemoteAction\b|@InvocableMethod\b|\bwebservice\s+static\b",
    re.IGNORECASE,
)
_REST_RESOURCE = re.compile(r"@RestResource\b")
_ASSIGN = re.compile(r"\b([A-Za-z_]\w*)\s*(\+?=)\s*([^;]+);")
_IDENT = re.compile(r"\b[A-Za-z_]\w*\b")
_CALL = re.compile(r"\b[A-Za-z_]\w*\s*\(")
_ESCAPE = "string.escapesinglequotes"

_NOISE = frozenset(
    {
        "string",
        "integer",
        "decimal",
        "boolean",
        "blob",
        "id",
        "list",
        "map",
        "set",
        "new",
        "null",
        "true",
        "false",
        "database",
        "search",
        "accesslevel",
        "user_mode",
        "system",
        "test",
        "schema",
        "sobjecttype",
        "account",
        "contact",
        "user",
        "select",
        "from",
        "where",
        "and",
        "or",
        "not",
        "with",
        "security_enforced",
    }
)

_QUERY_ENFORCE = (
    "with user_mode",
    "with security_enforced",
    "security.stripinaccessible",
    "accesslevel.user_mode",
    "isaccessible(",
)
_DML_ENFORCE = (
    "as user",
    "accesslevel.user_mode",
    "iscreateable(",
    "isupdateable(",
    "isdeletable(",
)

_ID_RE = re.compile(r"\b(?:001|003|005|00e|012)[A-Za-z0-9]{12}(?:[A-Za-z0-9]{3})?\b")
_HTTP_ENDPOINT = re.compile(r"setEndpoint\s*\(\s*['\"]http://", re.IGNORECASE)
_DIGEST = re.compile(r"Crypto\.generateDigest\s*\(\s*['\"](MD5|SHA-?1)['\"]", re.IGNORECASE)
_MAC = re.compile(r"Crypto\.generateMac\s*\(\s*['\"]hmacMD5['\"]", re.IGNORECASE)
_DEBUG = re.compile(r"\bSystem\.debug\s*\(", re.IGNORECASE)
_SENSITIVE_NAME = re.compile(
    r"(?i)password|passwd|token|secret|ssn|creditcard|credit_card|authorization",
)
_PAGE_REF = re.compile(r"\bnew\s+PageReference\s*\(", re.IGNORECASE)
_GET_PARAMS = re.compile(r"getParameters\s*\(", re.IGNORECASE)
_VALIDATOR = re.compile(r"(?i)\b(?:validat\w*|allowlist|allow_list|sanitize\w*)\s*\(")

_ESCAPE_FALSE = re.compile(r"""(?i)\bescape\s*=\s*(['"])false\1""")
_PAGE_ACTION = re.compile(r"(?i)<apex:page\b[^>]*\baction\s*=")
_SCRIPT = re.compile(r"(?i)<script\b[^>]*>.*?</script>", re.DOTALL)
_MERGE = re.compile(r"\{!([^}]*)\}")
_ENCODED = re.compile(r"(?i)JS(?:INHTML)?ENCODE")

_DOM_SINKS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("innerHTML", re.compile(r"\.innerHTML\s*="), "medium"),
    ("outerHTML", re.compile(r"\.outerHTML\s*="), "medium"),
    ("insertAdjacentHTML", re.compile(r"\binsertAdjacentHTML\s*\("), "medium"),
    ("document.write", re.compile(r"\bdocument\.write\s*\("), "medium"),
    ("eval", re.compile(r"\beval\s*\("), "medium"),
    ("Function", re.compile(r"\bnew\s+Function\s*\("), "medium"),
    ("aura:unescapedHtml", re.compile(r"(?i)<aura:unescapedHtml\b"), "medium"),
    ("lwc:dom", re.compile(r"""(?i)\blwc:dom\s*=\s*(['"])manual\1"""), "info"),
)


class CodeHit(TypedDict):
    """One analyser match. ``start`` is an offset into the original source."""

    start: int
    kind: str
    severity: str
    detail: str


class _Method(TypedDict):
    signature_start: int
    body_start: int
    body_end: int
    name: str
    params: str


def soql_injection_hits(source: str) -> list[CodeHit]:
    """Dynamic SOQL/SOSL whose argument is built from a non-literal and not escaped."""
    cleaned = clean_source(source, language="apex")
    hits: list[CodeHit] = []
    for method in _methods(cleaned):
        tainted, clean = _taint(cleaned, method)
        body_start = method["body_start"]
        body = cleaned[body_start : method["body_end"]]
        for match in _QUERY_CALL.finditer(body):
            open_paren = body_start + match.end() - 1
            argument = _inside_parens(cleaned, open_paren)
            if not _argument_injected(argument, tainted, clean):
                continue
            hits.append(
                {
                    "start": body_start + match.start(),
                    "kind": "soql_injection",
                    "severity": "high",
                    "detail": match.group(0).strip(),
                }
            )
    return hits


def crud_hits(source: str) -> list[CodeHit]:
    """Queries and DML in entry-point methods that do not enforce user mode or FLS.

    Enforcement is looked for anywhere in the same method, with comments removed and
    string contents kept, so a ``WITH USER_MODE`` inside a query literal still counts.
    """
    cleaned = clean_source(source, language="apex", strings=True)
    kept = clean_source(source, language="apex", strings=False)
    methods = _methods(cleaned)
    class_is_rest = _REST_RESOURCE.search(cleaned) is not None
    hits: list[CodeHit] = []
    previous_end = 0
    for method in methods:
        preamble = cleaned[previous_end : method["signature_start"]]
        previous_end = method["body_end"]
        is_entry = (
            class_is_rest
            or _ENTRY_NEAR.search(preamble) is not None
            or _ENTRY_NEAR.search(cleaned[method["signature_start"] : method["body_start"]])
        )
        if not is_entry:
            continue
        region = kept[method["signature_start"] : method["body_end"]].lower()
        body = cleaned[method["body_start"] : method["body_end"]]
        base = method["body_start"]
        if not any(token in region for token in _QUERY_ENFORCE):
            for match in list(_SOQL_BRACKET.finditer(body)) + list(_QUERY_CALL.finditer(body)):
                hits.append(
                    {
                        "start": base + match.start(),
                        "kind": "crud_query",
                        "severity": "medium",
                        "detail": "query without user-mode or FLS enforcement",
                    }
                )
        if not any(token in region for token in _DML_ENFORCE):
            for match in list(_DML_STMT.finditer(body)) + list(_DML_CALL.finditer(body)):
                hits.append(
                    {
                        "start": base + match.start(),
                        "kind": "crud_dml",
                        "severity": "medium",
                        "detail": "DML without user mode or a create/update/delete check",
                    }
                )
    return hits


def hardcoded_id_hits(source: str) -> list[CodeHit]:
    """15- and 18-character ids with the prefixes the catalogue calls out."""
    kept = clean_source(source, language="apex", strings=False)
    return [
        {
            "start": match.start(),
            "kind": "record_id",
            "severity": "low",
            "detail": match.group(0),
        }
        for match in _ID_RE.finditer(kept)
    ]


def http_callout_hits(source: str) -> list[CodeHit]:
    """``setEndpoint`` calls whose literal URL is ``http://``."""
    kept = clean_source(source, language="apex", strings=False)
    return [
        {
            "start": match.start(),
            "kind": "http_callout",
            "severity": "medium",
            "detail": "setEndpoint http://",
        }
        for match in _HTTP_ENDPOINT.finditer(kept)
    ]


def debug_hits(source: str) -> list[CodeHit]:
    """``System.debug`` arguments that name a sensitive variable. String contents do not count."""
    cleaned = clean_source(source, language="apex", strings=True)
    hits: list[CodeHit] = []
    for match in _DEBUG.finditer(cleaned):
        argument = _inside_parens(cleaned, match.end() - 1)
        if _SENSITIVE_NAME.search(argument) is None:
            continue
        hits.append(
            {
                "start": match.start(),
                "kind": "debug_sensitive",
                "severity": "medium",
                "detail": "System.debug of a sensitive variable",
            }
        )
    return hits


def crypto_hits(source: str) -> list[CodeHit]:
    """MD5 and SHA-1 digests, and hmacMD5. SHA-256 is not a hit."""
    kept = clean_source(source, language="apex", strings=False)
    hits: list[CodeHit] = []
    for match in _DIGEST.finditer(kept):
        hits.append(
            {
                "start": match.start(),
                "kind": "weak_digest",
                "severity": "low",
                "detail": match.group(1),
            }
        )
    for match in _MAC.finditer(kept):
        hits.append(
            {
                "start": match.start(),
                "kind": "weak_mac",
                "severity": "low",
                "detail": "hmacMD5",
            }
        )
    return hits


def redirect_hits(source: str) -> list[CodeHit]:
    """``new PageReference`` fed by ``getParameters`` without a validation wrapper."""
    cleaned = clean_source(source, language="apex", strings=True)
    hits: list[CodeHit] = []
    for method in _methods(cleaned):
        tainted = _redirect_tainted(cleaned, method)
        body_start = method["body_start"]
        body = cleaned[body_start : method["body_end"]]
        for match in _PAGE_REF.finditer(body):
            argument = _inside_parens(cleaned, body_start + match.end() - 1)
            if _VALIDATOR.search(argument):
                continue
            absolute = body_start + match.start()
            if _GET_PARAMS.search(argument) or _expr_uses(argument, tainted):
                hits.append(
                    {
                        "start": absolute,
                        "kind": "open_redirect",
                        "severity": "medium",
                        "detail": "PageReference from a page parameter",
                    }
                )
    return hits


def visualforce_hits(markup: str) -> list[CodeHit]:
    """``escape="false"``, unencoded merges inside ``<script>``, and page ``action``."""
    kept = clean_source(markup, language="markup", strings=False)
    hits: list[CodeHit] = [
        {
            "start": match.start(),
            "kind": "escape_false",
            "severity": "high",
            "detail": 'escape="false"',
        }
        for match in _ESCAPE_FALSE.finditer(kept)
    ]
    for script in _SCRIPT.finditer(kept):
        for merge in _MERGE.finditer(script.group(0)):
            if _ENCODED.search(merge.group(1)):
                continue
            hits.append(
                {
                    "start": script.start() + merge.start(),
                    "kind": "script_merge",
                    "severity": "medium",
                    "detail": "merge field inside script without JSENCODE",
                }
            )
    for match in _PAGE_ACTION.finditer(kept):
        hits.append(
            {
                "start": match.start(),
                "kind": "page_action",
                "severity": "info",
                "detail": "apex:page action on load",
            }
        )
    return hits


def dom_hits(source: str, *, language: str) -> list[CodeHit]:
    """DOM XSS sinks. ``lwc:dom="manual"`` is info unless the same file also assigns innerHTML."""
    if language == "javascript":
        scanned = clean_source(source, language="javascript", strings=True)
    else:
        scanned = clean_source(source, language="markup", strings=False)
    found: list[CodeHit] = []
    for kind, pattern, severity in _DOM_SINKS:
        for match in pattern.finditer(scanned):
            found.append(
                {
                    "start": match.start(),
                    "kind": kind,
                    "severity": severity,
                    "detail": kind,
                }
            )
    if any(hit["kind"] == "innerHTML" for hit in found):
        for hit in found:
            if hit["kind"] == "lwc:dom":
                hit["severity"] = "medium"
                hit["detail"] = "lwc:dom manual combined with innerHTML"
    return found


def _methods(cleaned: str) -> list[_Method]:
    found: list[_Method] = []
    for match in _METHOD.finditer(cleaned):
        brace = match.end() - 1
        found.append(
            {
                "signature_start": match.start(),
                "body_start": brace + 1,
                "body_end": _brace_end(cleaned, brace),
                "name": match.group(1),
                "params": match.group(2),
            }
        )
    if found:
        return found
    if not cleaned.strip():
        return []
    return [
        {
            "signature_start": 0,
            "body_start": 0,
            "body_end": len(cleaned),
            "name": "",
            "params": "",
        }
    ]


def _brace_end(source: str, open_index: int) -> int:
    depth = 0
    for index in range(open_index, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return index + 1
    return len(source)


def _inside_parens(source: str, open_index: int) -> str:
    """Return the text inside the parentheses that open at ``open_index``."""
    if open_index >= len(source) or source[open_index] != "(":
        return ""
    depth = 0
    for index in range(open_index, len(source)):
        if source[index] == "(":
            depth += 1
        elif source[index] == ")":
            depth -= 1
            if depth == 0:
                return source[open_index + 1 : index]
    return source[open_index + 1 :]


def _paren_end(source: str, open_index: int) -> int:
    depth = 0
    for index in range(open_index, len(source)):
        if source[index] == "(":
            depth += 1
        elif source[index] == ")":
            depth -= 1
            if depth == 0:
                return index + 1
    return len(source)


def _taint(cleaned: str, method: _Method) -> tuple[set[str], set[str]]:
    tainted = _param_names(method["params"])
    clean: set[str] = set()
    body = cleaned[method["body_start"] : method["body_end"]]
    for match in _ASSIGN.finditer(body):
        name = match.group(1).lower()
        operator = match.group(2)
        expression = match.group(3)
        bad = _expression_tainted(expression, tainted, clean)
        if operator == "+=":
            bad = bad or name in tainted
        if bad:
            tainted.add(name)
            clean.discard(name)
        else:
            clean.add(name)
            tainted.discard(name)
    return tainted, clean


def _param_names(params: str) -> set[str]:
    names: set[str] = set()
    for part in params.split(","):
        token = part.strip().split()
        if not token:
            continue
        name = token[-1].strip()
        if name and name not in {"=", ";"}:
            names.add(name.lower())
    return names


def _expression_tainted(expression: str, tainted: set[str], clean: set[str]) -> bool:
    reduced = _strip_escaped(expression)
    if _CALL.search(reduced):
        return True
    identifiers = _identifiers(reduced)
    if not identifiers:
        return False
    if "+" in reduced:
        return any(name not in clean or name in tainted for name in identifiers)
    return any(name in tainted for name in identifiers)


def _argument_injected(argument: str, tainted: set[str], clean: set[str]) -> bool:
    """True when the call argument is built from a non-literal and is not escaped."""
    reduced = _strip_escaped(argument)
    if _CALL.search(reduced):
        return True
    identifiers = _identifiers(reduced)
    if not identifiers:
        return False
    if "+" in reduced:
        return any(name not in clean or name in tainted for name in identifiers)
    return any(name in tainted for name in identifiers)


def _identifiers(expression: str) -> list[str]:
    found: list[str] = []
    for match in _IDENT.finditer(expression):
        name = match.group(0).lower()
        if name in _NOISE:
            continue
        found.append(name)
    return found


def _strip_escaped(expression: str) -> str:
    """Replace ``String.escapeSingleQuotes(...)`` with a blank literal, repeatedly."""
    current = expression
    lowered = current.lower()
    while True:
        start = lowered.find(_ESCAPE)
        if start < 0:
            return current
        paren = current.find("(", start)
        if paren < 0:
            return current
        end = _paren_end(current, paren)
        current = current[:start] + "' '" + current[end:]
        lowered = current.lower()


def _redirect_tainted(cleaned: str, method: _Method) -> set[str]:
    """Variables in the method that were assigned from ``getParameters``."""
    tainted: set[str] = set()
    body = cleaned[method["body_start"] : method["body_end"]]
    if _GET_PARAMS.search(method["params"]):
        tainted |= _param_names(method["params"])
    for match in _ASSIGN.finditer(body):
        name = match.group(1).lower()
        expression = match.group(3)
        if _GET_PARAMS.search(expression) or _expr_uses(expression, tainted):
            tainted.add(name)
    return tainted


def _expr_uses(expression: str, names: set[str]) -> bool:
    return any(identifier in names for identifier in _identifiers(expression))
