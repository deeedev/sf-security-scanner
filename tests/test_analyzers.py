"""Comment and string cleaning, and each code-pattern true positive and true negative."""

from __future__ import annotations

from pathlib import Path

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
from sfsec.analyzers.source_cleaner import clean_source, line_of

ROOT = Path(__file__).parent / "fixtures" / "source"


def _read(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def test_cleaner_preserves_offsets_and_newlines() -> None:
    source = "ab\ncd /* hide */\n"
    cleaned = clean_source(source, language="apex")
    assert len(cleaned) == len(source)
    assert cleaned.count("\n") == source.count("\n")
    number, snippet = line_of(source, source.index("cd"))
    assert number == 2
    assert snippet.startswith("cd")
    assert cleaned[source.index("hide")] == " "
    assert "hide" not in cleaned


def test_apex_strings_and_comments() -> None:
    source = "public with sharing class Ok {\n  // without sharing\n  String s = 'without sharing';\n  String q = 'it''s';\n}"
    cleaned = clean_source(source, language="apex")
    assert "without sharing" not in cleaned
    assert sharing_kind(cleaned) is None
    kept = clean_source(source, language="apex", strings=False)
    assert "without sharing" in kept
    assert "it's" not in kept
    assert "it''s" in kept


def test_javascript_templates_are_code_and_markup_keeps_slashes() -> None:
    script = "const label = `without ${1 + 2} sharing`;\n// innerHTML = value;\n"
    cleaned = clean_source(script, language="javascript")
    assert "without" not in cleaned
    assert "1 + 2" in cleaned
    markup = '<a href="http://example.test">x</a> <!-- escape="false" -->'
    kept = clean_source(markup, language="markup", strings=False)
    assert "http://example.test" in kept
    assert "escape" not in kept.split("-->", 1)[0] or 'escape="false"' not in kept


def test_soql_injection_samples() -> None:
    assert soql_injection_hits(_read("apex/injection_direct.cls"))
    assert not soql_injection_hits(_read("apex/injection_escaped.cls"))
    assert not soql_injection_hits(_read("apex/injection_binds.cls"))
    assert not soql_injection_hits(_read("apex/injection_comment.cls"))
    assert not soql_injection_hits(_read("apex/safe.cls"))
    assert soql_injection_hits(_read("apex/leak.cls"))


def test_crud_debug_crypto_http_id_and_redirect_samples() -> None:
    leak = _read("apex/leak.cls")
    safe = _read("apex/safe.cls")
    assert crud_hits(leak)
    assert not crud_hits(_read("apex/crud_safe.cls"))
    assert debug_hits(leak) and not debug_hits(safe)
    assert crypto_hits(leak) and not crypto_hits(safe)
    assert http_callout_hits(leak) and not http_callout_hits(safe)
    assert hardcoded_id_hits(leak) and not hardcoded_id_hits(safe)
    assert redirect_hits(leak) and not redirect_hits(safe)
    commented = "public class C { void x() { // req.setEndpoint('http://evil.example');\n } }"
    assert not http_callout_hits(commented)


def test_sharing_and_guest_entry_points() -> None:
    leak = clean_source(_read("apex/leak.cls"))
    safe = clean_source(_read("apex/safe.cls"))
    assert sharing_kind(leak) == "without_entry"
    assert has_entry_point(leak)
    assert sharing_kind(safe) is None
    assert guest_apex_issue(leak) == "critical"
    plain = clean_source("public without sharing class Quiet { public static void local() {} }")
    assert sharing_kind(plain) == "without_plain"
    assert guest_apex_issue(plain) == "critical"
    exposed = clean_source("public class Open { @AuraEnabled public static void go() {} }")
    assert guest_apex_issue(exposed) == "high"
    declared = clean_source("public with sharing class Closed { @AuraEnabled public static void go() {} }")
    assert guest_apex_issue(declared) is None
    assert sharing_kind(clean_source(_read("apex/no_sharing_string.cls"))) is None


def test_visualforce_and_dom_samples() -> None:
    vulnerable = visualforce_hits(_read("visualforce/vulnerable.page"))
    kinds = {hit["kind"] for hit in vulnerable}
    assert kinds == {"escape_false", "script_merge", "page_action"}
    assert not visualforce_hits(_read("visualforce/safe.page"))
    sinks = {hit["kind"] for hit in dom_hits(_read("lwc/vulnerable.js"), language="javascript")}
    assert sinks == {"innerHTML", "document.write", "eval", "Function"}
    assert not dom_hits(_read("lwc/safe.js"), language="javascript")
    manual = dom_hits(_read("lwc/vulnerable.html"), language="markup")
    assert manual == [{"start": manual[0]["start"], "kind": "lwc:dom", "severity": "info", "detail": "lwc:dom"}]
    assert manual[0]["severity"] == "info"
    combined = dom_hits(_read("lwc/manual_and_html.html"), language="markup")
    assert any(hit["kind"] == "lwc:dom" and hit["severity"] == "medium" for hit in combined)
    assert dom_hits(_read("aura/vulnerable.cmp"), language="markup")
    assert not dom_hits(_read("aura/safe.cmp"), language="markup")
