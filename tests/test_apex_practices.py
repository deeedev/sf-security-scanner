"""Apex practice patterns: multi-line matches and the false positives the guide excludes."""

from __future__ import annotations

from pathlib import Path

from sfsec.analyzers.apex import is_test_class
from sfsec.analyzers.apex_practices import (
    debug_calls,
    dml_in_loops,
    dml_indexes,
    empty_catches,
    future_calls_in_loops,
    loops,
    matching_brace,
    matching_paren,
    methods_without_assert,
    see_all_data_true,
    soql_in_loops,
    trigger_index_zero,
    trigger_inline_logic,
)
from sfsec.analyzers.source_cleaner import clean_source
from tests.rules.practices_support import EDGE, assert_fail, assert_pass, cls, code_snapshot

_ROOT = Path(__file__).parent / "fixtures" / "source" / "practices"


def _clean(name: str) -> str:
    return clean_source((_ROOT / name).read_text(encoding="utf-8"), language="apex")


def test_multiline_soql_and_dml_inside_a_loop_match() -> None:
    source = _clean("soql_dml_loop.cls")
    assert soql_in_loops(source)
    assert dml_in_loops(source)


def test_soql_for_and_dml_after_a_loop_are_not_violations() -> None:
    assert not soql_in_loops(_clean("soql_for.cls"))
    assert not dml_in_loops(_clean("soql_for.cls"))
    after = _clean("dml_after.cls")
    assert not soql_in_loops(after)
    assert not dml_in_loops(after)


def test_future_call_inside_a_loop_matches_the_same_class() -> None:
    assert future_calls_in_loops(_clean("future_loop.cls"))
    other = "public class Other { public static void run(List<Id> ids) { for (Id i : ids) { ping(i); } } }"
    assert not future_calls_in_loops(clean_source(other, language="apex"))


def test_comment_only_catch_is_empty_and_a_real_body_is_not() -> None:
    assert empty_catches(_clean("empty_catch.cls"))
    kept = "public class Kept { void run() { try { Integer n = 1; } catch (Exception ex) { System.debug(ex); } } }"
    assert not empty_catches(clean_source(kept, language="apex"))


def test_see_all_data_true_and_tests_without_assertions() -> None:
    source = _clean("seealldata.cls")
    assert see_all_data_true(source)
    assert methods_without_assert(source)
    assert not see_all_data_true(_clean("assert_ok.cls"))
    assert not methods_without_assert(_clean("assert_ok.cls"))


def test_nested_do_while_and_inner_class_loops() -> None:
    nested = clean_source(
        "public class Edge { void run(List<Account> rows) { for (Account row : rows) { "
        "for (Contact child : row.Contacts) { insert child; } } } }",
        language="apex",
    )
    assert dml_in_loops(nested)
    inner = clean_source(
        "public class Outer { public class Inner { void run(List<Account> rows) { "
        "for (Account row : rows) { update row; } } } }",
        language="apex",
    )
    assert dml_in_loops(inner)
    do_while = clean_source(
        "public class Edge { void run() { do { Account row = [SELECT Id FROM Account LIMIT 1]; } "
        "while ([SELECT Id FROM Account].isEmpty() == false); } }",
        language="apex",
    )
    assert len(soql_in_loops(do_while)) == 2


def test_soql_in_a_loop_condition_and_database_calls() -> None:
    condition = clean_source(
        "public class Edge { void run() { while ([SELECT Id FROM Account LIMIT 1].isEmpty() == false) { } "
        "for (Integer i = 0; i < [SELECT COUNT() FROM Account]; i++) { } } }",
        language="apex",
    )
    assert len(soql_in_loops(condition)) == 2
    calls = clean_source(
        "public class Edge { void run(List<Account> rows) { for (Account row : rows) { "
        "Database.query('q'); Database.insert(row); Database.upsert(row); Database.delete(row); "
        "Database.merge(row, row); Database.undelete(row); EventBus.publish(row); } } }",
        language="apex",
    )
    assert soql_in_loops(calls)
    dml = dml_in_loops(calls)
    for token in (
        "Database.insert",
        "Database.upsert",
        "Database.delete",
        "Database.merge",
        "Database.undelete",
        "EventBus.publish",
    ):
        assert calls.find(token) in dml


def test_insert_count_and_dml_after_the_loop_do_not_match() -> None:
    named = clean_source(
        "public class Edge { void run(List<Account> rows) { Integer insertCount = 0; "
        "for (Account row : rows) { insertCount++; } } }",
        language="apex",
    )
    assert not dml_in_loops(named)
    assert not soql_in_loops(named)
    after = clean_source(
        "public class Edge { void run(List<Account> rows) { List<Account> pending = new List<Account>(); "
        "for (Account row : rows) { pending.add(row); } insert pending; } }",
        language="apex",
    )
    assert not dml_in_loops(after)


def test_soql_for_loop_nested_in_another_loop_is_not_a_violation() -> None:
    source = clean_source(
        "public class Edge { void run(List<Account> rows) { for (Account row : rows) { "
        "for (Contact child : [SELECT Id FROM Contact]) { } } } }",
        language="apex",
    )
    assert not soql_in_loops(source)


def test_future_paths_and_a_callout_annotation() -> None:
    source = clean_source(
        "public class Edge { @future(callout=true) public static void ping(Id i) {} "
        "void run(List<Id> ids) { Edge self = new Edge(); for (Id i : ids) { this.ping(i); Edge.ping(i); self.ping(i); } } }",
        language="apex",
    )
    assert len(future_calls_in_loops(source)) == 3
    other = clean_source(
        "public class Other { void run(List<Id> ids) { for (Id i : ids) { Edge.ping(i); } } }",
        language="apex",
    )
    assert not future_calls_in_loops(other)


def test_trigger_index_guard_still_matches_and_a_test_class_does_not_fail() -> None:
    guarded = clean_source(
        "public class Edge { void run() { if (Trigger.new.size() == 1) { Account row = Trigger.new[0]; } } }",
        language="apex",
    )
    assert trigger_index_zero(guarded)
    assert_fail("BPA-005", code_snapshot([cls(guarded)]), [("medium", (EDGE,))])
    test_class = "@IsTest private class Edge { @IsTest static void t() { Account row = Trigger.new[0]; } }"
    assert is_test_class(test_class)
    assert trigger_index_zero(clean_source(test_class, language="apex"))
    assert_pass("BPA-005", code_snapshot([cls(test_class)]))


def test_see_all_data_on_a_method_and_false_on_the_class() -> None:
    method = clean_source(
        "@IsTest private class Edge { @IsTest(SeeAllData=true) static void t() {} }",
        language="apex",
    )
    klass = clean_source(
        "@IsTest(SeeAllData=true) private class Edge { @IsTest static void t() {} }",
        language="apex",
    )
    disabled = clean_source(
        "@IsTest(SeeAllData=false) private class Edge { @IsTest(SeeAllData=false) static void t() {} }",
        language="apex",
    )
    assert see_all_data_true(method)
    assert see_all_data_true(klass)
    assert not see_all_data_true(disabled)


def test_assertion_helpers_and_every_assert_method() -> None:
    source = clean_source(
        "@IsTest private class Edge { "
        "static void assertAccount(Integer n) {} "
        "@IsTest static void equal() { Assert.areEqual(1, 1); } "
        "@IsTest static void notEqual() { Assert.areNotEqual(1, 2); } "
        "@IsTest static void truth() { Assert.isTrue(true); } "
        "@IsTest static void falsehood() { Assert.isFalse(false); } "
        "@IsTest static void empty() { Assert.isNull(null); } "
        "@IsTest static void present() { Assert.isNotNull(1); } "
        "@IsTest static void boom() { Assert.fail('no'); } "
        "@IsTest static void sys() { System.assert(true); } "
        "@IsTest static void sysEq() { System.assertEquals(1, 1); } "
        "@IsTest static void sysNe() { System.assertNotEquals(1, 2); } "
        "@IsTest static void helper() { assertAccount(1); } "
        "@IsTest static void missing() { Integer n = 1; } "
        "}",
        language="apex",
    )
    missed = methods_without_assert(source)
    assert len(missed) == 1
    assert "missing" in source[missed[0] : missed[0] + 20]


def test_empty_catch_comment_and_rethrow() -> None:
    comment = clean_source(
        "public class Edge { void run() { try { Integer n = 1; } catch (Exception ex) { // ignored\n } } }",
        language="apex",
    )
    block = clean_source(
        "public class Edge { void run() { try { Integer n = 1; } catch (Exception ex) { /* only */ } } }",
        language="apex",
    )
    rethrow = clean_source(
        "public class Edge { void run() { try { Integer n = 1; } catch (Exception ex) { throw ex; } } }",
        language="apex",
    )
    assert empty_catches(comment)
    assert empty_catches(block)
    assert not empty_catches(rethrow)


def test_unclosed_and_single_statement_loops_do_not_crash() -> None:
    assert loops("for (") == []
    assert loops("do insert a;") == []
    assert loops("do {") == []
    assert loops("for (Account a : rows) {") == []
    single = "for (Account a : rows) update foo(1);"
    assert dml_in_loops(single)
    assert not soql_in_loops("for (Integer i = 0; i < 1; i++)")
    assert dml_indexes("Account a = [SELECT Id FROM Account FOR UPDATE];") == []
    assert not dml_indexes("Integer insertCount = 1;")
    assert matching_paren("abc", 0) is None
    assert matching_paren("(", 0) is None
    assert matching_brace("do {", 3) is None
    assert empty_catches("catch (") == []
    assert empty_catches("catch (Exception e) e;") == []
    assert future_calls_in_loops("@future( public class Edge {}") == []
    assert future_calls_in_loops("@future void") == []
    assert methods_without_assert("@IsTest void run(") == []
    assert methods_without_assert("@IsTest static void run()") == []
    assert trigger_inline_logic("public class X {}") is None
    assert trigger_inline_logic("trigger T on Account") is None
    assert trigger_inline_logic("trigger T on Account (before insert) {") is None
    assert trigger_inline_logic("trigger T on Account (before insert) { if ( }") is None
    guarded = "trigger T on Account (before insert) { if (Trigger.isInsert == true) { Integer n = 1; } }"
    assert trigger_inline_logic(guarded) is not None


def test_debug_volume_and_trigger_shapes() -> None:
    assert len(debug_calls(_clean("debug.cls"))) == 11
    logic = _clean("trigger_logic.trigger")
    assert trigger_index_zero(logic)
    assert trigger_inline_logic(logic)
    handler = _clean("trigger_handler.trigger")
    assert not trigger_index_zero(handler)
    assert not trigger_inline_logic(handler)
    empty = clean_source("trigger AccountTrigger on Account (before insert) { }", language="apex")
    assert not trigger_inline_logic(empty)
