"""Apex practice patterns: multi-line matches and the false positives the guide excludes."""

from __future__ import annotations

from pathlib import Path

from sfsec.analyzers.apex_practices import (
    debug_calls,
    dml_in_loops,
    empty_catches,
    future_calls_in_loops,
    methods_without_assert,
    see_all_data_true,
    soql_in_loops,
    trigger_index_zero,
    trigger_inline_logic,
)
from sfsec.analyzers.source_cleaner import clean_source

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
