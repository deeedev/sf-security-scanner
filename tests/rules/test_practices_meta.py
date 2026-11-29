"""The practices catalogue and the per-rule tests name the same ids."""

from __future__ import annotations

from pathlib import Path

from sfsec.engine.registry import all_rules
from sfsec.rules import load_rules


def test_every_practices_rule_is_named_in_a_practices_test() -> None:
    load_rules()
    root = Path(__file__).parent
    text = "\n".join(path.read_text(encoding="utf-8") for path in sorted(root.glob("test_practices_*.py")))
    missing = [rule.id for rule in all_rules() if rule.module == "practices" and rule.id not in text]
    assert missing == []
