"""The practices catalogue and the per-rule tests name the same ids."""

from __future__ import annotations

from pathlib import Path

from sfsec.engine.registry import all_rules
from sfsec.rules import load_rules

_INDEX = "https://developer.salesforce.com/docs/atlas.en-us.api_tooling.meta/api_tooling/"
_URL_TAIL = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~/")


def test_every_practices_rule_is_named_in_a_practices_test() -> None:
    load_rules()
    root = Path(__file__).parent
    text = "\n".join(path.read_text(encoding="utf-8") for path in sorted(root.glob("test_practices_*.py")))
    missing = [rule.id for rule in all_rules() if rule.module == "practices" and rule.id not in text]
    assert missing == []


def test_every_practices_reference_is_in_the_research_note() -> None:
    load_rules()
    research = (
        Path(__file__).resolve().parents[2].joinpath("docs", "BEST_PRACTICES_RESEARCH.md").read_text(encoding="utf-8")
    )
    missing: list[str] = []
    for rule in all_rules():
        if rule.module != "practices":
            continue
        for url in rule.references:
            assert url != _INDEX
            assert not url.rstrip("/").endswith("/api_tooling")
            if not _cited(research, url):
                missing.append(f"{rule.id} {url}")
    assert missing == []


def _cited(text: str, url: str) -> bool:
    """True when url is its own citation, not a prefix of a longer page."""
    start = 0
    while True:
        index = text.find(url, start)
        if index < 0:
            return False
        after = index + len(url)
        if after >= len(text) or text[after] not in _URL_TAIL:
            return True
        start = after
