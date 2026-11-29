"""HTML, SARIF, CSV, Markdown, and diff rendering. No network."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import re
from pathlib import Path

from jsonschema import Draft4Validator, FormatChecker

from sfsec.engine.models import AffectedItem, Diff, DiffItem, Report, RuleResult, Severity, Status
from sfsec.engine.runner import analyze
from sfsec.report.console import render_console
from sfsec.report.csv_report import guard_cell, report_to_csv
from sfsec.report.diff_report import diff_to_json, render_diff_console
from sfsec.report.html_report import FILTER_SCRIPT, report_to_html
from sfsec.report.json_report import report_to_json
from sfsec.report.markdown_report import report_to_markdown
from sfsec.report.sarif_report import SECURITY_SEVERITY, artifact_uri, report_to_sarif
from sfsec.snapshot import load_snapshot
from sfsec.textsafe import script_json
from tests.report_samples import empty_report, sample_report
from tests.rules.harness import GENERATED, WHEN

ROOT = Path(__file__).parent
GOLDEN = ROOT / "fixtures" / "golden"
SCHEMA_PATH = ROOT / "fixtures" / "sarif-schema-2.1.0.json"
_VALIDATOR = Draft4Validator(json.loads(SCHEMA_PATH.read_text(encoding="utf-8")), format_checker=FormatChecker())


def _sarif(report: Report) -> dict[str, object]:
    payload = json.loads(report_to_sarif(report))
    errors = sorted(_VALIDATOR.iter_errors(payload), key=lambda error: list(error.absolute_path))
    assert not errors, f"{errors[0].json_path}: {errors[0].message}"
    return payload


def _html_script(html: str) -> str:
    match = re.search(r"<script>(.*)</script>", html, re.DOTALL)
    assert match is not None
    return match.group(1)


def test_practices_only_report_omits_the_security_score() -> None:
    snapshot = load_snapshot(ROOT / "fixtures" / "snapshots" / "insecure_org.json")
    report = analyze(snapshot, now=WHEN, generated_at=GENERATED, modules=["practices"])
    assert report.score is None
    assert report.summary is None
    payload = json.loads(report_to_json(report))
    assert payload["score"] is None
    assert payload["summary"] is None
    assert "security" not in payload["modules"]
    health = payload["modules"]["practices"]["score"]["overall"]
    assert health < 100
    markdown = report_to_markdown(report)
    assert markdown.startswith("# sfsec platform health report\n")
    assert "| Score |" not in markdown
    assert "| Coverage |" not in markdown
    assert "| Platform Health |" in markdown
    html = report_to_html(report)
    assert "Security category scores" not in html
    assert '<span class="muted">Security</span>' not in html
    assert 'id="categories"' not in html
    assert "Platform Health" in html
    assert f'aria-label="Platform Health {health} out of 100' in html
    shown = io.StringIO()
    render_console(report, stream=shown)
    assert "score:" not in shown.getvalue()
    assert "platform health:" in shown.getvalue()
    quiet = io.StringIO()
    render_console(report, quiet=True, stream=quiet)
    line = quiet.getvalue().strip()
    assert line.startswith(f"health={health} ")
    assert "score=" not in line
    properties = _sarif(report)["runs"][0]["properties"]
    assert properties == {}


def test_json_and_markdown_match_golden_files() -> None:
    report = sample_report()
    assert report_to_json(report) == (GOLDEN / "sample-report.json").read_text(encoding="utf-8")
    assert report_to_markdown(report) == (GOLDEN / "sample-report.md").read_text(encoding="utf-8")
    assert report_to_json(report) == report_to_json(report)


def test_markdown_empty_states_and_editions() -> None:
    production = report_to_markdown(empty_report(sandbox=False))
    assert "production" in production
    assert "sandbox" not in production
    assert "No unsuppressed findings." in production
    assert "Rules:" not in production
    unknown = report_to_markdown(empty_report(sandbox=None))
    assert "| Edition | unknown edition |" in unknown
    assert "production" not in unknown
    assert "sandbox" not in unknown


def test_csv_guards_formula_injection_and_blank_rows() -> None:
    assert guard_cell(None) == ""
    assert guard_cell("Leak") == "Leak"
    assert guard_cell("=1+1") == "'=1+1"
    assert guard_cell("+1") == "'+1"
    assert guard_cell("-1") == "'-1"
    assert guard_cell("@SUM(A1)") == "'@SUM(A1)"
    assert guard_cell("  =cmd") == "'  =cmd"
    assert guard_cell("\t+1") == "'\t+1"
    report = sample_report()
    poisoned = report.model_copy(deep=True)
    poisoned.results[0].findings[0].title = '=HYPERLINK("http://example.test")'
    poisoned.results[0].findings[0].remediation = "@SUM(A1)"
    poisoned.results[0].findings[0].affected = [
        AffectedItem(type="User", id="+005USER00000001", name="-ada", detail=" =cmd"),
    ]
    rows = list(csv.reader(io.StringIO(report_to_csv(poisoned))))
    assert rows[0] == [
        "rule_id",
        "severity",
        "category",
        "title",
        "status",
        "affected_type",
        "affected_id",
        "affected_name",
        "detail",
        "remediation",
        "module",
    ]
    title, affected_id, affected_name, detail, remediation = rows[1][3], rows[1][6], rows[1][7], rows[1][8], rows[1][9]
    assert title.startswith("'=")
    assert affected_id.startswith("'+")
    assert affected_name.startswith("'-")
    assert detail.startswith("'")
    assert remediation.startswith("'@")
    blank = [row for row in rows if row[0] == "PWD-009"]
    assert blank and blank[0][5:9] == ["", "", "", ""]
    for row in rows[1:]:
        for cell in row:
            stripped = cell.lstrip(" \t\r\n")
            if stripped and stripped[0] in "=+-@":
                assert cell.startswith("'")


def test_diff_console_and_json() -> None:
    diff = sample_report().diff
    assert diff is not None
    text = render_diff_console(diff)
    assert "new: 1" in text
    assert "resolved: 1" in text
    assert "unchanged: 2" in text
    assert "New findings:" in text
    assert "Resolved findings:" in text
    assert "1111111111111111" in text
    payload = json.loads(diff_to_json(diff))
    assert list(payload) == ["new", "resolved", "unchanged_count"]
    assert payload["unchanged_count"] == 2
    quiet = render_diff_console(Diff(new=[], resolved=[], unchanged_count=0))
    assert "new: 0" in quiet
    assert "New findings:" not in quiet
    assert "Resolved findings:" not in quiet


def test_html_is_offline_filterable_and_prints() -> None:
    html = report_to_html(sample_report())
    assert html.count("<script>") == 1
    assert html.count("</script>") == 1
    assert "<script src" not in html
    assert "<link " not in html
    assert "onclick=" not in html.lower()
    assert "onload=" not in html.lower()
    assert "javascript:" not in html.lower()
    assert "prefers-color-scheme: dark" in html
    assert "@media print" in html
    for element_id in (
        "filter-module",
        "filter-severity",
        "filter-category",
        "filter-status",
        "filter-search",
        "filter-empty",
        "summary",
        "categories",
        "findings",
        "not-evaluated",
        "metadata",
        "diff",
        "coverage-warning",
        "errors",
        "warnings",
    ):
        assert f'id="{element_id}"' in html
    assert "<details>" in html
    assert "Privileged Access" in html
    assert "Too many | admins" in html
    script = _html_script(html)
    digest = base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode("ascii")
    assert f"'sha256-{digest}'" in html
    assert "addEventListener" in script
    empty = report_to_html(empty_report(sandbox=False))
    assert "No findings." in empty
    assert "production" in empty
    assert "No category scores." in empty
    assert "Every selected rule was evaluated." in empty
    assert 'id="diff"' not in empty
    assert 'id="errors"' not in empty
    unknown = report_to_html(empty_report(sandbox=None))
    assert "unknown" in unknown
    odd = empty_report(sandbox=True)
    odd.summary = {"findings": "nope"}
    assert "width: 0.00%" in report_to_html(odd)
    odd.summary = {"findings": {"critical": "x", "high": 2, "medium": 0, "low": 0, "info": 0}}
    widths = report_to_html(odd)
    assert "width: 0.00%" in widths
    assert "width: 100.00%" in widths


def test_html_escapes_a_script_in_a_class_name() -> None:
    snapshot = load_snapshot(ROOT / "fixtures" / "snapshots" / "script_class.json")
    report = analyze(snapshot, now=WHEN, generated_at=GENERATED)
    code = next(result for result in report.results if result.rule_id == "CODE-001")
    assert code.status == Status.FAIL
    assert code.findings[0].affected[0].name == "<script>alert(1)</script>"
    html = report_to_html(report)
    assert html.count("<script>") == 1
    assert html.count("</script>") == 1
    assert html.count("</title>") == 1
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "&lt;/title&gt;" in html


def test_insecure_org_html_escapes_embedded_markup() -> None:
    snapshot = load_snapshot(ROOT / "fixtures" / "snapshots" / "insecure_org.json")
    html = report_to_html(analyze(snapshot, now=WHEN, generated_at=GENERATED))
    assert html.count("<script>") == 1
    assert html.count("</script>") == 1
    assert 'id="filter-search"' in html
    assert "prefers-color-scheme: dark" in html


def test_sarif_schema_severity_and_code_locations() -> None:
    payload = _sarif(sample_report())
    run = payload["runs"][0]
    assert run["tool"]["driver"]["name"] == "sfsec"
    rules = {rule["id"]: rule for rule in run["tool"]["driver"]["rules"]}
    assert rules["ZZZ-001"]["helpUri"].startswith("https://help.salesforce.com/")
    assert "helpUri" not in rules["PWD-009"]
    assert "helpUri" not in rules["CODE-099"]
    assert rules["CODE-099"]["defaultConfiguration"]["level"] == "note"
    by_fingerprint = {item["fingerprints"]["sfsecFingerprint"]: item for item in run["results"]}
    critical = by_fingerprint["1111111111111111"]
    assert critical["level"] == "error"
    assert critical["properties"]["security-severity"] == "9.5"
    assert critical["baselineState"] == "new"
    code = by_fingerprint["2222222222222222"]
    assert code["baselineState"] == "unchanged"
    physical = code["locations"][0]["physicalLocation"]
    assert physical["artifactLocation"]["uri"] == "force-app/main/default/classes/Leak.cls"
    assert physical["region"]["startLine"] == 1
    assert physical["region"]["sourceLanguage"] == "apex"
    assert "without sharing" in physical["region"]["snippet"]["text"]
    assert by_fingerprint["3333333333333333"]["level"] == "warning"
    assert by_fingerprint["3333333333333333"]["properties"]["security-severity"] == "5.5"
    assert "physicalLocation" not in by_fingerprint["3333333333333333"]["locations"][0]
    assert by_fingerprint["4444444444444444"]["level"] == "note"
    assert by_fingerprint["4444444444444444"]["properties"]["security-severity"] == "3.0"
    assert by_fingerprint["5555555555555555"]["properties"]["security-severity"] == "0.0"
    suppressed = by_fingerprint["6666666666666666"]
    assert suppressed["suppressions"][0]["kind"] == "external"
    assert "baselineState" not in suppressed
    assert set(SECURITY_SEVERITY) == {"critical", "high", "medium", "low", "info"}


def test_insecure_org_sarif_validates_and_points_at_source() -> None:
    snapshot = load_snapshot(ROOT / "fixtures" / "snapshots" / "insecure_org.json")
    payload = _sarif(analyze(snapshot, now=WHEN, generated_at=GENERATED))
    results = payload["runs"][0]["results"]
    code = [item for item in results if str(item["ruleId"]).startswith("CODE-")]
    assert code
    uris: list[str] = []
    for item in code:
        physical = [loc["physicalLocation"] for loc in item["locations"] if "physicalLocation" in loc]
        assert physical, item["ruleId"]
        uri = physical[0]["artifactLocation"]["uri"]
        assert uri.startswith("force-app/main/default/")
        assert physical[0]["region"]["startLine"] >= 1
        uris.append(uri)
    assert any(uri.endswith(".cls") for uri in uris)
    assert any(uri.endswith(".js") for uri in uris)


def test_sarif_location_edges() -> None:
    assert artifact_uri(AffectedItem(type="ApexClass", id="01p", name="Leak", detail=None)) == (
        "force-app/main/default/classes/Leak.cls"
    )
    assert artifact_uri(AffectedItem(type="ApexTrigger", id="01q", name="AccountTrigger", detail=None)).endswith(
        "/triggers/AccountTrigger.trigger"
    )
    assert artifact_uri(AffectedItem(type="ApexPage", id="066", name="Hello", detail=None)).endswith(
        "/pages/Hello.page"
    )
    assert artifact_uri(AffectedItem(type="ApexComponent", id="099", name="Box", detail=None)).endswith(
        "/components/Box.component"
    )
    assert artifact_uri(AffectedItem(type="AuraDefinition", id="0Ad", name="Example", detail=None)).endswith(
        "/aura/Example/Example.cmp"
    )
    lwc = artifact_uri(
        AffectedItem(type="LightningComponentResource", id="0Rd", name="lwc/vulnerable/vulnerable.js", detail=None)
    )
    assert lwc == "force-app/main/default/lwc/vulnerable/vulnerable.js"
    html = artifact_uri(
        AffectedItem(type="LightningComponentResource", id="0Rd", name="lwc/vulnerable/vulnerable.html", detail=None)
    )
    assert html is not None and html.endswith(".html")
    assert (
        artifact_uri(
            AffectedItem(type="LightningComponentResource", id="0Rd", name="force-app/../secret.js", detail=None)
        )
        == "force-app/secret.js"
    )
    encoded = artifact_uri(AffectedItem(type="ApexClass", id="01p", name="@oops", detail=None))
    assert encoded is not None and "%40oops.cls" in encoded
    assert (
        artifact_uri(AffectedItem(type="LightningComponentResource", id="0Rd", name=" / ", detail=None))
        == "force-app/main/default/lwc/unknown/unknown.js"
    )
    assert artifact_uri(AffectedItem(type="User", id="005", name="ada", detail=None)) is None

    def located(evidence: dict[str, object], *, detail: str | None, name: str, type_name: str = "ApexClass") -> dict:
        finding = (
            sample_report()
            .results[1]
            .findings[0]
            .model_copy(
                update={
                    "evidence": evidence,
                    "affected": [AffectedItem(type=type_name, id="01p", name=name, detail=detail)],
                    "suppression_reason": None,
                    "suppressed": False,
                }
            )
        )
        report = empty_report(sandbox=True)
        report.results = [RuleResult(rule_id="NOT-A-RULE", status=Status.FAIL, findings=[finding])]
        payload = _sarif(report)
        return payload["runs"][0]["results"][0]

    from_detail = located({"total": 1}, detail="line 9", name="Leak")
    assert from_detail["locations"][0]["physicalLocation"]["region"]["startLine"] == 9
    assert "ruleIndex" not in from_detail
    from_string = located({"line": "4", "snippet": "go()"}, detail=None, name="Leak")
    assert from_string["locations"][0]["physicalLocation"]["region"]["startLine"] == 4
    no_line = located({"line": True, "snippet": "   "}, detail="not a line", name="Leak")
    assert "region" not in no_line["locations"][0]["physicalLocation"]
    assert "region" not in located({"line": 0}, detail="line 0", name="Leak")["locations"][0]["physicalLocation"]
    stripped = located({"line": 2, "snippet": "a\x00b"}, detail=None, name="Leak")
    assert stripped["locations"][0]["physicalLocation"]["region"]["snippet"]["text"] == "ab"
    page = located(
        {"line": 3, "snippet": "<apex:page>"},
        detail=None,
        name="Hello",
        type_name="ApexPage",
    )
    assert page["locations"][0]["physicalLocation"]["region"]["sourceLanguage"] == "html"
    lwc_hit = located(
        {"line": 8, "snippet": "el.innerHTML = name"},
        detail=None,
        name="lwc/vulnerable/vulnerable.js",
        type_name="LightningComponentResource",
    )
    assert lwc_hit["locations"][0]["physicalLocation"]["region"]["sourceLanguage"] == "javascript"
    aura = located({"line": 1, "snippet": "<aura:component>"}, detail=None, name="Example", type_name="AuraDefinition")
    assert aura["locations"][0]["physicalLocation"]["region"]["sourceLanguage"] == "html"
    finding = sample_report().results[1].findings[0].model_copy(update={"suppressed": True, "suppression_reason": None})
    report = empty_report(sandbox=True)
    report.results = [RuleResult(rule_id="CODE-001", status=Status.FAIL, findings=[finding])]
    suppressed = _sarif(report)["runs"][0]["results"][0]
    assert suppressed["suppressions"][0]["justification"] == "suppressed by configuration"
    assert "baselineState" not in suppressed


def test_console_mentions_diff_and_unknown_org_type() -> None:
    buffer = io.StringIO()
    render_console(sample_report(), stream=buffer, paths=["/tmp/report.json"])
    text = buffer.getvalue()
    assert "sandbox" in text
    assert "diff: 1 new" in text
    assert "Not evaluated:" in text
    assert "Errors:" in text
    assert "warning:" in text
    assert "wrote /tmp/report.json" in text
    assert "PRIV-001" in text
    quiet = io.StringIO()
    render_console(sample_report(), quiet=True, stream=quiet)
    assert quiet.getvalue().strip().startswith("score=49 grade=F")
    unknown = io.StringIO()
    render_console(empty_report(sandbox=None), stream=unknown)
    assert "unknown" in unknown.getvalue()
    production = io.StringIO()
    render_console(empty_report(sandbox=False), stream=production)
    assert "production" in production.getvalue()


def test_search_text_is_bounded() -> None:
    report = sample_report().model_copy(deep=True)
    report.results[1].findings[0].summary = "A" * 13000
    html = report_to_html(report)
    values = re.findall(r'data-text="([^"]*)"', html)
    long = [value for value in values if "A" * 1000 in value]
    assert long
    assert all(len(value) <= 12000 for value in long)


def test_console_escapes_markup_and_strips_ansi() -> None:
    report = sample_report().model_copy(deep=True)
    report.meta.org_name = "[red]x[/red]\x1b[2J"
    report.warnings = ["[bold]boom[/bold]\x1b[31m"]
    buffer = io.StringIO()
    render_console(report, stream=buffer)
    text = buffer.getvalue()
    assert "[red]x[/red]" in text
    assert "[bold]boom[/bold]" in text
    assert "\x1b" not in text


def test_csv_guards_fullwidth_formula_characters_and_leading_breaks() -> None:
    assert guard_cell("\uff1dSUM(A1)") == "'\uff1dSUM(A1)"
    assert guard_cell("\uff0b1") == "'\uff0b1"
    assert guard_cell("\uff0d1") == "'\uff0d1"
    assert guard_cell("\uff20SUM") == "'\uff20SUM"
    assert guard_cell("\u3000=1") == "'\u3000=1"
    assert guard_cell("\r=1") == "'\r=1"
    assert guard_cell("\n=1") == "'\n=1"
    assert guard_cell("\tplain") == "'\tplain"


def test_markdown_escapes_links_images_html_mentions_and_tables() -> None:
    report = sample_report().model_copy(deep=True)
    payload = "[click](https://evil.example) ![img](x) <script> @octocat | next |"
    report.meta.org_name = payload
    report.results[0].findings[0].title = payload
    text = report_to_markdown(report)
    assert "[click](https://evil.example)" not in text
    assert "![img](" not in text
    assert "<script>" not in text
    assert "@octocat" not in text
    assert "@\u2060octocat" in text
    assert "| next |" not in text


def test_html_csp_matches_the_document_and_rejects_non_https_links() -> None:
    escaped = script_json("</script><!--\u2028\u2029&")
    assert "</" not in escaped
    assert "<!--" not in escaped
    assert "\u2028" not in escaped
    assert "\u2029" not in escaped
    assert "&" not in escaped
    report = sample_report().model_copy(deep=True)
    report.results[0].findings[0].title = "</script><!--\u2028"
    report.results[0].findings[0].references = [
        "https://help.salesforce.com/s/articleView",
        "http://evil.example",
        "javascript:alert(1)",
        "https://user:secret@help.salesforce.com/x",
    ]
    html = report_to_html(report)
    style = re.search(r"<style>(.*)</style>", html, re.DOTALL)
    assert style is not None
    style_digest = base64.b64encode(hashlib.sha256(style.group(1).encode("utf-8")).digest()).decode("ascii")
    assert f"style-src 'sha256-{style_digest}'" in html
    script = _html_script(html)
    assert script == FILTER_SCRIPT
    script_digest = base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode("ascii")
    assert f"script-src 'sha256-{script_digest}'" in html
    assert "unsafe-inline" not in html
    assert "img-src data:" in html
    assert "target=" not in html
    assert 'href="http://' not in html
    assert 'href="javascript:' not in html
    assert "user:secret" not in html
    assert "https://help.salesforce.com/s/articleView" in html
    assert html.count("<script>") == 1
    assert "\u2028" not in script


_SCORE_LEGEND = (
    '<p class="score-legend"><strong>0\u2013100</strong> is the category score. '
    "The letter is the grade: <strong>A</strong> 90+, <strong>B</strong> 80+, "
    "<strong>C</strong> 70+, <strong>D</strong> 60+, <strong>F</strong> below 60.</p>"
)


def _section(html: str, element_id: str) -> str:
    start = html.index(f'id="{element_id}"')
    end = html.find("<section", start)
    return html[start:] if end == -1 else html[start:end]


def test_html_score_cards_explain_the_number_and_the_grade() -> None:
    html = report_to_html(sample_report())
    categories = _section(html, "categories")
    health = _section(html, "platform-health")
    assert _SCORE_LEGEND in categories
    assert _SCORE_LEGEND in health
    assert categories.index("score-legend") < categories.index('class="cards"')
    assert health.index("score-legend") < health.index('class="cards"')
    practices = report_to_html(
        analyze(
            load_snapshot(ROOT / "fixtures" / "snapshots" / "insecure_org.json"),
            now=WHEN,
            generated_at=GENERATED,
            modules=["practices"],
        )
    )
    assert practices.count('class="score-legend"') == 1
    assert _SCORE_LEGEND in _section(practices, "platform-health")
    assert 'id="categories"' not in practices
    empty = report_to_html(empty_report(sandbox=False))
    assert _SCORE_LEGEND in _section(empty, "categories")
    assert "No category scores." in empty


def test_html_review_lists_gaps_severity_evidence_and_feedback() -> None:
    html = report_to_html(sample_report())
    assert 'id="review"' in html
    assert 'id="review-detail"' in html
    assert 'id="review-views"' in html
    assert "<h3>Feedback</h3>" in html
    assert "<h3>Evidence</h3>" in html
    assert "<h3>Severity</h3>" in html
    assert "No feedback." in html
    assert 'data-status="NOT_EVALUATED"' in html
    assert 'data-status="ERROR"' in html
    assert "dataset missing from snapshot" in html
    assert "No org evidence was collected because this check did not run." in html
    assert "Datasets: health_check." in html
    assert "ValueError: boom" in html
    assert "The check raised an error and did not produce a finding." in html
    assert "connect-src 'none'" in html
    assert "ArrowDown" in _html_script(html)
    assert html.index("PRIV-001") < html.index("USER-001") < html.index("CODE-099") < html.index("HC-001")


def test_sarif_encodes_spaces_and_adds_no_token_fields() -> None:
    uri = artifact_uri(AffectedItem(type="ApexClass", id="01p", name="has space", detail=None))
    assert uri is not None and "has%20space.cls" in uri
    blob = report_to_sarif(sample_report())
    assert "access_token" not in blob
    assert "Bearer " not in blob
    assert ".." not in artifact_uri(AffectedItem(type="ApexClass", id="01p", name="../secret", detail=None))


def test_diff_console_strips_ansi_from_titles() -> None:
    item = DiffItem(
        fingerprint="abcdef0123456789",
        rule_id="NET-003",
        title="[red]x[/red]\x1b[2J",
        severity=Severity.HIGH,
    )
    text = render_diff_console(Diff(new=[item], resolved=[], unchanged_count=0))
    assert "[red]x[/red]" in text
    assert "\x1b" not in text


def test_diff_item_row_uses_severity() -> None:
    item = DiffItem(fingerprint="abcdef0123456789", rule_id="NET-003", title="Cleartext", severity=Severity.HIGH)
    assert "high" in render_diff_console(Diff(new=[item], resolved=[], unchanged_count=0))
