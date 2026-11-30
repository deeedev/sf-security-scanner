"""Custom code rules. Managed package source is never in these datasets."""

from __future__ import annotations

from typing import Any

from sfsec.analyzers.apex import has_entry_point, is_test_class, issue_index, sharing_kind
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
from sfsec.analyzers.secrets import find_secrets, mask_line
from sfsec.analyzers.source_cleaner import clean_source, line_of
from sfsec.engine.models import AffectedItem, Severity
from sfsec.engine.rule import RuleContext, RuleOutcome, build_finding, registered, rule
from sfsec.rules.support import code_finding, failed, skip, source_units

_SHARING = (
    "https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/apex_classes_keywords_sharing.htm",
)
_INJECTION = (
    "https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/pages_security_tips_soql_injection.htm",
)
_CRUD = ("https://developer.salesforce.com/docs/atlas.en-us.apexcode.meta/apexcode/apex_classes_perms_enforcing.htm",)
_SECURE = (
    "https://developer.salesforce.com/docs/atlas.en-us.secure_coding_guide.meta/secure_coding_guide/"
    "secure_coding_guidelines.htm",
)
_VF = ("https://developer.salesforce.com/docs/atlas.en-us.pages.meta/pages/pages_security_tips_xss.htm",)
_CRYPTO = ("https://developer.salesforce.com/docs/atlas.en-us.apexref.meta/apexref/apex_classes_restful_crypto.htm",)
_API = ("https://help.salesforce.com/s/articleView?id=sf.code_apex_api.htm&type=5",)
_KIND_SEVERITY = {
    "without_entry": Severity.HIGH,
    "no_sharing_entry": Severity.MEDIUM,
    "without_plain": Severity.INFO,
}
_KIND_SUMMARY = {
    "without_entry": "without sharing class exposes an entry point",
    "no_sharing_entry": "entry-point class declares no sharing keyword",
    "without_plain": "without sharing class has no entry point",
}
_SEVERITY = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
}


@rule(
    id="CODE-001",
    title="Apex sharing keywords on entry points",
    category="Custom Code",
    severity=Severity.HIGH,
    requires=("apex_classes",),
    description=(
        "Classes declared without sharing that also expose an entry point run in "
        "system mode. Entry points with no sharing keyword are reported as medium. "
        "without sharing and no entry point is informational."
    ),
    risk=(
        "Callers of an Aura, REST, or invocable entry point inherit the class sharing "
        "mode. without sharing ignores record-level security for that request."
    ),
    remediation=(
        "Open the class in Setup > Custom Code > Apex Classes (or the DX project). "
        "Declare the class with sharing or inherited sharing, and enforce user mode "
        "on queries and DML. Do not leave without sharing on a class that has "
        "@AuraEnabled, webservice, @RestResource, @RemoteAction, or @InvocableMethod."
    ),
    references=_SHARING,
    tags=("apex", "sharing"),
)
def check_sharing(ctx: RuleContext) -> RuleOutcome:
    """Evaluate cleaned Apex so comments and strings do not count as sharing keywords."""
    units, outcome = _apex(ctx)
    if outcome is not None:
        return outcome
    findings = []
    for unit in units:
        if unit["dataset"] != "apex_classes":
            continue
        cleaned = clean_source(unit["text"], language="apex")
        kind = sharing_kind(cleaned)
        if kind is None:
            continue
        index = issue_index(cleaned, kind)
        line_number, snippet = line_of(unit["text"], index)
        findings.append(
            build_finding(
                registered("CODE-001"),
                summary=f"{unit['name']}: {_KIND_SUMMARY[kind]}",
                severity=_KIND_SEVERITY[kind],
                affected=[
                    AffectedItem(type="ApexClass", id=unit["id"], name=unit["name"], detail=f"line {line_number}")
                ],
                evidence={"total": 1, "line": line_number, "snippet": snippet, "kind": kind},
            )
        )
    return failed(findings)


@rule(
    id="CODE-002",
    title="Dynamic SOQL or SOSL built from a non-literal",
    category="Custom Code",
    severity=Severity.HIGH,
    requires=("apex_classes",),
    description=(
        "Database.query, countQuery, getQueryLocator, or Search.query whose argument is concatenated "
        "with a non-literal, or is a variable assigned from one, and is not wrapped in String.escapeSingleQuotes. "
        "Database.queryWithBinds is not a finding. Comments and string contents are blanked first."
    ),
    risk=(
        "A value from a parameter or a request can change the query and return or modify records the user should not "
        "reach."
    ),
    remediation=(
        "Open Setup > Custom Code > Apex Classes. Bind variables with Database.queryWithBinds or a :bind in a static "
        "query, "
        "or wrap the untrusted fragment in String.escapeSingleQuotes."
    ),
    references=_INJECTION,
    tags=("apex", "injection"),
)
def check_injection(ctx: RuleContext) -> RuleOutcome:
    """Dynamic SOQL or SOSL built from a non-literal."""
    return _scan(ctx, "CODE-002", soql_injection_hits, "dynamic query")


@rule(
    id="CODE-003",
    title="Entry-point Apex does not enforce CRUD or FLS",
    category="Custom Code",
    severity=Severity.MEDIUM,
    requires=("apex_classes",),
    description=(
        "SOQL or DML inside an @AuraEnabled, @RemoteAction, @InvocableMethod, webservice, or @RestResource method "
        "that does not use WITH USER_MODE, WITH SECURITY_ENFORCED, Security.stripInaccessible, AccessLevel.USER_MODE, "
        "isAccessible, as user, or an isCreateable/isUpdateable/isDeletable check in that method."
    ),
    risk=(
        "Entry points run for users who did not write the class. Without an enforcement keyword the class can ignore "
        "their permissions."
    ),
    remediation=(
        "Open Setup > Custom Code > Apex Classes. Add WITH USER_MODE to queries and as user to DML, "
        "or check isAccessible, isCreateable, isUpdateable, and isDeletable before the operation."
    ),
    references=_CRUD,
    tags=("apex", "fls"),
)
def check_crud(ctx: RuleContext) -> RuleOutcome:
    """Entry-point Apex does not enforce CRUD or FLS."""
    return _scan(ctx, "CODE-003", crud_hits, "missing CRUD/FLS enforcement")


@rule(
    id="CODE-004",
    title="Hardcoded secrets in org source",
    category="Custom Code",
    severity=Severity.HIGH,
    requires=(
        "apex_classes",
        "apex_triggers",
        "visualforce_pages",
        "visualforce_components",
        "aura_sources",
        "lwc_sources",
    ),
    description=(
        "Scans raw Apex, Visualforce, Aura, and LWC source for cloud tokens, private "
        "keys, bearer and Basic auth headers, credentials in request bodies, and assignments "
        "to password, secret, token, or API key variables. "
        "Reported values keep only the first four characters."
    ),
    risk=(
        "A secret in source is copied into every sandbox, git history, and debug log. "
        "Anyone who can read the class can use the credential."
    ),
    remediation=(
        "Remove the secret from source and rotate it at the provider. Store the new "
        "value in a Named Credential or an External Credential (Setup > Security > "
        "Named Credentials) and reference that from Apex. Do not commit the replacement."
    ),
    references=_SECURE,
    tags=("secrets",),
)
def check_secrets(ctx: RuleContext) -> RuleOutcome:
    """Use matches stored at collection. Scan the body only when that key is absent.

    A present ``secret_matches`` list, including an empty one, is authoritative.
    Fixtures collected before masking omit the key and are still scanned.
    """
    units = source_units(ctx)
    if not units:
        return skip("source was not collected")
    findings = []
    for unit in units:
        stored = _stored_matches(unit["record"])
        text = unit["text"]
        if stored is None:
            hits = find_secrets(text)
            if not hits:
                continue
            first = hits[0]
            line_number, snippet = line_of(text, first["start"])
            snippet = mask_line(snippet, [hit["secret"] for hit in hits])
            matches = [
                {"line": line_of(text, hit["start"])[0], "pattern": hit["pattern"], "masked": hit["masked"]}
                for hit in hits
            ]
        elif not stored:
            continue
        else:
            line_number = stored[0]["line"]
            snippet = _snippet_line(text, line_number)
            matches = stored
        if len(snippet) > 160:
            snippet = snippet[:157] + "..."
        findings.append(
            build_finding(
                registered("CODE-004"),
                summary=f"{unit['name']} contains {len(matches)} hardcoded secret(s)",
                affected=[
                    AffectedItem(type=unit["type"], id=unit["id"], name=unit["name"], detail=f"line {line_number}")
                ],
                evidence={"total": len(matches), "line": line_number, "snippet": snippet, "matches": matches},
            )
        )
    return failed(findings)


@rule(
    id="CODE-005",
    title="Hardcoded Salesforce record id",
    category="Custom Code",
    severity=Severity.LOW,
    requires=("apex_classes",),
    description=(
        "15- or 18-character ids in Apex whose key prefix is 001, 003, 005, 00e, or 012. "
        "Ids inside comments are ignored. Ids inside strings are reported."
    ),
    risk=(
        "A hardcoded id points at a row that does not exist in the next sandbox, or at a row the author did not "
        "mean to ship."
    ),
    remediation=(
        "Open Setup > Custom Code > Apex Classes. Replace the id with a query, a custom setting, or a custom metadata "
        "record."
    ),
    references=_SECURE,
    tags=("apex",),
)
def check_ids(ctx: RuleContext) -> RuleOutcome:
    """Hardcoded Salesforce record id."""
    return _scan(ctx, "CODE-005", hardcoded_id_hits, "hardcoded id")


@rule(
    id="CODE-006",
    title="Visualforce output is not encoded",
    category="Custom Code",
    severity=Severity.HIGH,
    requires=("visualforce_pages",),
    description=(
        'escape="false" is high. A merge field inside <script> without JSENCODE or JSINHTMLENCODE is medium. '
        "An apex:page action attribute is informational. HTML comments are ignored."
    ),
    risk=(
        "Unescaped output and a merge field inside a script are cross-site scripting. A page action runs on load and "
        "can be a CSRF target."
    ),
    remediation=(
        'Open Setup > Custom Code > Visualforce Pages. Remove escape="false", wrap script merges in JSENCODE, '
        "and review any apex:page action that changes data."
    ),
    references=_VF,
    tags=("visualforce",),
)
def check_visualforce(ctx: RuleContext) -> RuleOutcome:
    """Visualforce output is not encoded."""
    units = [unit for unit in source_units(ctx) if unit["dataset"] in {"visualforce_pages", "visualforce_components"}]
    if not any(unit["dataset"] == "visualforce_pages" for unit in source_units(ctx, ("visualforce_pages",))):
        pages = source_units(ctx, ("visualforce_pages",))
        if not pages and not units:
            return skip("source was not collected")
    if not units:
        return skip("source was not collected")
    return _hits(ctx, "CODE-006", units, visualforce_hits, "visualforce")


@rule(
    id="CODE-007",
    title="Aura or LWC DOM XSS sink",
    category="Custom Code",
    severity=Severity.MEDIUM,
    requires=("aura_sources", "lwc_sources"),
    description=(
        "innerHTML assignment, outerHTML, insertAdjacentHTML, document.write, eval, new Function, "
        'and aura:unescapedHtml are medium. lwc:dom="manual" is info unless the same file also assigns innerHTML.'
    ),
    risk="These sinks turn a value the component received into HTML or script in the user's browser.",
    remediation=(
        "Open the component in Setup > Custom Code > Lightning Components. "
        "Use text content or a framework expression instead of innerHTML, eval, or aura:unescapedHtml."
    ),
    references=_SECURE,
    tags=("lwc", "aura"),
)
def check_dom(ctx: RuleContext) -> RuleOutcome:
    """Aura or LWC DOM XSS sink."""
    units = [unit for unit in source_units(ctx) if unit["dataset"] in {"aura_sources", "lwc_sources"}]
    if not units:
        return skip("source was not collected")
    findings = []
    for unit in units:
        for hit in dom_hits(unit["text"], language=str(unit["language"])):
            findings.append(
                code_finding(
                    "CODE-007",
                    summary=f"{unit['name']}: {hit['detail']}",
                    type_name=unit["type"],
                    record_id=unit["id"],
                    name=unit["name"],
                    source=unit["text"],
                    start=hit["start"],
                    severity=_SEVERITY[hit["severity"]],
                    kind=hit["kind"],
                )
            )
    return failed(findings)


@rule(
    id="CODE-008",
    title="Apex callout uses an http:// endpoint",
    category="Custom Code",
    severity=Severity.MEDIUM,
    requires=("apex_classes",),
    description=(
        "setEndpoint calls whose literal argument starts with http://. https:// is not a finding. Comments are ignored."
    ),
    risk="The callout, including any credential it sends, is readable on the network.",
    remediation=(
        "Open Setup > Custom Code > Apex Classes and change setEndpoint to an https:// URL, "
        "or move the URL to a Named Credential under Setup > Security > Named Credentials."
    ),
    references=_SECURE,
    tags=("apex",),
)
def check_callouts(ctx: RuleContext) -> RuleOutcome:
    """Apex callout uses an http:// endpoint."""
    return _scan(ctx, "CODE-008", http_callout_hits, "http callout")


@rule(
    id="CODE-009",
    title="System.debug logs a sensitive variable",
    category="Custom Code",
    severity=Severity.MEDIUM,
    requires=("apex_classes",),
    description=(
        "System.debug arguments that reference a variable whose name contains password, token, secret, ssn, "
        "credit card, or authorization. The same words inside a string are not a finding."
    ),
    risk="Debug logs are readable by anyone with View Debug Logs, and they retain the value after the transaction.",
    remediation=(
        "Open Setup > Custom Code > Apex Classes and remove System.debug of secrets. Log an identifier, not the secret."
    ),
    references=_SECURE,
    tags=("apex",),
)
def check_debug(ctx: RuleContext) -> RuleOutcome:
    """System.debug logs a sensitive variable."""
    return _scan(ctx, "CODE-009", debug_hits, "debug of a sensitive variable")


@rule(
    id="CODE-010",
    title="Apex uses MD5 or SHA-1",
    category="Custom Code",
    severity=Severity.LOW,
    requires=("apex_classes",),
    description="Crypto.generateDigest of MD5 or SHA-1, or Crypto.generateMac of hmacMD5. SHA-256 is not a finding.",
    risk="MD5 and SHA-1 are practical to collide. A signature or a password hash built on them can be forged.",
    remediation=(
        "Open Setup > Custom Code > Apex Classes. Use Crypto.generateDigest with SHA256, or a MAC that is not hmacMD5."
    ),
    references=_CRYPTO,
    tags=("apex",),
)
def check_crypto(ctx: RuleContext) -> RuleOutcome:
    """Apex uses MD5 or SHA-1."""
    return _scan(ctx, "CODE-010", crypto_hits, "weak crypto")


@rule(
    id="CODE-011",
    title="PageReference built from a request parameter",
    category="Custom Code",
    severity=Severity.MEDIUM,
    requires=("apex_classes",),
    description=(
        "new PageReference whose argument comes from ApexPages.currentPage().getParameters() "
        "and is not passed through a method named validate, allowlist, or sanitize."
    ),
    risk="An open redirect sends the user to a site the attacker chose, using the Salesforce domain as the lure.",
    remediation=(
        "Open Setup > Custom Code > Apex Classes. Compare the parameter to a fixed path or an allowlist before "
        "constructing the PageReference."
    ),
    references=_SECURE,
    tags=("apex",),
)
def check_redirect(ctx: RuleContext) -> RuleOutcome:
    """PageReference built from a request parameter."""
    return _scan(ctx, "CODE-011", redirect_hits, "open redirect")


@rule(
    id="CODE-012",
    title="Entry-point class uses an Apex API version older than 45.0",
    category="Custom Code",
    severity=Severity.LOW,
    requires=("apex_classes",),
    description=(
        "Apex classes with an entry point whose ApiVersion is below 45.0. "
        "Classes without an entry point are not reported. Version 45.0 itself passes."
    ),
    risk="API versions before 45.0 keep older security behaviour for sharing, CSRF, and callouts.",
    remediation=(
        "Open Setup > Custom Code > Apex Classes, raise the API version to 45.0 or newer, and retest the entry points."
    ),
    references=_API,
    tags=("apex",),
)
def check_api_version(ctx: RuleContext) -> RuleOutcome:
    """Entry-point class uses an Apex API version older than 45.0."""
    units, outcome = _apex(ctx)
    if outcome is not None:
        return outcome
    findings = []
    for unit in units:
        if unit["dataset"] != "apex_classes":
            continue
        version = _version(unit["record"].get("ApiVersion"))
        if version is None or version >= 45.0:
            continue
        if not has_entry_point(clean_source(unit["text"], language="apex")):
            continue
        findings.append(
            code_finding(
                "CODE-012",
                summary=f"{unit['name']} is API version {version:g} and has an entry point",
                type_name="ApexClass",
                record_id=unit["id"],
                name=unit["name"],
                source=unit["text"],
                start=0,
                severity=Severity.LOW,
                kind="api_version",
            )
        )
    return failed(findings)


def _stored_matches(record: dict[str, Any]) -> list[dict[str, Any]] | None:
    """Return stored matches, or None when this snapshot predates masking."""
    if "secret_matches" not in record:
        return None
    raw = record.get("secret_matches")
    if not isinstance(raw, list):
        return []
    matches: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        pattern = item.get("pattern")
        line_number = item.get("line")
        masked = item.get("masked")
        if isinstance(pattern, str) and isinstance(line_number, int) and isinstance(masked, str):
            matches.append({"pattern": pattern, "line": line_number, "masked": masked})
    return matches


def _snippet_line(source: str, line_number: int) -> str:
    lines = source.splitlines()
    if line_number < 1 or line_number > len(lines):
        return ""
    return lines[line_number - 1].strip()


def _apex(ctx: RuleContext) -> tuple[list[dict[str, Any]], RuleOutcome | None]:
    units = [unit for unit in source_units(ctx) if unit["dataset"] in {"apex_classes", "apex_triggers"}]
    classes = [unit for unit in units if unit["dataset"] == "apex_classes"]
    if not classes:
        return [], skip("apex source was not collected")
    return units, None


def _scan(ctx: RuleContext, rule_id: str, detector: Any, label: str) -> RuleOutcome:
    units, outcome = _apex(ctx)
    if outcome is not None:
        return outcome
    return _hits(ctx, rule_id, units, detector, label)


_SKIP_TEST_CLASSES = frozenset({"CODE-002", "CODE-003", "CODE-009"})


def _hits(ctx: RuleContext, rule_id: str, units: list[dict[str, Any]], detector: Any, label: str) -> RuleOutcome:
    del ctx, label
    findings = []
    for unit in units:
        if rule_id in _SKIP_TEST_CLASSES and unit["dataset"] == "apex_classes" and is_test_class(unit["text"]):
            continue
        for hit in detector(unit["text"]):
            findings.append(
                code_finding(
                    rule_id,
                    summary=f"{unit['name']}: {hit['detail']}",
                    type_name=unit["type"],
                    record_id=unit["id"],
                    name=unit["name"],
                    source=unit["text"],
                    start=hit["start"],
                    severity=_SEVERITY[hit["severity"]],
                    kind=hit["kind"],
                )
            )
    return failed(findings)


def _version(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None
