"""Read-only Salesforce REST client.

The transport allows GET, plus POST only to /services/Soap/m/<version> when the body
operation is listMetadata, readMetadata, or describeMetadata. SOQL must start with SELECT.
``get()`` also restricts GET to a path allowlist. Query and describe calls, and the
``nextRecordsUrl`` pages they follow, use the same-origin check but not that allowlist.
An absolute URL is sent only when it is https and its host and port are the instance
URL, so the access token never leaves that host.
"""

from __future__ import annotations

import os
import random
import re
import ssl
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from xml.sax.saxutils import escape

import httpx

from sfsec.auth import Credentials
from sfsec.client.metadata_soap import (
    ALLOWED_SOAP_OPERATIONS,
    MAX_XML_BYTES,
    build_envelope,
    describe_metadata_body,
    list_metadata_body,
    list_records,
    parse_soap_response,
    read_metadata_body,
    read_records,
    soap_operation,
)
from sfsec.errors import ConfigError, DailyApiLimitExceeded, ReadOnlyViolation, SalesforceApiError
from sfsec.logging import get_logger
from sfsec.scrub import scrub_text

logger = get_logger("sfsec.client")

SOAP_PATH_RE = re.compile(r"^/services/Soap/m/\d+\.\d+$")
GET_ALLOW_RE = re.compile(
    r"^/services/data/?$"
    r"|^/services/data/v\d+\.\d+/limits$"
    r"|^/services/data/v\d+\.\d+/sobjects$"
    r"|^/services/data/v\d+\.\d+/sobjects/[^/]+/describe$"
    r"|^/services/data/v\d+\.\d+/tooling/sobjects$"
    r"|^/services/data/v\d+\.\d+/tooling/sobjects/[^/]+/describe$"
)
SELECT_RE = re.compile(r"select\b", re.IGNORECASE)
RETRY_STATUS = frozenset({429, 502, 503, 504})
DESCRIBE_NONE_CODES = frozenset({"NOT_FOUND", "INVALID_TYPE", "INVALID_FIELD", "NOT_FOUND_IN_DESCRIBE"})
READ_CHUNK = 10


@dataclass
class MetadataReadResult:
    """Records from readMetadata plus the full names whose read failed.

    ``failure_codes`` maps each failed full name to the Salesforce error code.
    A failed chunk is retried one name at a time, so one bad name does not drop
    the other names in that chunk.
    """

    records: list[dict[str, Any]]
    failed_names: list[str]
    error: SalesforceApiError | None = None
    failure_codes: dict[str, str] = field(default_factory=dict)


class QueryResult:
    """Pages of records plus the totalSize from the last page (COUNT uses the first page)."""

    def __init__(self, records: list[dict[str, Any]], total_size: int | None, truncated: bool) -> None:
        self.records = records
        self.total_size = total_size
        self.truncated = truncated


class SalesforceClient:
    """HTTP client bound to one org. Retries are bounded and the token can be refreshed once per request."""

    def __init__(
        self,
        credentials: Credentials,
        *,
        refresh: Callable[[Credentials], Credentials] | None = None,
        sleeper: Callable[[float], None] | None = None,
        rng: random.Random | None = None,
        max_retries: int = 4,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.credentials = credentials
        self.api_version = credentials.api_version
        self._refresh = refresh
        self._sleeper = sleeper or _default_sleep
        self._rng: random.Random = rng or random.Random()  # noqa: S311
        self.max_retries = max_retries
        self.api_calls = 0
        self.daily_limit_exhausted = False
        self._lock = threading.Lock()
        self._refresh_lock = threading.Lock()
        self._verify = tls_context()
        self._describe_cache: dict[tuple[bool, str], tuple[dict[str, Any] | None, str | None]] = {}
        self._metadata_describe: dict[str, Any] | None = None
        # Reject a non-https instance before the bearer token is attached to a client.
        self._instance = _require_https_instance(credentials.instance_url)
        self._origin = _url_origin(self._instance)
        timeout = httpx.Timeout(120.0, connect=10.0)
        kwargs: dict[str, Any] = {
            "base_url": str(self._instance).rstrip("/"),
            "headers": {
                "Authorization": f"Bearer {credentials.reveal_token()}",
                "Accept": "application/json",
            },
            "timeout": timeout,
            "follow_redirects": False,
            "verify": self._verify,  # ssl.SSLContext; never False
            "trust_env": True,
        }
        if transport is not None:
            kwargs["transport"] = transport
        self._http = httpx.Client(**kwargs)

    def close(self) -> None:
        """Close the underlying HTTP client."""
        self._http.close()

    def __enter__(self) -> SalesforceClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def set_api_version(self, version: str) -> None:
        """Switch REST and SOAP paths after version negotiation."""
        if not re.fullmatch(r"\d+\.\d+", version):
            raise ValueError(f"invalid API version {version}")
        self.api_version = version
        self._describe_cache.clear()
        self._metadata_describe = None

    def get(self, path: str) -> Any:
        """GET a whitelisted read endpoint and return JSON."""
        normalized = _path_only(path)
        if not GET_ALLOW_RE.match(normalized):
            raise ReadOnlyViolation(f"GET {normalized} is not a whitelisted read endpoint")
        response = self._request("GET", path)
        return _decode_json(response, self._secrets())

    def limits(self) -> dict[str, Any]:
        """GET /limits. The result is the raw limits map."""
        payload = self.get(f"/services/data/v{self.api_version}/limits")
        if not isinstance(payload, dict):
            raise SalesforceApiError(500, "LIMITS", "limits response was not an object")
        return payload

    def query(self, soql: str, *, cap: int | None = None) -> list[dict[str, Any]]:
        """REST query with nextRecordsUrl pagination. Stops after cap records."""
        return self.execute_query(soql, tooling=False, cap=cap).records

    def tooling_query(self, soql: str, *, cap: int | None = None) -> list[dict[str, Any]]:
        """Tooling query with the same pagination rules as query()."""
        return self.execute_query(soql, tooling=True, cap=cap).records

    def execute_query(self, soql: str, *, tooling: bool = False, cap: int | None = None) -> QueryResult:
        """Query and report whether the cap discarded further rows."""
        return self._query(soql, tooling=tooling, cap=cap)

    def query_count(self, soql: str, *, tooling: bool = False) -> int:
        """Run SELECT COUNT() and return totalSize. Does not follow nextRecordsUrl."""
        _assert_select(soql)
        path = self._query_path(tooling)
        payload = self._get_json(path, params={"q": soql})
        total = payload.get("totalSize", 0)
        if isinstance(total, int) and not isinstance(total, bool):
            return total
        return 0

    def describe(self, sobject: str, tooling: bool = False) -> dict[str, Any] | None:
        """Describe an sObject. None when the object is missing or not visible."""
        body, _reason = self.describe_with_reason(sobject, tooling=tooling)
        return body

    def describe_with_reason(self, sobject: str, tooling: bool = False) -> tuple[dict[str, Any] | None, str | None]:
        """Describe, cached per run. The reason is set when the body is None."""
        key = (tooling, sobject)
        with self._lock:
            cached = self._describe_cache.get(key)
        if cached is not None:
            return cached
        prefix = "tooling/sobjects" if tooling else "sobjects"
        path = f"/services/data/v{self.api_version}/{prefix}/{sobject}/describe"
        result: tuple[dict[str, Any] | None, str | None]
        try:
            payload = self._get_json(path)
        except SalesforceApiError as exc:
            if exc.status in {400, 403, 404} or exc.error_code in DESCRIBE_NONE_CODES:
                result = (None, f"{exc.error_code}: {exc.message}")
            else:
                raise
        else:
            result = (payload, None) if isinstance(payload, dict) else (None, "describe response was not an object")
        with self._lock:
            self._describe_cache[key] = result
        return result

    def describe_global(self, tooling: bool = False) -> dict[str, Any] | None:
        """GET the sObject list. None when the call is not permitted."""
        prefix = "tooling/sobjects" if tooling else "sobjects"
        path = f"/services/data/v{self.api_version}/{prefix}"
        try:
            payload = self.get(path)
        except SalesforceApiError as exc:
            if exc.status in {400, 403, 404}:
                return None
            raise
        if isinstance(payload, dict):
            return payload
        return None

    def metadata_list(self, types: list[dict[str, str]]) -> list[dict[str, Any]]:
        """listMetadata. Each item is {"type": ..., "folder": optional}."""
        if not types:
            return []
        body = self._soap("listMetadata", list_metadata_body(types))
        return list_records(body)

    def metadata_read(self, metadata_type: str, full_names: list[str]) -> list[dict[str, Any]]:
        """readMetadata in chunks of 10. Raises when every chunk fails."""
        detailed = self.metadata_read_detailed(metadata_type, full_names)
        if detailed.error is not None and not detailed.records:
            raise detailed.error
        return detailed.records

    def metadata_read_detailed(self, metadata_type: str, full_names: list[str]) -> MetadataReadResult:
        """readMetadata per chunk of 10. A failed chunk is retried one full name at a time."""
        records: list[dict[str, Any]] = []
        failed: list[str] = []
        codes: dict[str, str] = {}
        error: SalesforceApiError | None = None
        for start in range(0, len(full_names), READ_CHUNK):
            chunk = full_names[start : start + READ_CHUNK]
            got, bad, chunk_error = self._read_metadata_names(metadata_type, chunk)
            records.extend(got)
            for name, code in bad:
                failed.append(name)
                codes[name] = code
            if chunk_error is not None:
                error = chunk_error
        return MetadataReadResult(records=records, failed_names=failed, error=error, failure_codes=codes)

    def _read_metadata_names(
        self, metadata_type: str, full_names: list[str]
    ) -> tuple[list[dict[str, Any]], list[tuple[str, str]], SalesforceApiError | None]:
        """Read these names. On failure of more than one name, retry each name alone."""
        try:
            body = self._soap("readMetadata", read_metadata_body(metadata_type, full_names))
        except SalesforceApiError as exc:
            if len(full_names) <= 1:
                code = exc.error_code or "UNKNOWN"
                if not full_names:
                    return [], [], exc
                return [], [(full_names[0], code)], exc
            records: list[dict[str, Any]] = []
            failed: list[tuple[str, str]] = []
            last: SalesforceApiError = exc
            for name in full_names:
                got, bad, one_error = self._read_metadata_names(metadata_type, [name])
                records.extend(got)
                failed.extend(bad)
                if one_error is not None:
                    last = one_error
            return records, failed, last
        return read_records(body), [], None

    def describe_metadata(self) -> dict[str, Any]:
        """describeMetadata, cached for the run. Used by doctor, not by data queries."""
        if self._metadata_describe is not None:
            return self._metadata_describe
        self._metadata_describe = self._soap("describeMetadata", describe_metadata_body(self.api_version))
        return self._metadata_describe

    def _query(self, soql: str, *, tooling: bool, cap: int | None) -> QueryResult:
        _assert_select(soql)
        path: str | None = self._query_path(tooling)
        params: dict[str, str] | None = {"q": soql}
        records: list[dict[str, Any]] = []
        total_size: int | None = None
        truncated = False
        while path:
            payload = self._get_json(path, params=params)
            params = None
            page = payload.get("records") or []
            if isinstance(page, list):
                records.extend(item for item in page if isinstance(item, dict))
            total = payload.get("totalSize")
            if isinstance(total, int) and not isinstance(total, bool):
                total_size = total
            if cap is not None and len(records) > cap:
                truncated = True
                records = records[:cap]
                break
            done = bool(payload.get("done", True))
            next_url = payload.get("nextRecordsUrl")
            if done or not isinstance(next_url, str) or not next_url:
                break
            path = next_url
        return QueryResult(records=records, total_size=total_size, truncated=truncated)

    def _get_json(self, path: str, params: dict[str, str] | None = None) -> dict[str, Any]:
        response = self._request("GET", path, params=params)
        payload = _decode_json(response, self._secrets())
        if not isinstance(payload, dict):
            raise SalesforceApiError(response.status_code, "BAD_RESPONSE", "expected a JSON object")
        return payload

    def _soap(self, operation: str, inner_xml: str) -> dict[str, Any]:
        if operation not in ALLOWED_SOAP_OPERATIONS:
            raise ReadOnlyViolation(f"SOAP operation {operation} is not allowed")
        path = f"/services/Soap/m/{self.api_version}"
        content = build_envelope(operation, self.credentials.reveal_token(), inner_xml)
        response = self._request(
            "POST",
            path,
            content=content,
            headers={"Content-Type": "text/xml; charset=UTF-8", "SOAPAction": '""'},
        )
        if len(response.content) > MAX_XML_BYTES:
            raise SalesforceApiError(500, "SOAP_PARSE", "metadata response exceeds the 8 MiB size cap")
        return parse_soap_response(response.content)

    def _request(
        self,
        method: str,
        path: str,
        *,
        content: bytes | None = None,
        headers: dict[str, str] | None = None,
        params: dict[str, str] | None = None,
        _auth_retry: bool = False,
    ) -> httpx.Response:
        self._enforce(method, path, content)
        attempt = 0
        while True:
            try:
                response = self._http.request(
                    method,
                    path,
                    content=content,
                    headers=headers,
                    params=params,
                )
            except httpx.TransportError as exc:
                if attempt >= self.max_retries:
                    raise SalesforceApiError(0, "CONNECTION_ERROR", self._scrub(str(exc))) from exc
                self._sleeper(self._backoff(attempt))
                attempt += 1
                continue
            with self._lock:
                self.api_calls += 1
            logger.debug("salesforce %s %s -> %s", method.upper(), _path_only(path), response.status_code)
            if response.status_code == 401 and not _auth_retry:
                previous = self.credentials.reveal_token()
                self._refresh_token(previous)
                updated = content
                current = self.credentials.reveal_token()
                if updated and previous and previous != current:
                    updated = updated.replace(previous.encode("utf-8"), escape(current).encode("utf-8"))
                return self._request(
                    method,
                    path,
                    content=updated,
                    headers=headers,
                    params=params,
                    _auth_retry=True,
                )
            if self._is_daily_limit(response):
                self.daily_limit_exhausted = True
                raise DailyApiLimitExceeded(self._error_message(response))
            fault = _soap_fault_error(response, self._secrets())
            if fault is not None:
                raise fault
            if _should_retry(response):
                if attempt >= self.max_retries:
                    raise self._to_error(response)
                self._sleeper(self._backoff(attempt))
                attempt += 1
                continue
            if response.status_code >= 400:
                raise self._to_error(response)
            return response

    def _enforce(self, method: str, path: str, content: bytes | None) -> None:
        self._assert_same_origin(path)
        verb = method.upper()
        path_only = _path_only(path)
        if verb == "GET":
            return
        if verb != "POST":
            raise ReadOnlyViolation(f"{verb} is not allowed")
        if not SOAP_PATH_RE.match(path_only):
            raise ReadOnlyViolation(f"POST {path_only} is not allowed")
        operation = soap_operation(content)
        if operation is None:
            raise ReadOnlyViolation("SOAP Body must contain exactly one operation")
        if operation not in ALLOWED_SOAP_OPERATIONS:
            raise ReadOnlyViolation(f"SOAP operation {operation} is not allowed")

    def _assert_same_origin(self, raw: str) -> None:
        """Refuse any absolute URL whose scheme, host, or port is not the instance.

        Relative paths stay on the client base URL. A URL that carries a host
        (including a protocol-relative URL) is checked before the request is
        built, so the Authorization header cannot be attached to another host.
        """
        try:
            target = httpx.URL(raw)
        except httpx.InvalidURL as exc:
            raise ReadOnlyViolation("request URL is not valid") from exc
        if not target.is_absolute_url and not target.host:
            return
        if target.scheme != "https" or not target.host:
            raise ReadOnlyViolation("request URL must use https on the instance host")
        if _url_origin(target) != self._origin:
            raise ReadOnlyViolation("request URL host does not match the instance URL")

    def _refresh_token(self, failed_token: str) -> None:
        """Refresh at most once. Other workers blocked on the lock reuse the new token."""
        with self._refresh_lock:
            if self.credentials.reveal_token() != failed_token:
                return
            if self._refresh is None:
                raise SalesforceApiError(401, "INVALID_SESSION_ID", "session expired")
            try:
                refreshed = self._refresh(self.credentials)
            except Exception as exc:
                raise SalesforceApiError(401, "INVALID_SESSION_ID", self._scrub(str(exc))) from exc
            self.credentials = refreshed
            self._http.headers["Authorization"] = f"Bearer {refreshed.reveal_token()}"
            logger.debug("refreshed salesforce session after HTTP 401")

    def _backoff(self, attempt: int) -> float:
        power = 0.5 * (2.0**attempt)
        base = 8.0 if power > 8.0 else power
        return base + (self._rng.random() * 0.25 * base)

    def _is_daily_limit(self, response: httpx.Response) -> bool:
        code, message = _error_parts(response)
        if code != "REQUEST_LIMIT_EXCEEDED":
            return False
        lowered = message.lower()
        return "totalrequests" in lowered or "dailyapirequests" in lowered or "daily api" in lowered

    def _to_error(self, response: httpx.Response) -> SalesforceApiError:
        code, message = _error_parts(response)
        return SalesforceApiError(response.status_code, code or "HTTP_ERROR", self._scrub(message))

    def _error_message(self, response: httpx.Response) -> str:
        _code, message = _error_parts(response)
        return self._scrub(message)

    def _scrub(self, text: str) -> str:
        return scrub_text(text, self._secrets())

    def _secrets(self) -> tuple[str, ...]:
        token = self.credentials.reveal_token()
        return (token,) if token else ()

    def _query_path(self, tooling: bool) -> str:
        suffix = "tooling/query" if tooling else "query"
        return f"/services/data/v{self.api_version}/{suffix}"


def negotiate_api_version(client: SalesforceClient, requested: str) -> str:
    """Use the minimum of the requested version and the org's highest supported version."""
    payload = client.get("/services/data/")
    found: list[tuple[int, int]] = []
    if isinstance(payload, list):
        for item in payload:
            if not isinstance(item, dict):
                continue
            version = str(item.get("version", ""))
            if re.fullmatch(r"\d+\.\d+", version):
                major, minor = version.split(".")
                found.append((int(major), int(minor)))
    if not found:
        return requested
    requested_parts = tuple(int(part) for part in requested.split("."))
    chosen = requested_parts if requested_parts <= max(found) else max(found)
    resolved = f"{chosen[0]}.{chosen[1]}"
    if resolved != requested:
        logger.info("API version %s is above the org maximum; using %s", requested, resolved)
    return resolved


def _assert_select(soql: str) -> None:
    if not SELECT_RE.match(soql.lstrip()):
        raise ReadOnlyViolation("SOQL must start with SELECT")


def _soap_fault_error(response: httpx.Response, secrets: tuple[str, ...] = ()) -> SalesforceApiError | None:
    """Turn an HTTP error that is a SOAP Fault into a short API error.

    Successful JSON is left alone. ObjectPermissions describe contains the
    picklist label "Product Fault Code", which is not a SOAP fault.
    """
    if response.status_code < 400:
        return None
    raw = response.content or b""
    if not raw.lstrip().startswith(b"<"):
        return None
    try:
        parse_soap_response(raw)
    except SalesforceApiError as exc:
        if exc.error_code == "SOAP_PARSE":
            return None
        return SalesforceApiError(exc.status, exc.error_code, scrub_text(exc.message, secrets))
    except Exception:
        return None
    return None


def _should_retry(response: httpx.Response) -> bool:
    if response.status_code in RETRY_STATUS:
        return True
    code, message = _error_parts(response)
    if code != "REQUEST_LIMIT_EXCEEDED":
        return False
    lowered = message.lower()
    daily = "totalrequests" in lowered or "dailyapirequests" in lowered or "daily api" in lowered
    return not daily


def _error_parts(response: httpx.Response) -> tuple[str, str]:
    try:
        payload = response.json()
    except Exception:
        text = response.text[:500] if response.text else response.reason_phrase
        return "", text or "request failed"
    if isinstance(payload, list) and payload:
        first = payload[0]
        if isinstance(first, dict):
            code = str(first.get("errorCode") or "")
            message = str(first.get("message") or "")
            return code, message
    if isinstance(payload, dict):
        code = str(payload.get("errorCode") or payload.get("error") or "")
        message = str(payload.get("message") or payload.get("error_description") or "")
        return code, message or str(payload)[:500]
    return "", str(payload)[:500]


def _decode_json(response: httpx.Response, secrets: tuple[str, ...]) -> Any:
    try:
        return response.json()
    except Exception as exc:
        snippet = scrub_text(response.text[:300], secrets)
        raise SalesforceApiError(response.status_code, "BAD_RESPONSE", snippet or "invalid JSON") from exc


def _require_https_instance(value: str) -> httpx.URL:
    """The instance URL is the only host that may receive the access token."""
    try:
        url = httpx.URL(value)
    except httpx.InvalidURL as exc:
        raise ReadOnlyViolation("instance URL must be https") from exc
    if url.scheme != "https" or not url.host:
        raise ReadOnlyViolation("instance URL must be https")
    return url


def _url_origin(url: httpx.URL) -> tuple[str, int]:
    """Host and port. An omitted https port is 443, matching httpx normalisation."""
    port = url.port if url.port is not None else 443
    return (url.host, port)


def _path_only(path: str) -> str:
    if path.startswith("http://") or path.startswith("https://"):
        return urlsplit(path).path
    return path.split("?", 1)[0]


def tls_context(env: Mapping[str, str] | None = None) -> ssl.SSLContext:
    """Certificate verification is always on.

    ``SSL_CERT_FILE`` then ``REQUESTS_CA_BUNDLE`` select a corporate CA bundle.
    There is no switch to disable verification. Proxy variables are honoured
    because the HTTP client is constructed with ``trust_env=True``.
    """
    source = env if env is not None else os.environ
    bundle = source.get("SSL_CERT_FILE", "").strip() or source.get("REQUESTS_CA_BUNDLE", "").strip()
    if bundle:
        if not Path(bundle).is_file():
            raise ConfigError(f"CA bundle {bundle} does not exist")
        return ssl.create_default_context(cafile=bundle)
    return ssl.create_default_context()


def tls_verify(env: Mapping[str, str] | None = None) -> ssl.SSLContext:
    """Backward-compatible name for the always-on TLS context."""
    return tls_context(env)


def _default_sleep(seconds: float) -> None:
    import time

    time.sleep(seconds)
