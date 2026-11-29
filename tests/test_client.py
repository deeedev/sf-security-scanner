"""Read-only client: pagination, retries, refresh, SOAP, and scrubbing."""

from __future__ import annotations

import random
import ssl
import threading
import time
from pathlib import Path

import httpx
import pytest
import respx
from pydantic import SecretStr

from sfsec.auth import Credentials
from sfsec.client.http import SalesforceClient, negotiate_api_version, tls_context
from sfsec.client.metadata_soap import MAX_XML_BYTES, parse_soap_response, read_records, soap_operation
from sfsec.errors import ConfigError, DailyApiLimitExceeded, ReadOnlyViolation, SalesforceApiError
from tests.conftest import make_credentials, session_token

FIXTURES = Path(__file__).parent / "fixtures" / "http"


def _client(creds: Credentials | None = None, **kwargs: object) -> SalesforceClient:
    options = {"sleeper": lambda _seconds: None, "rng": random.Random(1)}
    options.update(kwargs)
    return SalesforceClient(creds or make_credentials(), **options)  # type: ignore[arg-type]


def test_absolute_next_records_url_on_the_instance_is_followed() -> None:
    first = {
        "totalSize": 2,
        "done": False,
        "records": [{"Id": "001000000000001", "Name": "One"}],
        "nextRecordsUrl": "https://EXAMPLE.TEST/services/data/v62.0/query/next-page",
    }
    second = {"totalSize": 2, "done": True, "records": [{"Id": "001000000000002", "Name": "Two"}]}
    with respx.mock(assert_all_called=False) as router:
        router.get("https://example.test/services/data/v62.0/query").mock(return_value=httpx.Response(200, json=first))
        router.get("https://example.test/services/data/v62.0/query/next-page").mock(
            return_value=httpx.Response(200, json=second)
        )
        client = _client()
        result = client.execute_query("SELECT Id, Name FROM Account")
        client.close()
    assert [row["Name"] for row in result.records] == ["One", "Two"]


def test_absolute_url_on_another_host_is_refused_before_send() -> None:
    hosts: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        hosts.append(request.url.host)
        return httpx.Response(
            200,
            json={
                "totalSize": 2,
                "done": False,
                "records": [{"Id": "001000000000001"}],
                "nextRecordsUrl": "https://evil.test/services/data/v62.0/query/stolen",
            },
        )

    with respx.mock(assert_all_called=False) as router:
        router.get(url__regex=r"https://example\.test/.*").mock(side_effect=handler)
        stolen = router.get(url__regex=r"https://evil\.test/.*").mock(return_value=httpx.Response(200, json={}))
        client = _client()
        with pytest.raises(ReadOnlyViolation, match="host does not match"):
            client.query("SELECT Id FROM Account")
        with pytest.raises(ReadOnlyViolation, match="host does not match"):
            client._request("GET", "https://evil.test/services/data/v62.0/limits")
        with pytest.raises(ReadOnlyViolation, match="host does not match"):
            client._request("GET", "https://example.test.evil/services/data/v62.0/limits")
        with pytest.raises(ReadOnlyViolation, match="host does not match"):
            client._request("GET", "https://example.test:8443/services/data/v62.0/limits")
        with pytest.raises(ReadOnlyViolation, match="https"):
            client._request("GET", "http://example.test/services/data/v62.0/limits")
        with pytest.raises(ReadOnlyViolation, match="https"):
            client._request("GET", "//evil.test/services/data/v62.0/limits")
        soap = (
            b'<?xml version="1.0"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">'
            b"<soapenv:Body><met:readMetadata></met:readMetadata></soapenv:Body></soapenv:Envelope>"
        )
        with pytest.raises(ReadOnlyViolation, match="host does not match"):
            client._request("POST", "https://evil.test/services/Soap/m/62.0", content=soap)
        client.close()
    assert hosts == ["example.test"]
    assert stolen.call_count == 0


def test_http_instance_url_is_refused_before_a_client_exists() -> None:
    creds = Credentials(
        access_token=SecretStr("test-token-value"),
        instance_url="http://example.test",
        api_version="62.0",
    )
    with pytest.raises(ReadOnlyViolation, match="https"):
        _client(creds)


def test_pagination_follows_next_records_url() -> None:
    first = {
        "totalSize": 2,
        "done": False,
        "records": [{"Id": "001000000000001", "Name": "One"}],
        "nextRecordsUrl": "/services/data/v62.0/query/next-page",
    }
    second = {"totalSize": 2, "done": True, "records": [{"Id": "001000000000002", "Name": "Two"}]}
    with respx.mock(assert_all_called=False) as router:
        router.get("https://example.test/services/data/v62.0/query").mock(return_value=httpx.Response(200, json=first))
        router.get("https://example.test/services/data/v62.0/query/next-page").mock(
            return_value=httpx.Response(200, json=second)
        )
        client = _client()
        result = client.execute_query("SELECT Id, Name FROM Account")
        client.close()
    assert [row["Name"] for row in result.records] == ["One", "Two"]
    assert result.truncated is False
    assert result.total_size == 2


def test_retries_503_and_concurrent_limit_without_sleeping() -> None:
    sleeps: list[float] = []
    calls = {"n": 0}

    def handler(_request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(503, json=[{"message": "unavailable", "errorCode": "SERVER_UNAVAILABLE"}])
        if calls["n"] == 2:
            return httpx.Response(
                403,
                json=[{"message": "Concurrent requests limit exceeded", "errorCode": "REQUEST_LIMIT_EXCEEDED"}],
            )
        return httpx.Response(200, json={"totalSize": 0, "done": True, "records": []})

    with respx.mock(assert_all_called=False) as router:
        router.get(url__regex=r"https://example\.test/.*").mock(side_effect=handler)
        client = _client(sleeper=sleeps.append)
        rows = client.query("SELECT Id FROM Account")
        client.close()
    assert rows == []
    assert len(sleeps) == 2
    assert calls["n"] == 3


def test_daily_limit_is_not_retried() -> None:
    calls = {"n": 0}

    def handler(_request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(
            403,
            json=[{"message": "TotalRequests Limit exceeded.", "errorCode": "REQUEST_LIMIT_EXCEEDED"}],
        )

    with respx.mock(assert_all_called=False) as router:
        router.get(url__regex=r"https://example\.test/.*").mock(side_effect=handler)
        client = _client()
        with pytest.raises(DailyApiLimitExceeded) as caught:
            client.query("SELECT Id FROM Account")
        client.close()
    assert calls["n"] == 1
    assert caught.value.error_code == "REQUEST_LIMIT_EXCEEDED"


def test_401_refreshes_once_and_retries() -> None:
    token = session_token()
    refreshed = session_token().replace("runtime", "rotated")
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers["Authorization"])
        if len(seen) == 1:
            return httpx.Response(401, json=[{"message": token, "errorCode": "INVALID_SESSION_ID"}])
        return httpx.Response(200, json={"records": [], "done": True, "totalSize": 0})

    def refresh(current: Credentials) -> Credentials:
        return make_credentials(token=refreshed, user_id=current.user_id, username=current.username)

    with respx.mock(assert_all_called=False) as router:
        router.get(url__regex=r"https://example\.test/.*").mock(side_effect=handler)
        client = _client(make_credentials(token=token), refresh=refresh)
        client.query("SELECT Id FROM Account")
        client.close()
    assert seen == [f"Bearer {token}", f"Bearer {refreshed}"]


def test_second_401_fails_and_scrubs_the_token() -> None:
    token = session_token()

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json=[{"message": f"expired {token}", "errorCode": "INVALID_SESSION_ID"}])

    def refresh(current: Credentials) -> Credentials:
        return make_credentials(token=token + "x", user_id=current.user_id)

    with respx.mock(assert_all_called=False) as router:
        router.get(url__regex=r"https://example\.test/.*").mock(side_effect=handler)
        client = _client(make_credentials(token=token), refresh=refresh)
        with pytest.raises(SalesforceApiError) as caught:
            client.query("SELECT Id FROM Account")
        client.close()
    assert token not in str(caught.value)


def test_error_body_token_is_scrubbed(caplog: pytest.LogCaptureFixture) -> None:
    token = session_token()
    caplog.set_level("DEBUG", logger="sfsec")

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text=f"failure {token} Bearer {token}")

    with respx.mock(assert_all_called=False) as router:
        router.get(url__regex=r"https://example\.test/.*").mock(side_effect=handler)
        client = _client(make_credentials(token=token))
        with pytest.raises(SalesforceApiError) as caught:
            client.query("SELECT Id FROM Account")
        client.close()
    assert token not in str(caught.value)
    assert token not in caplog.text
    creds = make_credentials(token=token)
    assert token not in str(creds)
    assert token not in repr(creds)


def test_read_only_blocks_writes_before_send() -> None:
    with respx.mock(assert_all_called=False) as router:
        route = router.route(url__regex=r"https://example\.test/.*").mock(return_value=httpx.Response(200, json={}))
        client = _client()
        with pytest.raises(ReadOnlyViolation):
            client.query("DELETE FROM Account")
        with pytest.raises(ReadOnlyViolation):
            client._request("POST", "/services/data/v62.0/sobjects/Account", content=b"{}")
        with pytest.raises(ReadOnlyViolation):
            client._request("PATCH", "/services/data/v62.0/sobjects/Account/001", content=b"{}")
        with pytest.raises(ReadOnlyViolation):
            client._request("DELETE", "/services/data/v62.0/sobjects/Account/001")
        with pytest.raises(ReadOnlyViolation):
            client._request("POST", "/services/data/v62.0/tooling/query", content=b"<create/>")
        soap = (
            b'<?xml version="1.0"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">'
            b"<soapenv:Body><met:create></met:create></soapenv:Body></soapenv:Envelope>"
        )
        for operation in ("create", "update", "delete", "deploy"):
            body = soap.replace(b"create", operation.encode())
            with pytest.raises(ReadOnlyViolation):
                client._request("POST", "/services/Soap/m/62.0", content=body)
        empty = (
            b'<?xml version="1.0"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">'
            b"<soapenv:Body></soapenv:Body></soapenv:Envelope>"
        )
        several = (
            b'<?xml version="1.0"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" '
            b'xmlns:met="http://soap.sforce.com/2006/04/metadata"><soapenv:Body>'
            b"<met:readMetadata></met:readMetadata><met:create></met:create>"
            b"</soapenv:Body></soapenv:Envelope>"
        )
        two_bodies = (
            b'<?xml version="1.0"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">'
            b"<soapenv:Body><met:readMetadata></met:readMetadata></soapenv:Body>"
            b"<soapenv:Body><met:listMetadata></met:listMetadata></soapenv:Body>"
            b"</soapenv:Envelope>"
        )
        for body in (empty, several, two_bodies, b"not-xml", b""):
            with pytest.raises(ReadOnlyViolation, match="exactly one operation"):
                client._request("POST", "/services/Soap/m/62.0", content=body)
        client.close()
        assert route.call_count == 0
    one = (
        b'<?xml version="1.0"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" '
        b'xmlns:met="http://soap.sforce.com/2006/04/metadata">'
        b"<soapenv:Body><met:readMetadata></met:readMetadata></soapenv:Body></soapenv:Envelope>"
    )
    assert soap_operation(one) == "readMetadata"
    assert soap_operation(several) is None
    assert soap_operation(empty) is None
    assert soap_operation(two_bodies) is None
    assert soap_operation(b"not-xml") is None


def test_soap_http_fault_is_a_short_api_error() -> None:
    """A non-200 SOAP Fault must not be stored as the raw envelope or retried."""
    fault = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">'
        "<soapenv:Body><soapenv:Fault>"
        "<faultcode>sf:UNKNOWN_EXCEPTION</faultcode>"
        "<faultstring>UNKNOWN_EXCEPTION: An unexpected error occurred. "
        "Please include this ErrorId if you contact support: 000000000-0000 (0)"
        "</faultstring></soapenv:Fault></soapenv:Body></soapenv:Envelope>"
    )
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(500, content=fault.encode())

    with respx.mock(assert_all_called=False) as router:
        router.route(url__regex=r"https://example\.test/.*").mock(side_effect=handler)
        client = _client()
        with pytest.raises(SalesforceApiError) as caught:
            client.metadata_read("ConnectedApp", ["Example"])
        client.close()
    assert calls["n"] == 1
    assert caught.value.error_code == "UNKNOWN_EXCEPTION"
    assert "soapenv:Envelope" not in caught.value.message
    assert "000000000-0000" in caught.value.message


def test_json_containing_the_word_fault_is_still_json() -> None:
    """A describe picklist label such as Product Fault Code must not become a SOAP error."""
    with respx.mock(assert_all_called=False) as router:
        router.get(url__regex=r"https://example\.test/.*").mock(
            return_value=httpx.Response(
                200,
                json={"fields": [{"name": "Id", "label": "Product Fault Code"}]},
            )
        )
        client = _client()
        payload = client.describe("ObjectPermissions")
        client.close()
    assert payload["fields"][0]["label"] == "Product Fault Code"


def test_soap_parsing_single_and_repeated_children() -> None:
    single = parse_soap_response((FIXTURES / "soap_ip_ranges.xml").read_bytes())
    records = read_records(single)
    ranges = records[0]["networkAccess"]["ipRanges"]
    assert isinstance(ranges, list) and len(ranges) == 1
    assert records[0]["guestUser"] is True
    many = parse_soap_response((FIXTURES / "soap_ip_ranges_many.xml").read_bytes())
    assert len(read_records(many)[0]["networkAccess"]["ipRanges"]) == 2
    with pytest.raises(SalesforceApiError):
        parse_soap_response((FIXTURES / "soap_fault.xml").read_bytes())


def test_metadata_read_chunks_ten_and_describe_is_cached() -> None:
    posts: list[bytes] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            posts.append(request.content)
            return httpx.Response(
                200,
                content=(
                    b'<?xml version="1.0"?><soapenv:Envelope xmlns:soapenv='
                    b'"http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body>'
                    b"<readMetadataResponse><result><records><fullName>A</fullName></records>"
                    b"</result></readMetadataResponse></soapenv:Body></soapenv:Envelope>"
                ),
            )
        return httpx.Response(
            404,
            json=[{"message": "missing", "errorCode": "NOT_FOUND"}],
        )

    with respx.mock(assert_all_called=False) as router:
        router.route(url__regex=r"https://example\.test/.*").mock(side_effect=handler)
        client = _client()
        names = [f"Name{index}" for index in range(11)]
        client.metadata_read("Profile", names)
        assert len(posts) == 2
        assert client.describe("Absent") is None
        assert client.describe("Absent") is None
        client.close()


def test_describe_404_is_cached() -> None:
    calls = {"n": 0}

    def handler(_request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(404, json=[{"message": "no", "errorCode": "NOT_FOUND"}])

    with respx.mock(assert_all_called=False) as router:
        router.get(url__regex=r"https://example\.test/.*").mock(side_effect=handler)
        client = _client()
        assert client.describe("Nope") is None
        assert client.describe("Nope") is None
        client.close()
    assert calls["n"] == 1


def test_negotiate_uses_the_lower_version() -> None:
    with respx.mock(assert_all_called=False) as router:
        router.get("https://example.test/services/data/").mock(
            return_value=httpx.Response(200, json=[{"version": "60.0"}, {"version": "61.0"}])
        )
        client = _client()
        assert negotiate_api_version(client, "62.0") == "61.0"
        assert negotiate_api_version(client, "60.0") == "60.0"
        client.close()


def test_whitespace_select_is_allowed() -> None:
    with respx.mock(assert_all_called=False) as router:
        router.get(url__regex=r"https://example\.test/.*").mock(
            return_value=httpx.Response(200, json={"records": [], "done": True, "totalSize": 0})
        )
        client = _client()
        assert client.query("  select Id from Account") == []
        client.close()


def test_soap_401_rewrites_the_session_id() -> None:
    token = session_token()
    refreshed = "00D" + ("C" * 12) + "!rotatedSecretValue"
    bodies: list[bytes] = []

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append(request.content)
        if len(bodies) == 1:
            return httpx.Response(401, json=[{"message": "no", "errorCode": "INVALID_SESSION_ID"}])
        xml = (
            '<?xml version="1.0"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">'
            "<soapenv:Body><readMetadataResponse><result><records><fullName>Security</fullName>"
            "</records></result></readMetadataResponse></soapenv:Body></soapenv:Envelope>"
        )
        return httpx.Response(200, content=xml.encode())

    def refresh(_current: Credentials) -> Credentials:
        return make_credentials(token=refreshed)

    with respx.mock(assert_all_called=False) as router:
        router.route(url__regex=r"https://example\.test/.*").mock(side_effect=handler)
        client = _client(make_credentials(token=token), refresh=refresh)
        records = client.metadata_read("SecuritySettings", ["Security"])
        client.close()
    assert records[0]["fullName"] == "Security"
    assert token.encode() in bodies[0]
    assert refreshed.encode() in bodies[1]
    assert token.encode() not in bodies[1]


def test_connection_error_retries() -> None:
    calls = {"n": 0}

    def handler(_request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            raise httpx.ConnectError("down")
        return httpx.Response(200, json={"records": [], "done": True, "totalSize": 0})

    with respx.mock(assert_all_called=False) as router:
        router.get(url__regex=r"https://example\.test/.*").mock(side_effect=handler)
        client = _client()
        assert client.query("SELECT Id FROM Account") == []
        client.close()
    assert calls["n"] == 2


def test_soap_rejects_doctype_and_oversized_bodies() -> None:
    bomb = b"""<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY x "y">]><foo>&x;</foo>"""
    with pytest.raises(SalesforceApiError, match="DOCTYPE"):
        parse_soap_response(bomb)
    huge = b"<a>" + b"x" * (MAX_XML_BYTES + 1) + b"</a>"
    with pytest.raises(SalesforceApiError, match="size cap"):
        parse_soap_response(huge)


def test_concurrent_401_refreshes_once() -> None:
    token = session_token()
    refreshed = token.replace("runtime", "rotated")
    calls = {"refresh": 0}

    def refresh(current: Credentials) -> Credentials:
        calls["refresh"] += 1
        time.sleep(0.05)
        return make_credentials(token=refreshed, user_id=current.user_id, username=current.username)

    def handler(request: httpx.Request) -> httpx.Response:
        auth = request.headers.get("authorization", "")
        if auth == f"Bearer {token}":
            return httpx.Response(401, json=[{"message": "expired", "errorCode": "INVALID_SESSION_ID"}])
        return httpx.Response(200, json={"records": [], "done": True, "totalSize": 0})

    with respx.mock(assert_all_called=False) as router:
        router.route(url__regex=r"https://example\.test/.*").mock(side_effect=handler)
        client = _client(make_credentials(token=token), refresh=refresh)
        errors: list[BaseException] = []

        def worker() -> None:
            try:
                client.query("SELECT Id FROM Account")
            except BaseException as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        client.close()
    assert errors == []
    assert calls["refresh"] == 1


def test_tls_verify_stays_on_and_honours_ca_bundles(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    context = tls_context({})
    assert context.verify_mode == ssl.CERT_REQUIRED
    missing = tmp_path / "missing.pem"
    with pytest.raises(ConfigError, match="does not exist"):
        tls_context({"REQUESTS_CA_BUNDLE": str(missing)})
    # A readable bundle is accepted. The file does not need to be a real CA for the constructor.
    bundle = tmp_path / "ca.pem"
    bundle.write_text("not a certificate\n", encoding="utf-8")
    with pytest.raises(ssl.SSLError):
        tls_context({"SSL_CERT_FILE": str(bundle)})
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)
    monkeypatch.delenv("REQUESTS_CA_BUNDLE", raising=False)
    client = _client()
    assert isinstance(client._verify, ssl.SSLContext)
    assert client._verify.verify_mode == ssl.CERT_REQUIRED
    client.close()
