"""SOAP metadata XML. Responses are parsed with defusedxml. List-shaped children stay lists."""

from __future__ import annotations

from typing import Any
from xml.sax.saxutils import escape

import defusedxml.ElementTree as ET

from sfsec.errors import SalesforceApiError

# Metadata reads are chunked. A single response larger than this is refused before parse.
MAX_XML_BYTES = 8 * 1024 * 1024

SOAP_NS = "http://schemas.xmlsoap.org/soap/envelope/"
METADATA_NS = "http://soap.sforce.com/2006/04/metadata"
XSI_NIL = "{http://www.w3.org/2001/XMLSchema-instance}nil"

# A single child with one of these names is still a list. `result` is normalised by the caller
# because listMetadata repeats it and readMetadata wraps records in one result object.
LIST_FIELDS = frozenset(
    {
        "ipRanges",
        "loginIpRanges",
        "scopes",
        "records",
        "errors",
        "messages",
        "sharingCriteriaRules",
        "sharingOwnerRules",
        "sharingGuestRules",
        "sharingTerritoryRules",
        "sharingCriteriaRuleItems",
        "metadataObjects",
    }
)

ALLOWED_SOAP_OPERATIONS = frozenset({"listMetadata", "readMetadata", "describeMetadata"})


def local_name(tag: str) -> str:
    """Strip an XML namespace from a tag."""
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    return tag


def soap_operation(body: bytes | None) -> str | None:
    """Return the operation when SOAP Body has exactly one element child.

    None means the body is missing, not XML, has no single Body, or that Body
    does not contain exactly one element. A second child is refused even when
    the first child is an allowed operation. Callers do not send None.
    """
    if not body:
        return None
    try:
        root = _parse_xml(body)
    except SalesforceApiError:
        return None
    bodies = [element for element in root.iter() if local_name(element.tag) == "Body"]
    if len(bodies) != 1:
        return None
    children = [child for child in list(bodies[0]) if isinstance(child.tag, str)]
    if len(children) != 1:
        return None
    return local_name(children[0].tag)


def build_envelope(operation: str, session_id: str, inner_xml: str) -> bytes:
    """Build a metadata SOAP envelope. The session id is XML-escaped."""
    if operation not in ALLOWED_SOAP_OPERATIONS:
        raise ValueError(f"refusing to build SOAP operation {operation}")
    safe_session = escape(session_id)
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        f'<soapenv:Envelope xmlns:soapenv="{SOAP_NS}" xmlns:met="{METADATA_NS}">'
        "<soapenv:Header><met:SessionHeader>"
        f"<met:sessionId>{safe_session}</met:sessionId>"
        "</met:SessionHeader></soapenv:Header>"
        f"<soapenv:Body><met:{operation}>{inner_xml}</met:{operation}></soapenv:Body>"
        "</soapenv:Envelope>"
    )
    return xml.encode("utf-8")


def list_metadata_body(queries: list[dict[str, str]]) -> str:
    """Inner XML for listMetadata. Each query has type and an optional folder."""
    parts: list[str] = []
    for query in queries:
        type_name = escape(query["type"])
        folder = query.get("folder")
        if folder:
            parts.append(
                f"<met:queries><met:type>{type_name}</met:type><met:folder>{escape(folder)}</met:folder></met:queries>"
            )
        else:
            parts.append(f"<met:queries><met:type>{type_name}</met:type></met:queries>")
    return "".join(parts)


def read_metadata_body(metadata_type: str, full_names: list[str]) -> str:
    """Inner XML for readMetadata. Callers chunk full_names at 10."""
    names = "".join(f"<met:fullNames>{escape(name)}</met:fullNames>" for name in full_names)
    return f"<met:type>{escape(metadata_type)}</met:type>{names}"


def describe_metadata_body(api_version: str) -> str:
    """Inner XML for describeMetadata."""
    return f"<met:apiVersion>{escape(api_version)}</met:apiVersion>"


def parse_soap_response(payload: bytes) -> dict[str, Any]:
    """Parse a metadata response into the operation element's child dict.

    SOAP faults become SalesforceApiError. The returned dict is the operation body,
    for example {"result": {...}}.
    """
    root = _parse_xml(payload)
    body = None
    for element in root.iter():
        if local_name(element.tag) == "Body":
            body = element
            break
    if body is None:
        raise SalesforceApiError(500, "SOAP_PARSE", "metadata response has no Body")
    for child in list(body):
        if local_name(child.tag) == "Fault":
            code, message = _fault_parts(child)
            raise SalesforceApiError(500, code or "SOAP_FAULT", message)
        data = element_to_data(child)
        if not isinstance(data, dict):
            return {"value": data}
        return data
    raise SalesforceApiError(500, "SOAP_PARSE", "metadata response body is empty")


def element_to_data(element: Any) -> Any:
    """Convert an element to dicts, lists, bools, or strings.

    Empty elements become True so `<guestUser/>` is visible as a present flag.
    `true` / `false` text becomes a bool. Names in LIST_FIELDS are always lists.
    """
    nil = element.attrib.get(XSI_NIL)
    if nil is not None and nil.lower() == "true":
        return None
    children = [child for child in list(element) if isinstance(child.tag, str)]
    if not children:
        text = (element.text or "").strip()
        if text == "":
            return True
        lowered = text.lower()
        if lowered == "true":
            return True
        if lowered == "false":
            return False
        return text
    grouped: dict[str, list[Any]] = {}
    order: list[str] = []
    for child in children:
        name = local_name(child.tag)
        grouped.setdefault(name, []).append(element_to_data(child))
        if name not in order:
            order.append(name)
    result: dict[str, Any] = {}
    for name in order:
        values = grouped[name]
        if name in LIST_FIELDS or len(values) > 1:
            result[name] = values
        else:
            result[name] = values[0]
    return result


def as_list(value: Any) -> list[Any]:
    """Normalise a missing, single, or repeated XML child to a list."""
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def dict_records(value: Any) -> list[dict[str, Any]]:
    """Keep only dict items from an XML list."""
    return [item for item in as_list(value) if isinstance(item, dict)]


def read_records(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Records from a readMetadata body. A single record is still a one-item list."""
    result = data.get("result")
    if isinstance(result, dict) and "records" in result:
        return dict_records(result.get("records"))
    if isinstance(result, dict):
        return [result]
    return dict_records(result)


def list_records(data: dict[str, Any]) -> list[dict[str, Any]]:
    """File properties from listMetadata. One result element becomes a one-item list."""
    return dict_records(data.get("result"))


def metadata_type_names(data: dict[str, Any]) -> set[str]:
    """xmlName values from describeMetadata."""
    result = data.get("result")
    objects: list[Any] = []
    if isinstance(result, dict):
        objects = as_list(result.get("metadataObjects"))
    names: set[str] = set()
    for item in objects:
        if isinstance(item, dict) and item.get("xmlName"):
            names.add(str(item["xmlName"]))
    return names


def _parse_xml(payload: bytes) -> Any:
    """Parse XML after rejecting oversized bodies and DTD declarations.

    defusedxml also refuses entity expansion. The explicit DOCTYPE check runs
    first so the error does not depend on the library's exception type.
    """
    if len(payload) > MAX_XML_BYTES:
        raise SalesforceApiError(500, "SOAP_PARSE", "metadata response exceeds the 8 MiB size cap")
    lowered = payload.lower()
    if b"<!doctype" in lowered or b"<!entity" in lowered:
        raise SalesforceApiError(500, "SOAP_PARSE", "metadata response contains a DOCTYPE or ENTITY declaration")
    try:
        return ET.fromstring(payload)
    except Exception as exc:
        raise SalesforceApiError(500, "SOAP_PARSE", "metadata response was not valid XML") from exc


def _fault_parts(fault: Any) -> tuple[str, str]:
    code = ""
    message = ""
    for child in list(fault):
        name = local_name(child.tag)
        text = (child.text or "").strip()
        if name == "faultcode":
            code = text.split(":")[-1]
        elif name in {"faultstring", "faultString"}:
            message = text
    if not message:
        message = "metadata SOAP fault"
    return code or "SOAP_FAULT", message
