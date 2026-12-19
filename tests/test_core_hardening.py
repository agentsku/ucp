"""Phase 1 core hardening: path segments (SEC-14), error redaction/severity (SEC-20)."""

from __future__ import annotations

import httpx2
import pytest

from ucp.core import UCPError, redact, safe_path_segment
from ucp.core.errors import MAX_PUBLIC_MESSAGE
from ucp.transports import rest


@pytest.mark.parametrize(
    "value",
    ["", ".", "..", "a/b", "../x", "a\\b", "a\x00b", "a\nb", "a\u2028b", "x" * 513],
)
def test_safe_path_segment_rejects_traversal_and_control_input(value):
    with pytest.raises(ValueError, match="Unsafe URL path segment"):
        safe_path_segment(value)


@pytest.mark.parametrize(
    ("value", "encoded"),
    [("c1", "c1"), ("c 1", "c%201"), ("%2F", "%252F"), ("a?b#c", "a%3Fb%23c"), (42, "42"),
     ("...", "..."), ("é", "%C3%A9")],
)  # fmt: skip
def test_safe_path_segment_encodes_one_segment(value, encoded):
    assert safe_path_segment(value) == encoded


def test_redact_strips_tokens_keys_and_credential_values():
    jws = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJlLWJ5dGVz"
    sd_jwt = f"{jws}~WyJzYWx0IiwibmFtZSIsIngiXQ~"
    pem = "-----BEGIN PRIVATE KEY-----\nMIGH\n-----END PRIVATE KEY-----"
    text = (
        f"bad {jws} and {sd_jwt} with {pem}; "
        'token=abc123 "checkout_mandate": "secret-value", Authorization: Bearer'
    )
    out = redact(text)
    for leaked in (jws, "WyJzYWx0", "MIGH", "abc123", "secret-value"):
        assert leaked not in out
    assert out.count("[redacted]") >= 5
    assert redact("Checkout c1 not found") == "Checkout c1 not found"
    assert redact("a\x00b\nc") == "a b c"
    long = redact("y " * 400)
    assert len(long) == MAX_PUBLIC_MESSAGE and long.endswith("…")


def test_error_severity_defaults_and_wire_shape():
    assert UCPError("x", code=409).severity == "recoverable"
    assert UCPError("x", code=503).severity == "recoverable"
    assert UCPError("x", code=400).severity == "unrecoverable"
    assert UCPError("x", code=400, severity="requires_buyer_input").severity == (
        "requires_buyer_input"
    )
    with pytest.raises(ValueError, match="Unknown UCP severity"):
        UCPError("x", severity="fatal")  # ty: ignore[invalid-argument-type]
    leaked = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJlLWJ5dGVz"
    error = UCPError(f"Invalid mandate {leaked}", code=429, reason="rate_limited")
    assert error.public_message == "Invalid mandate [redacted]"
    assert error.severity == "recoverable"


async def test_client_keeps_the_merchant_severity():
    def handler(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            400,
            json={"messages": [{"type": "error", "code": "out_of_stock", "content": "gone",
                                "severity": "requires_buyer_review"}]},
        )  # fmt: skip

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(handler)) as http:
        transport = rest.RESTTransport(http, max_retries=0)
        with pytest.raises(UCPError) as exc_info:
            await transport.invoke(
                endpoint="https://s.example/ucp", operation="get_checkout",
                payload={"id": "c1"}, agent_profile_url="https://a",
            )  # fmt: skip
    assert exc_info.value.severity == "requires_buyer_review"
    assert exc_info.value.reason == "out_of_stock"


async def _status(app, *, client: str, headers: dict[str, str], scheme: str = "http") -> int:
    sent: list[dict] = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http", "method": "GET", "scheme": scheme, "path": "/.well-known/ucp",
        "raw_path": b"/.well-known/ucp", "query_string": b"", "client": (client, 5000),
        "headers": [(k.encode(), v.encode()) for k, v in headers.items()],
    }  # fmt: skip
    await app(scope, receive, send)
    return sent[0]["status"]
