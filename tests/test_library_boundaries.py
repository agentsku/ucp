"""Cross-check SDK behavior at encoding, calendar, monetary, and cache boundaries."""

from datetime import timedelta
from typing import Any

import httpx2
import pytest
from hypothesis import given
from hypothesis import strategies as st

from ucp.client import SafeProfileFetcher
from ucp.core import FakeClock, StoreUnavailableError
from ucp.jose import JOSEError, b64url_decode, b64url_encode
from ucp.protocol.signatures import agent_header
from ucp.server import extract_agent_profile_url
from ucp.testing.stores import FakeIdempotencyStore


@given(st.binary())
def test_base64url_is_canonical(data: bytes):
    encoded = b64url_encode(data)
    assert b64url_decode(encoded) == data
    with pytest.raises(JOSEError):
        b64url_decode(encoded + "=")


@pytest.mark.parametrize("invalid", ["AB", "AAB", "+A", "/A", "AA\n", "AA ", "AA="])
def test_reject_alternate_base64_encodings(invalid):
    with pytest.raises(JOSEError):
        b64url_decode(invalid)


@given(st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789/;,&?=-_%", max_size=80))
def test_structured_profile_header(path: str):
    url = f"https://agent.example/{path}"
    assert extract_agent_profile_url({"UCP-Agent": agent_header(url)}) == url


async def test_discovery_age_and_forced_refresh_discard_stale_keys():
    clock = FakeClock()
    calls = 0

    def respond(_: httpx2.Request):
        nonlocal calls
        calls += 1
        return httpx2.Response(
            200,
            json={"revision": calls},
            headers={
                "Age": "58",
                "Cache-Control": 'public, max-age="60"' if calls <= 2 else "no-store",
            },
        )

    url = "https://agent.example/profile"
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(respond)) as http:
        fetcher = SafeProfileFetcher(http=http, clock=clock)
        assert (await fetcher.fetch(url))["revision"] == 1
        clock.advance(1)
        assert (await fetcher.fetch(url))["revision"] == 1
        clock.advance(1)
        assert (await fetcher.fetch(url))["revision"] == 2
        assert (await fetcher.fetch(url, force_refresh=True))["revision"] == 3
        assert (await fetcher.fetch(url))["revision"] == 4


async def test_full_store_never_evicts_live_payment_results():
    clock = FakeClock()
    store = FakeIdempotencyStore(clock=clock, max_entries=1)
    params: dict[str, Any] = dict(
        caller="agent", operation="complete_checkout", key="first", lease="owner"
    )
    expiry = (clock.utc_now() + timedelta(minutes=5)).timestamp()

    async def reserve(key: str):
        return await store.reserve(**(params | {"key": key}), expires_at=expiry, body_hash=b"x")

    assert await reserve("first") is None
    with pytest.raises(StoreUnavailableError):
        await reserve("second")
    await store.complete(**params, response={"id": "order"})
    clock.advance(121)
    with pytest.raises(StoreUnavailableError):
        await reserve("second")
    record = await reserve("first")
    assert record and record.response == {"id": "order"}
    clock.advance(179)
    with pytest.raises(StoreUnavailableError):
        await reserve("second")
    assert await store.reserve(**params, body_hash=b"x", expires_at=expiry + 300) is None


async def test_malformed_merchant_does_not_poison_discovery_cache():
    from ucp.client import UCPClient
    from ucp.core import UCPError
    from ucp.testing import create_fake_shop

    documents = iter(
        [{}, await create_fake_shop().profile_document(rest_endpoint="https://shop.example/ucp")]
    )
    async with httpx2.AsyncClient(
        transport=httpx2.MockTransport(lambda _: httpx2.Response(200, json=next(documents)))
    ) as http:
        client = UCPClient(agent_profile_url="https://agent.example", http=http)
        with pytest.raises(UCPError, match="Malformed UCP profile"):
            await client.discover("shop.example")
        assert (await client.discover("shop.example")).host == "shop.example"


async def test_discovery_timeout_counts_as_circuit_failure():
    import asyncio

    from ucp.client import CircuitBreaker
    from ucp.core import CircuitOpenError, UCPError

    async def stall(_: httpx2.Request) -> httpx2.Response:
        await asyncio.Event().wait()
        pytest.fail("unexpected response")

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(stall)) as http:
        fetcher = SafeProfileFetcher(
            http=http, timeout=0.01, breaker=CircuitBreaker(failure_threshold=1)
        )
        with pytest.raises(UCPError, match="Failed to fetch profile"):
            await fetcher.fetch("https://agent.example")
        with pytest.raises(CircuitOpenError):
            await fetcher.fetch("https://agent.example")


async def test_discovered_keys_preserve_verification_permissions():
    from ucp.core.types import freeze_mapping
    from ucp.jose import LocalSigner, find_jwk, verify_raw

    key = LocalSigner.generate(kid="merchant")
    public = key.public_jwk()
    permitted = freeze_mapping({**public, "key_ops": ["verify"]})
    restricted = freeze_mapping({**public, "key_ops": ["sign"]})
    assert find_jwk([permitted, restricted], "merchant") is permitted
    signature = await key.sign(b"message")
    assert verify_raw(permitted, signature, b"message")
    assert not verify_raw(restricted, signature, b"message")


def test_nested_profile_arrays_are_immutable_snapshots():
    from ucp.core.types import freeze_mapping

    data = {"nested": [[{"ids": [1]}]]}
    frozen = freeze_mapping(data)
    data["nested"][0][0]["ids"].append(2)
    assert frozen["nested"][0][0]["ids"] == (1,)


def test_wire_currency_and_explicit_minor_units_are_validated():
    from ucp.protocol.versions import parse_wire_money

    with pytest.raises(ValueError):
        parse_wire_money({"currency": "u\u017fd", "amount": 12})
    with pytest.raises(ValueError):
        parse_wire_money({"amount_minor": True, "amount": 12})


def test_catalog_html_and_official_message_models():
    from ucp.protocol.versions import parse_catalog_item, parse_messages

    item = parse_catalog_item(
        {
            "id": "p",
            "title": "Runner",
            "description": {"html": '<p title="a > b">Blue &amp; <b>green</b></p>'},
            "price_range": {
                "min": {"amount": 1000, "currency": "USD"},
                "max": {"amount": 1000, "currency": "USD"},
            },
            "variants": [
                {
                    "id": "v1",
                    "title": "Default Title",
                    "description": {"plain": "Runner"},
                    "price": {"amount": 1000, "currency": "USD"},
                }
            ],
        },
        merchant_host="shop.example",
    )
    assert item and item.description == "Blue & green"
    error, info = parse_messages(
        [
            {"type": "error", "content": "Try again", "code": "retry", "severity": "recoverable"},
            {"type": "info", "content": "Ready"},
        ]
    )
    assert error.recoverability == "recoverable" and error.severity == "error"
    assert info.message == "Ready" and info.recoverability is None


def test_pure_layers_import_without_http_extras():
    """`core`, `jose`, `protocol` and `schemas` stay I/O-free: no HTTP client or cache loads."""
    import subprocess
    import sys

    code = (
        "import sys\n"
        "import ucp.core, ucp.jose, ucp.protocol, ucp.schemas\n"
        "bad = sorted(m for m in ('httpx2', 'httpcore2', 'moka_py', 'ucp.server', 'ucp.client',"
        " 'ucp.transports') if m in sys.modules)\n"
        "assert not bad, bad\n"
    )
    subprocess.run([sys.executable, "-c", code], check=True)  # noqa: S603
