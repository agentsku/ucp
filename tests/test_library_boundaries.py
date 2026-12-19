"""Cross-check SDK behavior at encoding, calendar, monetary, and cache boundaries."""

import httpx2
import pytest
from hypothesis import given
from hypothesis import strategies as st

from ucp.client import SafeProfileFetcher
from ucp.core import FakeClock, UCPError
from ucp.transports._http_common import agent_header


@given(st.text(alphabet="abcdefghijklmnopqrstuvwxyz0123456789/;,&?=-_%", max_size=80))
def test_structured_profile_header(path: str):
    url = f"https://agent.example/{path}"
    assert agent_header(url) == f'profile="{url}"'


def test_profile_header_escapes_and_refuses_unprintable_urls():
    assert (
        agent_header('https://agent.example/a"b\\c') == 'profile="https://agent.example/a\\"b\\\\c"'
    )
    with pytest.raises(UCPError, match="printable ASCII"):
        agent_header("https://agent.example/\n")
    with pytest.raises(UCPError, match="printable ASCII"):
        agent_header("https://agent.example/é")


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
    """`core` and `protocol` stay I/O-free: importing them loads no HTTP client."""
    import subprocess
    import sys

    code = (
        "import sys\n"
        "import ucp.core, ucp.protocol\n"
        "bad = sorted(m for m in ('httpx2', 'httpcore2', 'ucp.client', 'ucp.transports')"
        " if m in sys.modules)\n"
        "assert not bad, bad\n"
    )
    subprocess.run([sys.executable, "-c", code], check=True)  # noqa: S603
