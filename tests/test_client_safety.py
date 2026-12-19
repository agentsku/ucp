"""The client's safety rails: SSRF-guarded connections, bounded and strict replies, retries,
the circuit breaker, and how malformed MCP replies fail."""

from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from typing import Any

import httpcore2
import httpx2
import pytest

from ucp.client import CircuitBreaker, SafeProfileFetcher, UCPClient
from ucp.client.profile_fetcher import (
    _parse_max_age,
    _resolve_public_ips,
    _SSRFGuardedBackend,
    check_transport,
    read_limited,
)
from ucp.core import FakeClock, SystemClock, UCPError, json_strict
from ucp.testing import StubStore
from ucp.transports import MCPTransport
from ucp.transports._http_common import _retry_after, _send_with_retry

PROFILE = "https://agent.example/.well-known/ucp"


def test_profile_hosts_must_resolve_to_public_addresses() -> None:
    def fails(host: str, port: int) -> list[str]:
        raise OSError("no dns")

    with pytest.raises(UCPError, match="Could not resolve"):
        _resolve_public_ips(fails, "shop.example", 443)
    with pytest.raises(UCPError, match="no addresses"):
        _resolve_public_ips(lambda h, p: [], "shop.example", 443)
    with pytest.raises(UCPError) as private:
        _resolve_public_ips(lambda h, p: ["93.184.216.34", "10.0.0.7"], "shop.example", 443)
    assert private.value.reason == "ssrf_blocked"
    assert _resolve_public_ips(lambda h, p: ["93.184.216.34"], "shop.example", 443) == [
        "93.184.216.34"
    ]


class FlakyBackend(httpcore2.AsyncNetworkBackend):
    """Refuses connections to the addresses in `refuse`, and records every attempt."""

    def __init__(self, *refuse: str) -> None:
        self.refuse = set(refuse)
        self.tried: list[str] = []

    async def connect_tcp(  # ty: ignore[incompatible-method-override]
        self, host: str, port: int, **_: Any
    ) -> Any:
        self.tried.append(host)
        if host in self.refuse:
            raise httpcore2.ConnectError(f"refused {host}")
        return f"stream to {host}"


async def test_guarded_backend_pins_the_resolved_public_addresses() -> None:
    inner = FlakyBackend("93.184.216.34")
    backend = _SSRFGuardedBackend(lambda h, p: ["93.184.216.34", "93.184.216.35"], inner)
    assert await backend.connect_tcp("shop.example", 443) == "stream to 93.184.216.35"
    assert inner.tried == ["93.184.216.34", "93.184.216.35"]

    down = _SSRFGuardedBackend(lambda h, p: ["93.184.216.34"], FlakyBackend("93.184.216.34"))
    with pytest.raises(httpcore2.ConnectError):
        await down.connect_tcp("shop.example", 443)


async def test_only_guarded_or_test_transports_may_send() -> None:
    async with httpx2.AsyncClient() as plain:
        with pytest.raises(UCPError, match="make_guarded_client"):
            check_transport(plain, "https://shop.example/.well-known/ucp")


class Chunks:
    """A streamed response body for `read_limited`."""

    def __init__(self, *chunks: bytes, encoding: str = "identity") -> None:
        self.headers = httpx2.Headers({"content-encoding": encoding})
        self._chunks = chunks

    async def aiter_bytes(self) -> Any:
        for chunk in self._chunks:
            yield chunk


async def test_responses_are_bounded_and_uncompressed() -> None:
    assert await read_limited(Chunks(b"ab", b"cd"), 4) == b"abcd"  # ty: ignore[invalid-argument-type]
    with pytest.raises(UCPError, match="byte limit"):
        await read_limited(Chunks(b"abc", b"de"), 4)  # ty: ignore[invalid-argument-type]
    with pytest.raises(UCPError, match="Compressed"):
        await read_limited(Chunks(b"x", encoding="gzip"), 4)  # ty: ignore[invalid-argument-type]


@pytest.mark.parametrize(
    ("headers", "seconds"),
    [
        ({"cache-control": "max-age=120"}, 120),
        ({"cache-control": "max-age=120", "age": "20"}, 100),
        ({"cache-control": "no-store"}, 0),
        ({"cache-control": "max-age=10, max-age=20"}, 0),
        ({"cache-control": "max-age=soon"}, 0),
        ({"age": "old"}, 0),
        ({}, 300),
        ({"cache-control": "max-age=99999"}, 3600),
    ],
)
def test_profile_cache_lifetime_only_trusts_clear_freshness(
    headers: dict[str, str], seconds: float
) -> None:
    assert _parse_max_age(httpx2.Headers(headers), cap_seconds=3600) == seconds


@pytest.mark.parametrize(
    ("response", "match"),
    [
        (httpx2.Response(500), "HTTP 500"),
        (httpx2.Response(200, content=b"{nope"), "not valid JSON"),
        (httpx2.Response(200, json=[1, 2]), "JSON object"),
    ],
)
async def test_bad_profiles_are_refused(response: httpx2.Response, match: str) -> None:
    async with httpx2.AsyncClient(transport=httpx2.MockTransport(lambda r: response)) as http:
        fetcher = SafeProfileFetcher(http=http)
        with pytest.raises(UCPError, match=match):
            await fetcher.fetch("https://shop.example/.well-known/ucp")


def mcp_reply(handler: Any) -> MCPTransport:
    return MCPTransport(httpx2.AsyncClient(transport=httpx2.MockTransport(handler)), max_retries=0)


async def invoke(transport: MCPTransport) -> dict[str, Any]:
    return await transport.invoke(
        endpoint="https://shop.example/mcp",
        operation="search_catalog",
        payload={},
        agent_profile_url=PROFILE,
    )


def echo(result: Any = None, *, error: Any = None, **reply: Any) -> Any:
    """A handler answering with the request's own id and `result` (or `error`)."""

    def handler(request: httpx2.Request) -> httpx2.Response:
        req_id = json_strict(request.content)["id"]
        body: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, **reply}
        if error is not None:
            body["error"] = error
        elif result is not None:
            body["result"] = result
        return httpx2.Response(200, json=body)

    return handler


async def test_server_sent_events_carry_the_reply() -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        req_id = json_strict(request.content)["id"]
        other = '{"jsonrpc":"2.0","method":"notifications/progress"}'
        mine = '{"jsonrpc":"2.0","id":"' + req_id + '","result":{"structuredContent":{"ok":true}}}'
        body = f"event: message\ndata: {other}\n\ndata: {mine}\n\n"
        return httpx2.Response(200, text=body, headers={"content-type": "text/event-stream"})

    assert await invoke(mcp_reply(handler)) == {"ok": True}

    def broken(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200, text="data: {nope\n\n", headers={"content-type": "text/event-stream"}
        )

    with pytest.raises(UCPError, match="SSE"):
        await invoke(mcp_reply(broken))


@pytest.mark.parametrize(
    ("handler", "match"),
    [
        (lambda r: httpx2.Response(200, content=b"{nope"), "Invalid MCP JSON"),
        (lambda r: httpx2.Response(200), "mismatched"),
        (
            lambda r: httpx2.Response(200, json={"jsonrpc": "2.0", "id": "x", "result": {}}),
            "mismatched",
        ),
        (lambda r: httpx2.Response(307, headers={"location": "https://x.example"}), "redirect"),
        (echo([1]), "Invalid MCP tool result"),
        (echo(error="not an object"), "MCP error"),
    ],
)
async def test_malformed_mcp_replies_fail(handler: Any, match: str) -> None:
    with pytest.raises(UCPError, match=match):
        await invoke(mcp_reply(handler))


async def test_tool_errors_keep_the_store_message() -> None:
    detail = {
        "status": 409,
        "messages": [
            {"type": "error", "code": "out_of_stock", "content": "Gone", "severity": "recoverable"}
        ],
        "retry_hint": {"after": 5},
    }
    with pytest.raises(UCPError) as failed:
        await invoke(mcp_reply(echo({"isError": True, "structuredContent": detail})))
    error = failed.value
    assert (error.code, error.reason, error.severity) == (409, "out_of_stock", "recoverable")
    assert error.details == {"retry_hint": {"after": 5}}


@pytest.mark.parametrize(
    ("result", "expected"),
    [
        ({"content": [{"type": "text", "text": '{"products": []}'}]}, {"products": []}),
        ({"content": [{"type": "text", "text": "[1, 2]"}]}, {"items": [1, 2]}),
        ({"content": [{"type": "text", "text": "plain words"}]}, {"text": "plain words"}),
        ({"content": [{"type": "image"}]}, {}),
    ],
)
async def test_text_only_tool_results_are_read(result: Any, expected: Any) -> None:
    assert await invoke(mcp_reply(echo(result))) == expected


def test_retry_after_is_bounded() -> None:
    def after(value: str) -> float | None:
        return _retry_after(httpx2.Response(503, headers={"Retry-After": value}))

    assert after("3") == 3
    assert after("600") == 10
    assert after("-1") is None
    assert after("soon") is None
    later = format_datetime(datetime.now(UTC) + timedelta(seconds=4), usegmt=True)
    assert 0 < (after(later) or 0) <= 10
    assert after("Wed, 21 Oct 2015 07:28:00") == 0
    assert _retry_after(httpx2.Response(503)) is None


async def test_retries_wait_and_give_up() -> None:
    slept: list[float] = []

    async def sleep(seconds: float) -> None:
        slept.append(seconds)

    replies = iter([httpx2.Response(503, headers={"Retry-After": "2"}), httpx2.Response(200)])

    async def busy() -> httpx2.Response:
        return next(replies)

    response = await _send_with_retry(busy, max_retries=2, backoff_base=0.1, sleep=sleep)
    assert response.status_code == 200 and slept == [2]

    attempts = 0

    async def unreachable() -> httpx2.Response:
        nonlocal attempts
        attempts += 1
        raise httpx2.ConnectError("down")

    with pytest.raises(UCPError, match="transport request failed"):
        await _send_with_retry(unreachable, max_retries=1, backoff_base=0.1, sleep=sleep)
    assert attempts == 2

    async def invalid() -> httpx2.Response:
        raise httpx2.DecodingError("bad")

    with pytest.raises(UCPError, match="transport request failed"):
        await _send_with_retry(invalid, max_retries=3, backoff_base=0.1, sleep=sleep)


async def test_connect_refuses_insecure_shop_urls() -> None:
    store = StubStore()
    async with store.client() as client:
        with pytest.raises(UCPError):
            await client.connect("http://shop.example/")
        with pytest.raises(UCPError):
            await client.connect("https://other.example/")


async def test_a_store_that_keeps_failing_opens_the_breaker() -> None:
    store = StubStore()
    breaker = CircuitBreaker(failure_threshold=1, recovery_timeout_seconds=60)
    async with store.client(circuit_breaker=breaker) as client:
        session = await client.connect(store.host)
        store.agent_profile_reachable = False
        with pytest.raises(UCPError):
            await session.catalog.search("x")
        assert not breaker.is_open(store.host)

        def down(request: httpx2.Request) -> httpx2.Response:
            raise httpx2.ConnectError("down")

        client._transports["mcp"] = MCPTransport(
            httpx2.AsyncClient(transport=httpx2.MockTransport(down)), max_retries=0
        )
        with pytest.raises(UCPError, match=r"Transport failed|transport request failed"):
            await session.catalog.search("x")
        assert breaker.is_open(store.host)


async def test_a_binding_without_a_transport_is_an_error() -> None:
    store = StubStore()
    async with store.client(transports={}) as client:
        session = await client.connect(store.host)
        with pytest.raises(UCPError, match="No transport"):
            await session.catalog.search("x")


async def test_an_unparseable_profile_is_not_cached() -> None:
    store = StubStore()
    calls = 0

    def handler(request: httpx2.Request) -> httpx2.Response:
        nonlocal calls
        calls += 1
        return httpx2.Response(200, json={"ucp": {"version": "2026-08-25"}})

    async with UCPClient(
        agent_profile_url=PROFILE,
        allowed_hosts=[store.host],
        http=httpx2.AsyncClient(transport=httpx2.MockTransport(handler)),
    ) as client:
        for _ in range(2):
            with pytest.raises(UCPError, match="services"):
                await client.connect(store.host)
    assert calls == 2


async def test_sessions_refresh_their_profile() -> None:
    store = StubStore()
    async with store.client() as client:
        session = await client.connect(store.host)
        store.carts_enabled = True
        refreshed = await session.refresh()
    assert refreshed.supports("dev.ucp.shopping.cart")


def test_clocks() -> None:
    system = SystemClock()
    assert system.now() <= system.now()
    assert system.utc_now().tzinfo is UTC
    fake = FakeClock(initial_epoch=0)
    assert fake.advance(5) == 5
    assert fake.utc_now() == datetime.fromtimestamp(5, UTC)
    with pytest.raises(ValueError, match="backwards"):
        fake.advance(-1)


def test_wire_json_is_strict() -> None:
    with pytest.raises(ValueError, match="Duplicate"):
        json_strict(b'{"a": 1, "a": 2}')
    with pytest.raises(ValueError, match="too deep"):
        json_strict(b"[" * 65 + b"]" * 65)
    with pytest.raises(ValueError, match="too deep"):
        json_strict(b"[" * 100_000 + b"]" * 100_000)
    assert json_strict(b"[" * 64 + b"]" * 64) is not None
    assert json_strict(b'{"a": [{"b": 1}], "c": "d"}') == {"a": [{"b": 1}], "c": "d"}
