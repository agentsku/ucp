import httpx2
import pytest

from ucp.client import CircuitBreaker, SafeHTTPSHostPolicy, SafeProfileFetcher
from ucp.core import CircuitOpenError, FakeClock, UCPError


async def test_safe_profile_fetcher_ssrf_cache_and_circuit_breaker() -> None:
    """Checks, in order:

    - Blocks non-HTTPS and private/link-local/IPv4-mapped/CGNAT DNS resolutions.
    - Redirects blocked.
    - Oversized body blocked while streaming.
    - Valid fetch cached per Cache-Control max-age=60 and bounded TinyLFU.
    - Redirect + huge + 1 cached agent fetch.
    - Bounded eviction when exceeding max_cache_entries=2.
    - Repeated failures trip circuit breaker, then recover with single-probe gating.
    - Half-open allows one probe and rejects concurrent callers until resolved.
    """
    clk = FakeClock(1000.0)
    breaker = CircuitBreaker(failure_threshold=2, recovery_timeout_seconds=30.0, clock=clk)
    hits = 0

    def handler(request: httpx2.Request) -> httpx2.Response:
        nonlocal hits
        hits += 1
        if request.url.path == "/redirect":
            return httpx2.Response(302, headers={"Location": "https://127.0.0.1/"})
        if request.url.path == "/huge":
            return httpx2.Response(200, content=b"x" * 1000)
        if request.url.path == "/fail":
            return httpx2.Response(500)
        return httpx2.Response(
            200,
            json={"keys": []},
            headers={"Cache-Control": "max-age=60"},
        )

    def public_dns(host: str, port: int) -> list[str]:
        del port
        if host == "private.example":
            return ["127.0.0.1"]
        if host == "metadata.example":
            return ["169.254.169.254"]
        if host == "mapped.example":
            return ["::ffff:127.0.0.1"]
        if host == "cgnat.example":
            return ["100.64.0.1"]
        return ["93.184.216.34"]

    async with httpx2.AsyncClient(transport=httpx2.MockTransport(handler)) as http:
        fetcher = SafeProfileFetcher(
            http=http,
            max_bytes=500,
            max_ttl_seconds=120.0,
            max_cache_entries=2,
            clock=clk,
            resolver=public_dns,
            breaker=breaker,
        )
        with pytest.raises(UCPError, match="clean HTTPS"):
            await fetcher.fetch("http://shop.example/.well-known/ucp")
        with pytest.raises(UCPError, match="forbidden non-public IP"):
            await fetcher.fetch("https://private.example/.well-known/ucp")
        with pytest.raises(UCPError, match="forbidden non-public IP"):
            await fetcher.fetch("https://metadata.example/.well-known/ucp")
        with pytest.raises(UCPError, match="forbidden non-public IP"):
            await fetcher.fetch("https://mapped.example/.well-known/ucp")
        with pytest.raises(UCPError, match="forbidden non-public IP"):
            await fetcher.fetch("https://cgnat.example/.well-known/ucp")

        with pytest.raises(UCPError, match="Redirects are not permitted"):
            await fetcher.fetch("https://redir.example/redirect")

        with pytest.raises(UCPError, match="byte limit"):
            await fetcher.fetch("https://huge.example/huge")

        doc = await fetcher.fetch("https://agent.example/.well-known/ucp")
        assert doc == {"keys": []}
        clk.advance(59.0)
        await fetcher.fetch("https://agent.example/.well-known/ucp")
        assert hits == 3
        clk.advance(2.0)
        await fetcher.fetch("https://agent.example/.well-known/ucp")
        assert hits == 4

        await fetcher.fetch("https://agent2.example/.well-known/ucp")
        await fetcher.fetch("https://agent3.example/.well-known/ucp")
        fetcher._cache.run_pending_tasks()
        assert (
            sum(
                fetcher._cache.get(f"https://{h}/.well-known/ucp") is not None
                for h in ("agent.example", "agent2.example", "agent3.example")
            )
            == 2
        )

        for _ in range(2):
            with pytest.raises(UCPError):
                await fetcher.fetch("https://flaky.example/fail")
        assert breaker.is_open("flaky.example")
        with pytest.raises(CircuitOpenError):
            await fetcher.fetch("https://flaky.example/fail")
        clk.advance(31.0)
        assert not breaker.is_open("flaky.example")

        breaker.check("flaky.example")
        with pytest.raises(CircuitOpenError):
            breaker.check("flaky.example")
        breaker.record_failure("flaky.example")
        assert breaker.is_open("flaky.example")


def test_safe_https_host_policy() -> None:
    policy = SafeHTTPSHostPolicy()
    assert policy.validate_merchant_host("https://Shop.Example") == "shop.example"
    assert (
        policy.validate_service_endpoint(
            "https://api.shop.example/mcp", merchant_host="www.shop.example"
        )
        == "https://api.shop.example/mcp"
    )
    with pytest.raises(UCPError):
        policy.validate_merchant_host("127.0.0.1")
    with pytest.raises(UCPError):
        policy.validate_merchant_host("localhost")
    with pytest.raises(UCPError):
        policy.validate_service_endpoint("https://evil.example/mcp", merchant_host="shop.example")
