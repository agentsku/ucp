"""SSRF-safe UCP profile fetcher with DNS IP checks, size caps, and Moka TinyLFU caching."""

from __future__ import annotations

import asyncio
import socket
from collections.abc import Callable, Iterable
from copy import deepcopy
from threading import Lock
from typing import Any
from weakref import WeakValueDictionary

import httpcore2
import httpx2
from moka_py import Moka

from ucp.client.resilience import CircuitBreaker
from ucp.core.clock import Clock, SystemClock
from ucp.core.errors import UCPError
from ucp.core.wire import json_strict
from ucp.protocol.policy import clean_url, is_forbidden_ip

type HostResolver = Callable[[str, int], list[str]]


def _default_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos]


def _resolve_public_ips(resolver: HostResolver, host: str, port: int) -> list[str]:
    try:
        ips = resolver(host, port)
    except OSError as exc:
        raise UCPError("Could not resolve profile host", code=400) from exc
    if not ips:
        raise UCPError(f"Profile host {host!r} resolved to no addresses", code=400)
    for ip in ips:
        if is_forbidden_ip(ip):
            raise UCPError(
                "Profile host resolves to forbidden non-public IP",
                code=403,
                reason="ssrf_blocked",
            )
    return ips


class _SSRFGuardedBackend(httpcore2.AsyncNetworkBackend):
    """`httpcore2` network backend that validates DNS and pins public IPs at connect time."""

    def __init__(
        self,
        resolver: HostResolver,
        inner: httpcore2.AsyncNetworkBackend | None = None,
    ) -> None:
        self._resolver = resolver
        self._inner: httpcore2.AsyncNetworkBackend = inner or httpcore2.AnyIOBackend()  # ty: ignore[invalid-assignment]

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,  # noqa: ASYNC109 - httpcore2 backend interface
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore2.AsyncNetworkStream:
        ips = await asyncio.to_thread(_resolve_public_ips, self._resolver, host, port)
        last_exc: Exception | None = None
        for ip in ips:
            try:
                return await self._inner.connect_tcp(
                    ip,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (OSError, httpcore2.ConnectError) as exc:
                last_exc = exc
        if last_exc is not None:
            raise last_exc
        raise UCPError(f"Could not connect to {host!r}", code=502)

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,  # noqa: ASYNC109 - httpcore2 backend interface
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore2.AsyncNetworkStream:  # pragma: no cover
        raise UCPError("Unix sockets are not permitted for profile fetches", code=403)

    async def sleep(self, seconds: float) -> None:  # pragma: no cover
        await self._inner.sleep(seconds)


class _GuardedTransport(httpx2.AsyncHTTPTransport):
    """`httpx2` transport whose `httpcore2` pool connects through the SSRF-checking backend.

    HTTPX2 2.18 does not expose `network_backend`, so the pool is built directly while httpx2's
    stream and error adapters are reused.
    """

    def __init__(self, resolver: HostResolver):
        self._pool = httpcore2.AsyncConnectionPool(
            ssl_context=httpx2.create_ssl_context(trust_env=False),
            network_backend=_SSRFGuardedBackend(resolver),
            max_connections=100,
            max_keepalive_connections=20,
            keepalive_expiry=5.0,
        )


def make_guarded_client(
    *, resolver: HostResolver = _default_resolver, timeout: float = 15.0
) -> httpx2.AsyncClient:
    """An `httpx2` client for untrusted hosts: IP checks at connect time, no environment proxies, no
    redirects, identity encoding only.
    """
    return httpx2.AsyncClient(
        transport=_GuardedTransport(resolver),
        trust_env=False,
        follow_redirects=False,
        timeout=timeout,
        headers={"Accept-Encoding": "identity"},
    )


def check_transport(http: httpx2.AsyncClient, url: str) -> str:
    """Validate `url` and refuse any client not built by `make_guarded_client()` (test transports
    excepted); return the URL's host.
    """
    parsed = clean_url(url)
    transport = http._transport_for_url(httpx2.URL(url))
    if not isinstance(transport, (_GuardedTransport, httpx2.MockTransport, httpx2.ASGITransport)):
        raise UCPError("Use make_guarded_client() for network requests", code=400)
    return parsed.hostname or ""


async def read_limited(response: httpx2.Response, limit: int) -> bytes:
    """Read at most `limit` bytes of an uncompressed response body, failing as soon as it is exceeded."""
    if response.headers.get("content-encoding", "identity").lower() != "identity":
        raise UCPError("Compressed response not permitted", code=502)
    buf = bytearray()
    async for chunk in response.aiter_bytes():
        if len(buf) + len(chunk) > limit:
            raise UCPError("Response exceeded byte limit", code=502, reason="response_too_large")
        buf.extend(chunk)
    return bytes(buf)


def _parse_max_age(headers: httpx2.Headers, *, cap_seconds: float) -> float:
    """Cache lifetime from `Cache-Control` and `Age`, capped at `cap_seconds`.

    Only the private `max-age` counts. Ambiguous freshness (`no-store`, `no-cache`, duplicate or
    malformed values) yields 0, so it can never extend how long a key is trusted.
    """
    lifetime = None
    for directive in headers.get_list("cache-control", split_commas=True):
        name, _, value = directive.lower().partition("=")
        if name.strip() in {"no-store", "no-cache"}:
            return 0.0
        if name.strip() == "max-age":
            value = value.strip().strip('"')
            if lifetime is not None or not value.isdecimal():
                return 0.0
            lifetime = float(value)
    age = headers.get("age", "0")
    if not age.isdecimal():
        return 0.0
    remaining = (300 if lifetime is None else lifetime) - float(age)
    return min(cap_seconds, max(0.0, remaining))


class _MissBudget:
    """Per-target-host budget for cache misses (SEC-01): only outbound fetches are limited, so a
    warm cache keeps serving, and memory stays bounded however many hosts are named."""

    def __init__(self, *, max_misses: int, window_seconds: float, max_hosts: int) -> None:
        self._max, self._window = max_misses, window_seconds
        self._hits: Moka[str, list[float]] = Moka(max(1, max_hosts), ttl=window_seconds)
        self._lock = Lock()

    def take(self, host: str, now: float) -> bool:
        with self._lock:
            recent = [t for t in self._hits.get(host) or () if t > now - self._window]
            if len(recent) >= self._max:
                return False
            self._hits.set(host, [*recent, now])
            return True


class SafeProfileFetcher:
    """Fetches caller/merchant UCP profiles safely (SSRF defenses + Moka TinyLFU cache).

    - HTTPS only, no automatic redirects (`follow_redirects=False`)
    - Non-blocking DNS resolution + connect-time IP pinning rejecting non-public IPs
    - Short timeout and streaming response byte size cap
    - Thread-safe TinyLFU cache via `moka_py.Moka` honoring `Cache-Control` capped by `max_ttl_seconds`
    - Failure rate-limiting via per-host `CircuitBreaker`
    - At most `max_misses_per_host` outbound fetches per host per `miss_window_seconds`
      (SEC-01); cache hits are never limited
    """

    def __init__(
        self,
        *,
        http: httpx2.AsyncClient | None = None,
        timeout: float = 5.0,
        max_bytes: int = 262_144,
        max_ttl_seconds: float = 3600.0,
        max_cache_entries: int = 256,
        clock: Clock | None = None,
        timer: Callable[[], float] | None = None,
        resolver: HostResolver = _default_resolver,
        breaker: CircuitBreaker | None = None,
        max_misses_per_host: int = 30,
        miss_window_seconds: float = 60.0,
    ) -> None:
        self._owns_http = http is None
        self._http = http or make_guarded_client(timeout=timeout, resolver=resolver)
        self._timeout = timeout
        self._locks: WeakValueDictionary[str, asyncio.Lock] = WeakValueDictionary()
        self._max_bytes = max_bytes
        self._max_ttl = max_ttl_seconds
        clock = clock or SystemClock()
        self._timer = timer or clock.now
        self._resolver = resolver
        self._breaker = breaker or CircuitBreaker(
            failure_threshold=3, recovery_timeout_seconds=30.0, clock=clock
        )
        self._misses = _MissBudget(
            max_misses=max_misses_per_host,
            window_seconds=miss_window_seconds,
            max_hosts=max(1, max_cache_entries) * 4,
        )
        self._cache_enabled = max_cache_entries > 0
        self._cache: Moka[str, tuple[dict[str, Any], float]] = Moka(max(1, max_cache_entries))

    async def aclose(self) -> None:
        """Close the owned HTTP client if constructed internally."""
        if self._owns_http:
            await self._http.aclose()

    def validate_url(self, profile_url: str) -> tuple[str, str]:
        """Validate HTTPS URL and verify resolved IPs are public (no SSRF)."""
        parsed = clean_url(profile_url)
        host = parsed.hostname or ""
        return host, _resolve_public_ips(self._resolver, host, 443)[0]

    def invalidate(self, profile_url: str) -> None:
        """Discard a profile, for example when merchant validation fails."""
        self._cache.remove(profile_url)

    async def fetch(self, profile_url: str, *, force_refresh: bool = False) -> dict[str, Any]:
        """Safely fetch, validate, and TinyLFU/TTL-cache a JSON profile document.

        Only the call that started a network request records circuit-breaker success or failure for
        the host.
        """
        host = None
        try:
            async with (
                asyncio.timeout(self._timeout),
                self._locks.setdefault(profile_url, asyncio.Lock()),
            ):
                if (
                    not force_refresh
                    and self._cache_enabled
                    and (entry := self._cache.get(profile_url)) is not None
                ):
                    if self._timer() < entry[1]:
                        return deepcopy(entry[0])
                    self._cache.remove(profile_url)
                target = check_transport(self._http, profile_url)
                self._breaker.check(target)
                if not self._misses.take(target, self._timer()):
                    raise UCPError(
                        "Too many profile fetches for this host", code=429, reason="rate_limited"
                    )
                host = target
                if not self._owns_http and self._resolver is not _default_resolver:
                    await asyncio.to_thread(self.validate_url, profile_url)
                data, ttl = await self._download(profile_url)
                self._breaker.record_success(host)
                self.invalidate(profile_url)
                if ttl > 0 and self._cache_enabled:
                    self._cache.set(profile_url, (data, self._timer() + ttl), ttl=ttl)
                return deepcopy(data)
        except (httpx2.HTTPError, TimeoutError, UCPError) as exc:
            if host is not None:
                self._breaker.record_failure(host)
            if isinstance(exc, UCPError):
                raise
            raise UCPError("Failed to fetch profile", code=502) from exc
        finally:
            if host is not None:
                self._breaker.cancel_probe(host)

    async def _download(self, profile_url: str) -> tuple[dict[str, Any], float]:
        async with self._http.stream(
            "GET",
            profile_url,
            headers={"Accept": "application/json", "Accept-Encoding": "identity"},
            follow_redirects=False,
        ) as resp:
            status_code = resp.status_code
            resp_headers = resp.headers
            if 300 <= status_code < 400:
                raise UCPError(
                    f"Redirects are not permitted when fetching profile {profile_url!r}",
                    code=400,
                    reason="redirect_blocked",
                )
            if status_code != 200:
                raise UCPError(
                    f"Profile fetch returned HTTP {status_code} for {profile_url!r}",
                    code=502,
                )
            raw = await read_limited(resp, self._max_bytes)
        try:
            data = json_strict(raw)
        except (ValueError, RecursionError) as exc:
            raise UCPError(f"Profile {profile_url!r} is not valid JSON", code=502) from exc
        if not isinstance(data, dict):
            raise UCPError(f"Profile {profile_url!r} must be a JSON object", code=502)

        return data, _parse_max_age(resp_headers, cap_seconds=self._max_ttl)
