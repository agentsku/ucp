"""Shared HTTP transport retry and client response helpers (zero tenacity dependency)."""

from __future__ import annotations

import asyncio
import random
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any, Protocol

import httpx2

from ucp.core.errors import SEVERITIES, Severity, UCPError
from ucp.core.ids import new_idempotency_key, new_trace_id
from ucp.core.wire import json_strict

RETRYABLE_STATUSES: frozenset[int] = frozenset({429, 500, 502, 503, 504})

type Sleep = Callable[[float], Awaitable[None]]


def _retry_after(resp: httpx2.Response) -> float | None:
    raw = resp.headers.get("Retry-After")
    if raw is not None:
        try:
            seconds = float(raw)
            if seconds >= 0:
                return min(seconds, 10.0)
        except ValueError:
            try:
                retry_at = parsedate_to_datetime(raw)
                if retry_at.tzinfo is None:
                    retry_at = retry_at.replace(tzinfo=UTC)
                return min(10.0, max(0.0, (retry_at - datetime.now(UTC)).total_seconds()))
            except ValueError, TypeError:
                pass
    return None


async def _send_with_retry(
    send: Callable[[], Awaitable[httpx2.Response]],
    *,
    max_retries: int,
    backoff_base: float,
    sleep: Sleep,
) -> httpx2.Response:
    last_resp: httpx2.Response | None = None
    for attempt in range(max_retries + 1):
        try:
            resp = await send()
        except httpx2.TransportError as exc:
            if attempt >= max_retries:
                raise UCPError("UCP transport request failed", code=502) from exc
            delay = random.uniform(0.0, min(10.0, backoff_base * (2**attempt)))  # noqa: S311
            await sleep(delay)
            continue
        except httpx2.HTTPError as exc:
            raise UCPError("UCP transport request failed", code=502) from exc
        if resp.status_code not in RETRYABLE_STATUSES or attempt >= max_retries:
            return resp
        last_resp = resp
        retry_after = _retry_after(resp)
        delay = (
            retry_after
            if retry_after is not None
            else random.uniform(0.0, min(10.0, backoff_base * (2**attempt)))  # noqa: S311
        )
        await sleep(delay)
    if last_resp is not None:  # pragma: no cover
        return last_resp
    raise UCPError("Missing retry outcome", code=502)  # pragma: no cover


def _response_json(resp: httpx2.Response) -> Any:
    try:
        return json_strict(resp.content)
    except ValueError:
        return None


def _ucp_error_reason(data: Any) -> str | None:
    """Extract the first message code from a UCP error body (e.g. `version_unsupported`)."""
    if isinstance(data, dict):
        for msg in data.get("messages") or ():
            if isinstance(msg, dict) and isinstance(msg.get("code"), str):
                return msg["code"]
    return None


def _ucp_error_severity(data: Any) -> Severity | None:
    """The first message's UCP severity, when it is a known value."""
    if isinstance(data, dict):
        for msg in data.get("messages") or ():
            if isinstance(msg, dict) and msg.get("severity") in SEVERITIES:
                return msg["severity"]
    return None


def _error_details(data: Any) -> dict[str, Any]:
    """Extension blocks of a UCP error body (everything but the envelope keys)."""
    if not isinstance(data, dict):
        return {}
    return {
        k: v
        for k, v in data.items()
        if k not in ("messages", "status", "ucp") and isinstance(k, str)
    }


def agent_header(profile_url: str) -> str:
    """The `UCP-Agent` header: a structured-field dictionary naming the agent's profile URL, as an
    RFC 8941 string (backslashes and quotes escaped; other characters must be printable ASCII)."""
    if not profile_url.isascii() or not profile_url.isprintable():
        raise UCPError("Agent profile URL must be printable ASCII")
    escaped = profile_url.replace("\\", "\\\\").replace('"', '\\"')
    return f'profile="{escaped}"'


class UCPTransport(Protocol):
    """Low-level transport binding for invoking UCP operations."""

    async def invoke(
        self,
        *,
        endpoint: str,
        operation: str,
        payload: dict[str, Any],
        agent_profile_url: str,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]: ...


class _HTTPTransport:
    def __init__(
        self,
        http: httpx2.AsyncClient,
        *,
        max_retries: int = 2,
        backoff_base: float = 0.25,
        sleep: Sleep = asyncio.sleep,
    ) -> None:
        self._http = http
        self._max_retries = max_retries
        self._backoff_base = backoff_base
        self._sleep = sleep

    async def _send(
        self, method: str, url: str, headers: dict[str, str], body: bytes | None
    ) -> httpx2.Response:
        async def attempt() -> httpx2.Response:
            attempt_headers = {**headers, "Request-Id": new_trace_id()}
            from ucp.client.profile_fetcher import check_transport, read_limited

            check_transport(self._http, url)
            attempt_headers["Accept-Encoding"] = "identity"
            async with self._http.stream(
                method, url, content=body, headers=attempt_headers, follow_redirects=False
            ) as resp:
                raw = await read_limited(resp, 1_048_576)
                return httpx2.Response(resp.status_code, headers=resp.headers, content=raw)

        async with asyncio.timeout(30):
            return await _send_with_retry(
                attempt,
                max_retries=self._max_retries,
                backoff_base=self._backoff_base,
                sleep=self._sleep,
            )


def _new_key(idempotency_key: str | None) -> str:
    return idempotency_key or new_idempotency_key()
