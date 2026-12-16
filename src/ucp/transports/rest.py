"""UCP REST transport: client `RESTTransport` and server `create_app(shop)` ASGI binding."""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING, Any

from ucp.core.errors import UCPError
from ucp.core.paths import safe_path_segment
from ucp.jose import json_compact
from ucp.protocol.operations import ROUTES
from ucp.protocol.signatures import agent_header
from ucp.transports._http_common import (
    _error_details,
    _HTTPTransport,
    _new_key,
    _response_json,
    _ucp_error_reason,
    _ucp_error_severity,
)

if TYPE_CHECKING:
    from ucp.server.pipeline import RequestPipeline
    from ucp.server.shop import Shop
    from ucp.transports._asgi import ASGIApp


class RESTTransport(_HTTPTransport):
    """UCP REST (HTTPS JSON) client transport binding."""

    async def invoke(
        self,
        *,
        endpoint: str,
        operation: str,
        payload: dict[str, Any],
        agent_profile_url: str,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Invoke a UCP operation against the merchant's REST endpoints."""
        route = ROUTES.get(operation)
        if route is None:
            raise UCPError(f"Unsupported REST operation: {operation!r}")
        method, template, body_key = route
        path = template
        if "{id}" in template:
            try:
                segment = safe_path_segment(payload.get("id") or "")
            except ValueError as exc:
                raise UCPError(
                    f"REST operation {operation!r} requires a safe 'id'", code=400
                ) from exc
            path = template.replace("{id}", segment)

        headers = {
            "Accept": "application/json",
            "UCP-Agent": agent_header(agent_profile_url),
        }
        body: bytes | None = None
        if method != "GET":
            raw_body = payload.get(body_key, {}) if body_key else {}
            body = json_compact(raw_body if isinstance(raw_body, dict) else {})
            headers["Content-Type"] = "application/json"
            headers["Idempotency-Key"] = _new_key(idempotency_key)

        resp = await self._send(method, f"{endpoint.rstrip('/')}{path}", headers, body)
        data = _response_json(resp)
        if resp.status_code >= 300:
            raise UCPError(
                f"REST transport HTTP {resp.status_code} for {operation!r}",
                code=resp.status_code,
                reason=_ucp_error_reason(data),
                messages=data.get("messages") if isinstance(data, dict) else None,
                details=_error_details(data),
                severity=_ucp_error_severity(data),
            )
        if data is None:
            raise UCPError(f"REST endpoint returned non-JSON response for {operation!r}")
        return data if isinstance(data, dict) else {"items": data}


def create_app(
    shop: Shop,
    *,
    pipeline: RequestPipeline | None = None,
    prefix: str = "/ucp",
    mcp_path: str | None = None,
    public_base_url: str = "https://shop.example",
    trusted_proxies: Iterable[str] = (),
) -> ASGIApp:
    """Create a zero-dependency ASGI app for REST, optional MCP, and discovery."""
    from ucp.server.pipeline import RequestPipeline
    from ucp.transports._asgi import create_ucp_asgi_app

    return create_ucp_asgi_app(
        pipeline or RequestPipeline(shop),
        public_base_url=public_base_url,
        rest_prefix=prefix,
        mcp_path=mcp_path,
        trusted_proxies=trusted_proxies,
    )
