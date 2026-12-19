"""UCP REST (HTTPS JSON) client transport binding."""

from __future__ import annotations

from typing import Any

from ucp.core.errors import UCPError
from ucp.core.paths import safe_path_segment
from ucp.core.wire import json_compact
from ucp.protocol.operations import ROUTES
from ucp.transports._http_common import (
    _error_details,
    _HTTPTransport,
    _new_key,
    _response_json,
    _ucp_error_reason,
    _ucp_error_severity,
    agent_header,
)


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
