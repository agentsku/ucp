"""Stateless MCP Streamable HTTP client binding (JSON-RPC 2.0 `tools/call`)."""

from __future__ import annotations

from importlib import metadata
from typing import Any

import httpx2

from ucp.core.errors import UCPError
from ucp.core.ids import new_trace_id
from ucp.core.wire import json_compact, json_strict
from ucp.transports._http_common import (
    _error_details,
    _HTTPTransport,
    _new_key,
    _ucp_error_reason,
    _ucp_error_severity,
    agent_header,
)

MODERN_MCP_VERSION = "2026-07-28"
_PACKAGE_VERSION = metadata.version("agentsku-ucp")


def _decode_mcp_response(resp: httpx2.Response, req_id: Any) -> Any:
    """Decode an `application/json` or `text/event-stream` MCP JSON-RPC HTTP response."""
    ctype = resp.headers.get("content-type", "").partition(";")[0].strip().lower()
    if ctype == "text/event-stream":
        text = resp.content.decode("utf-8", errors="replace")
        data_lines: list[str] = []
        messages: list[Any] = []
        for line in (*text.splitlines(), ""):
            if line.startswith("data:"):
                data_lines.append(line[5:].lstrip(" "))
            elif not line and data_lines:
                raw_event = "\n".join(data_lines)
                data_lines.clear()
                try:
                    messages.append(json_strict(raw_event.encode("utf-8")))
                except ValueError as exc:
                    raise UCPError("Invalid MCP SSE JSON event", code=502) from exc
        for msg in messages:
            if isinstance(msg, dict) and msg.get("id") == req_id:
                return msg
        return messages[-1] if messages else None
    if not resp.content:
        return None
    try:
        return json_strict(resp.content)
    except ValueError as exc:
        raise UCPError("Invalid MCP JSON response", code=502) from exc


def _parse_tool_result(operation: str, result: Any) -> dict[str, Any]:
    """Extract structured UCP output or raise `UCPError` from an MCP `CallToolResult` dict."""
    if not isinstance(result, dict):
        raise UCPError("Invalid MCP tool result", code=502)
    detail = result.get("structuredContent")
    if result.get("isError"):
        detail_dict = detail if isinstance(detail, dict) else {}
        raise UCPError(
            f"MCP tool {operation!r} returned isError=true",
            code=detail_dict.get("status"),
            reason=_ucp_error_reason(detail_dict),
            messages=detail_dict.get("messages"),
            details=_error_details(detail_dict),
            severity=_ucp_error_severity(detail_dict),
        )
    if isinstance(detail, dict):
        return detail
    content = result.get("content")
    if isinstance(content, list):
        for block in content:
            if (
                isinstance(block, dict)
                and block.get("type") == "text"
                and isinstance(block.get("text"), str)
            ):
                try:
                    parsed = json_strict(block["text"].encode("utf-8"))
                except ValueError:
                    return {"text": block["text"]}
                return parsed if isinstance(parsed, dict) else {"items": parsed}
    return {}


class MCPTransport(_HTTPTransport):
    """Stateless MCP Streamable HTTP client sending JSON-RPC 2.0 `tools/call` POSTs."""

    async def invoke(
        self,
        *,
        endpoint: str,
        operation: str,
        payload: dict[str, Any],
        agent_profile_url: str,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Call `operation` as an MCP `tools/call` and return its structured result."""
        key = _new_key(idempotency_key)
        req_id = new_trace_id()
        meta = {"ucp-agent": {"profile": agent_profile_url}, "idempotency-key": key}
        body = json_compact(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {
                    "name": operation,
                    "arguments": {**payload, "meta": meta},
                    "_meta": {
                        "io.modelcontextprotocol/protocolVersion": MODERN_MCP_VERSION,
                        "io.modelcontextprotocol/clientInfo": {
                            "name": "ucp",
                            "version": _PACKAGE_VERSION,
                        },
                        "io.modelcontextprotocol/clientCapabilities": {},
                    },
                },
            }
        )
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": MODERN_MCP_VERSION,
            "Mcp-Method": "tools/call",
            "Mcp-Name": operation,
            "UCP-Agent": agent_header(agent_profile_url),
            "Idempotency-Key": key,
        }
        resp = await self._send("POST", endpoint, headers, body)
        if resp.is_redirect:
            raise UCPError("MCP redirects are disabled", code=502)
        if resp.status_code >= 400:
            reply = _error_reply(resp, req_id)
            if reply is None:
                raise UCPError(f"MCP transport HTTP {resp.status_code}", code=resp.status_code)
            raise _jsonrpc_failure(operation, reply["error"])
        reply = _decode_mcp_response(resp, req_id)
        if (
            not isinstance(reply, dict)
            or reply.get("id") != req_id
            or ("result" in reply) == ("error" in reply)
        ):
            raise UCPError("Invalid or mismatched JSON-RPC response", code=502)
        if "error" in reply:
            raise _jsonrpc_failure(operation, reply["error"])
        return _parse_tool_result(operation, reply["result"])


def _error_reply(resp: httpx2.Response, req_id: Any) -> dict[str, Any] | None:
    """The JSON-RPC error a failed HTTP reply carries, if any. Stores answer some refusals with an
    HTTP error status and a JSON-RPC error body (Shopify: 422 for an unreachable agent profile,
    404 for an unknown product), which says more than the status alone."""
    try:
        reply = _decode_mcp_response(resp, req_id)
    except UCPError:
        return None
    if (
        isinstance(reply, dict)
        and reply.get("id") in (req_id, None)
        and isinstance(reply.get("error"), dict)
    ):
        return reply
    return None


def _jsonrpc_failure(operation: str, error: Any) -> UCPError:
    """A JSON-RPC error as a `UCPError`: its numeric code, and as `reason` the store's own error
    code (`data.code`, such as `profile_unreachable`) or the first UCP message code."""
    err = error if isinstance(error, dict) else {}
    code = err.get("code")
    data = err.get("data")
    reason = (
        data["code"]
        if isinstance(data, dict) and isinstance(data.get("code"), str)
        else _ucp_error_reason(data)
    )
    detail = data.get("content") if isinstance(data, dict) else None
    message = f"MCP JSON-RPC error for {operation!r}: {err.get('message', 'MCP error')}"
    if isinstance(detail, str) and detail.strip():
        message += f" ({detail.strip()})"
    return UCPError(message, code=code if isinstance(code, int) else 502, reason=reason)
