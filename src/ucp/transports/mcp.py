"""Zero-dependency stateless MCP Streamable HTTP client & server bindings (JSON-RPC 2.0)."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from importlib import metadata
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import httpx2

from ucp.core.errors import UCPError
from ucp.core.ids import new_trace_id
from ucp.jose import json_compact, json_strict
from ucp.protocol.operations import OPERATION_PORTS, ROUTES, input_schema
from ucp.protocol.policy import normalize_authority
from ucp.protocol.signatures import agent_header
from ucp.transports._asgi import (
    ASGIApp,
    Receive,
    Scope,
    Send,
    read_asgi_body,
    send_asgi_response,
    send_json_response,
    ucp_error_payload,
)
from ucp.transports._http_common import (
    _error_details,
    _HTTPTransport,
    _new_key,
    _ucp_error_reason,
    _ucp_error_severity,
)

if TYPE_CHECKING:
    from ucp.server.pipeline import RequestPipeline
    from ucp.server.shop import Shop

MODERN_MCP_VERSION = "2026-07-28"
LEGACY_MCP_VERSIONS: tuple[str, ...] = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
SUPPORTED_MCP_VERSIONS: tuple[str, ...] = (MODERN_MCP_VERSION, *LEGACY_MCP_VERSIONS)
_PACKAGE_VERSION = metadata.version("agentsku-ucp")
_SERVER_INFO: dict[str, str] = {"name": "ucp", "version": _PACKAGE_VERSION}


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
    """Stateless zero-dependency MCP Streamable HTTP client sending signed JSON-RPC 2.0 POSTs."""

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
            raise UCPError(f"MCP transport HTTP {resp.status_code}", code=resp.status_code)
        reply = _decode_mcp_response(resp, req_id)
        if (
            not isinstance(reply, dict)
            or reply.get("id") != req_id
            or ("result" in reply) == ("error" in reply)
        ):
            raise UCPError("Invalid or mismatched JSON-RPC response", code=502)
        if "error" in reply:
            err = reply["error"] if isinstance(reply["error"], dict) else {}
            code = err.get("code")
            raise UCPError(
                f"MCP JSON-RPC error for {operation!r}: {err.get('message', 'MCP error')}",
                code=code if isinstance(code, int) else 502,
                reason=_ucp_error_reason(err.get("data")),
            )
        return _parse_tool_result(operation, reply["result"])


def create_app(
    shop: Shop,
    *,
    pipeline: RequestPipeline | None = None,
    mcp_path: str = "/mcp",
    public_base_url: str = "https://shop.example",
    trusted_proxies: Iterable[str] = (),
) -> ASGIApp:
    """Create a zero-dependency ASGI app exposing `/.well-known/ucp` and stateless MCP."""
    from ucp.server.pipeline import RequestPipeline
    from ucp.transports._asgi import create_ucp_asgi_app

    return create_ucp_asgi_app(
        pipeline or RequestPipeline(shop),
        public_base_url=public_base_url,
        mcp_path=mcp_path,
        trusted_proxies=trusted_proxies,
    )


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _routing_header_mismatch(
    headers: Mapping[str, str], method: str, params: Mapping[str, Any]
) -> str | None:
    """SEC-23: gateways route and rate-limit on `Mcp-Method`/`Mcp-Name` (SEP-2243), so a
    request whose headers disagree with its JSON-RPC body must not reach the handler."""
    version = headers.get("mcp-protocol-version")
    if version is not None and version not in SUPPORTED_MCP_VERSIONS:
        return "Unsupported MCP-Protocol-Version"
    header_method = headers.get("mcp-method")
    if header_method is not None and header_method != method:
        return "Mcp-Method header does not match the request body"
    header_name = headers.get("mcp-name")
    if header_name is not None:
        name = params.get("uri") if method.startswith("resources/") else params.get("name")
        if header_name != name:
            return "Mcp-Name header does not match the request body"
    return None


def _is_modern_mcp(headers: Mapping[str, str], params: Mapping[str, Any]) -> bool:
    if headers.get("mcp-protocol-version") == MODERN_MCP_VERSION:
        return True
    meta = params.get("_meta")
    return (
        isinstance(meta, Mapping)
        and meta.get("io.modelcontextprotocol/protocolVersion") == MODERN_MCP_VERSION
    )


class MCPBinding:
    """Stateless zero-dependency MCP Streamable HTTP ASGI endpoint (2026-07-28 + legacy)."""

    def __init__(self, pipe: RequestPipeline, base: str) -> None:
        self.pipe = pipe
        parsed = urlsplit(base)
        self._scheme = (parsed.scheme or "https").lower()
        self._authority = normalize_authority(base, default_scheme=self._scheme)
        self.schemas = {
            name: input_schema(name, extension_fields=pipe.shop.extension_fields())
            for name in ROUTES
            if getattr(pipe.shop, OPERATION_PORTS[name], None) is not None
        }

    def _discover_result(self) -> dict[str, Any]:
        return {
            "resultType": "complete",
            "supportedVersions": list(SUPPORTED_MCP_VERSIONS),
            "capabilities": {"tools": {}},
            "_meta": {"io.modelcontextprotocol/serverInfo": dict(_SERVER_INFO)},
            "ttlMs": 300_000,
            "cacheScope": "public",
        }

    def _initialize_result(self, params: Mapping[str, Any]) -> dict[str, Any]:
        requested = params.get("protocolVersion")
        version = requested if requested in LEGACY_MCP_VERSIONS else "2025-11-25"
        return {
            "protocolVersion": version,
            "capabilities": {"tools": {}},
            "serverInfo": dict(_SERVER_INFO),
        }

    def _list_tools_result(self, *, modern: bool) -> dict[str, Any]:
        tools = [{"name": name, "inputSchema": schema} for name, schema in self.schemas.items()]
        if modern:
            return {
                "resultType": "complete",
                "tools": tools,
                "ttlMs": 300_000,
                "cacheScope": "public",
            }
        return {"tools": tools}

    async def _call_tool(
        self,
        *,
        req_id: Any,
        params: Mapping[str, Any],
        raw: bytes,
        url: str,
        headers: Mapping[str, str],
        modern: bool,
    ) -> tuple[dict[str, Any], dict[str, str]]:
        from ucp.server.pipeline import PipelineRequest

        name = params.get("name")
        args = params.get("arguments")
        if args is None:
            args = {}
        if not isinstance(name, str) or name not in self.schemas or not isinstance(args, dict):
            return _jsonrpc_error(req_id, -32602, "Invalid tool request"), {}
        meta = args.get("meta", {})
        if not isinstance(meta, dict):
            return _jsonrpc_error(req_id, -32602, "Invalid tool request"), {}
        key = headers.get("idempotency-key")
        if key is not None and meta.get("idempotency-key", key) != key:
            return _jsonrpc_error(req_id, -32602, "Conflicting idempotency keys"), {}
        resolved_key = meta.get("idempotency-key", key)
        if resolved_key is not None and not isinstance(resolved_key, str):
            return _jsonrpc_error(req_id, -32602, "Invalid idempotency key"), {}

        try:
            resp = await self.pipe.handle(
                PipelineRequest(
                    operation=name,
                    method="POST",
                    url=url,
                    headers=headers,
                    raw_body=raw,
                    payload=args,
                    idempotency_key=resolved_key,
                )
            )
        except UCPError as exc:
            err_result: dict[str, Any] = {
                "isError": True,
                "structuredContent": {"status": exc.http_status or 400, **ucp_error_payload(exc)},
                "content": [{"type": "text", "text": exc.public_message}],
            }
            if modern:
                err_result["resultType"] = "complete"
            return {"jsonrpc": "2.0", "id": req_id, "result": err_result}, {}

        ok_result: dict[str, Any] = {
            "structuredContent": resp.body,
            "content": [{"type": "text", "text": json_compact(resp.body).decode("utf-8")}],
        }
        if modern:
            ok_result["resultType"] = "complete"
        return {"jsonrpc": "2.0", "id": req_id, "result": ok_result}, dict(resp.headers)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Serve one stateless MCP JSON-RPC request (Origin, routing headers and body checked)."""
        headers: dict[str, str] = scope["ucp.headers"]
        origin = headers.get("origin")
        if origin is not None:
            try:
                origin_auth = normalize_authority(origin, default_scheme=self._scheme)
            except UCPError:
                origin_auth = ""
            if origin_auth != self._authority:
                await send_json_response(
                    send,
                    _jsonrpc_error(None, -32600, "Forbidden Origin"),
                    status=403,
                    headers={"cache-control": "no-store"},
                )
                return

        raw = await read_asgi_body(receive, max_bytes=self.pipe.config.max_body_bytes)
        try:
            msg = json_strict(raw)
        except ValueError:
            await send_json_response(
                send,
                _jsonrpc_error(None, -32700, "Parse error"),
                status=400,
                headers={"cache-control": "no-store"},
            )
            return

        if (
            not isinstance(msg, dict)
            or msg.get("jsonrpc") != "2.0"
            or not isinstance(msg.get("method"), str)
            or not msg["method"]
        ):
            bad_id = msg.get("id") if isinstance(msg, dict) else None
            await send_json_response(
                send,
                _jsonrpc_error(bad_id, -32602, "Invalid request"),
                status=400,
                headers={"cache-control": "no-store"},
            )
            return

        if "id" not in msg:
            await send_asgi_response(
                send, status=202, body=b"", headers={"cache-control": "no-store"}
            )
            return

        req_id = msg["id"]
        raw_params = msg.get("params")
        if raw_params is not None and not isinstance(raw_params, dict):
            await send_json_response(
                send,
                _jsonrpc_error(req_id, -32602, "Invalid params"),
                status=400,
                headers={"cache-control": "no-store"},
            )
            return
        params: dict[str, Any] = raw_params or {}
        method: str = msg["method"]
        if (mismatch := _routing_header_mismatch(headers, method, params)) is not None:
            await send_json_response(
                send,
                _jsonrpc_error(req_id, -32600, mismatch),
                status=400,
                headers={"cache-control": "no-store"},
            )
            return
        modern = _is_modern_mcp(headers, params)
        extra_headers: dict[str, str] = {}

        match method:
            case "server/discover":
                reply: dict[str, Any] = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": self._discover_result(),
                }
            case "initialize":
                reply = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": self._initialize_result(params),
                }
            case "ping":
                reply = {"jsonrpc": "2.0", "id": req_id, "result": {}}
            case "tools/list":
                reply = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": self._list_tools_result(modern=modern),
                }
            case "tools/call":
                reply, extra_headers = await self._call_tool(
                    req_id=req_id,
                    params=params,
                    raw=raw,
                    url=scope["ucp.url"],
                    headers=headers,
                    modern=modern,
                )
            case _:
                reply = _jsonrpc_error(req_id, -32601, f"Method not found: {method}")

        await send_json_response(
            send,
            reply,
            status=200,
            headers={"cache-control": "no-store", **extra_headers},
        )
