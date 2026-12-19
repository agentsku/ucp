"""Zero-dependency ASGI router and shared HTTP boundaries for REST and MCP."""

from __future__ import annotations

import ipaddress
from collections.abc import Awaitable, Callable, Iterable, Mapping, MutableMapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import unquote, urlsplit

import httpx2

from ucp.core.errors import PayloadTooLargeError, UCPError
from ucp.core.paths import safe_path_segment
from ucp.jose import json_compact, json_strict
from ucp.protocol.operations import ROUTES
from ucp.protocol.policy import normalize_authority
from ucp.protocol.versions import DEFAULT_UCP_VERSION

if TYPE_CHECKING:
    from ucp.server.pipeline import RequestPipeline

type Scope = MutableMapping[str, Any]
type Message = MutableMapping[str, Any]
type Receive = Callable[[], Awaitable[Message]]
type Send = Callable[[Message], Awaitable[None]]
type ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]
type _Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_trusted_proxies(proxies: Iterable[str]) -> tuple[_Network, ...]:
    """Parse proxy addresses/CIDRs whose `X-Forwarded-Host`/`-Proto` headers are honored."""
    try:
        return tuple(ipaddress.ip_network(p.strip(), strict=False) for p in proxies)
    except ValueError as exc:
        raise ValueError("trusted_proxies must be IP addresses or CIDR networks") from exc


def _from_trusted_proxy(scope: Scope, trusted: tuple[_Network, ...]) -> bool:
    client = scope.get("client")
    if not trusted or not client:
        return False
    try:
        peer = ipaddress.ip_address(str(client[0]))
    except ValueError:
        return False
    return any(peer in net for net in trusted)


def _forwarded(headers: Mapping[str, str], name: str) -> str | None:
    """Read one forwarded header from a trusted proxy.

    Only a single trusted hop is supported: a comma-separated list means the chain is ambiguous and
    is rejected.
    """
    value = headers.get(name)
    if value is None:
        return None
    value = value.strip()
    if not value or "," in value:
        raise UCPError(f"Ambiguous {name}", code=400, reason="invalid_request")
    return value


_CREATE_OPERATIONS = frozenset({"create_cart", "create_checkout"})
_SINGLE_HEADERS = frozenset(
    {
        "host",
        "ucp-agent",
        "idempotency-key",
        "content-type",
        "content-length",
        "signature",
        "signature-input",
        "content-digest",
        "mcp-protocol-version",
        "mcp-method",
        "mcp-name",
    }
)


def decode_asgi_headers(scope: Mapping[str, Any]) -> dict[str, str]:
    """Decode raw ASGI header tuples and reject duplicate security-critical headers."""
    headers = httpx2.Headers(scope["headers"], encoding="latin-1")
    if any(len(headers.get_list(name)) > 1 for name in _SINGLE_HEADERS):
        raise UCPError("Duplicate request header", code=400)
    return dict(headers)


def ucp_error_payload(exc: UCPError) -> dict[str, Any]:
    """Format a `UCPError` as a UCP `messages` error envelope (plus extension `details`).

    Every response carries `ucp` (PROTO-01); errors say so with `status: "error"`.
    """
    return {
        **exc.details,
        "ucp": {"version": DEFAULT_UCP_VERSION, "status": "error"},
        "messages": [
            {
                "type": "error",
                "code": exc.reason or "ucp_error",
                "content": exc.public_message,
                "severity": exc.severity,
            }
        ],
    }


def parse_json_body(raw: bytes) -> dict[str, Any]:
    """Parse raw request bytes into a JSON object or raise `UCPError` 400."""
    if not raw:
        return {}
    try:
        parsed = json_strict(raw)
    except ValueError as exc:
        raise UCPError("Request body is not valid JSON", code=400, reason="invalid_json") from exc
    if not isinstance(parsed, dict):
        raise UCPError("Request body must be a JSON object", code=400, reason="invalid_json")
    return parsed


async def read_asgi_body(receive: Receive, *, max_bytes: int) -> bytes:
    """Stream an ASGI HTTP request body, aborting before reading past `max_bytes`."""
    chunks = bytearray()
    while True:
        message = await receive()
        if message.get("type") == "http.disconnect":
            raise UCPError("Client disconnected", code=400)
        chunk = message.get("body", b"")
        if chunk:
            chunks.extend(chunk)
            if len(chunks) > max_bytes:
                raise PayloadTooLargeError()
        if not message.get("more_body", False):
            return bytes(chunks)


async def send_asgi_response(
    send: Send,
    *,
    status: int,
    body: bytes = b"",
    headers: Mapping[str, str] | None = None,
    head_only: bool = False,
) -> None:
    """Send a complete ASGI HTTP response (`http.response.start` + `http.response.body`)."""
    merged: dict[str, str] = {}
    for k, v in (headers or {}).items():
        merged[k.lower()] = v
    merged.setdefault("content-length", str(len(body)))
    raw_headers = [(k.encode("latin-1"), v.encode("latin-1")) for k, v in merged.items()]
    await send({"type": "http.response.start", "status": status, "headers": raw_headers})
    await send({"type": "http.response.body", "body": b"" if head_only else body})


async def send_json_response(
    send: Send,
    payload: Any,
    *,
    status: int = 200,
    headers: Mapping[str, str] | None = None,
    head_only: bool = False,
) -> None:
    """Serialize `payload` as compact UTF-8 JSON and send an ASGI HTTP response."""
    merged = {"content-type": "application/json", **(headers or {})}
    await send_asgi_response(
        send, status=status, body=json_compact(payload), headers=merged, head_only=head_only
    )


async def send_ucp_error(
    send: Send,
    exc: UCPError,
    *,
    headers: Mapping[str, str] | None = None,
    head_only: bool = False,
) -> None:
    """Send a `UCPError` as a JSON UCP `messages` response."""
    merged = {"cache-control": "no-store", **(headers or {})}
    if exc.http_status == 429:
        merged["retry-after"] = "1"
    await send_json_response(
        send,
        ucp_error_payload(exc),
        status=exc.http_status or 400,
        headers=merged,
        head_only=head_only,
    )


@dataclass(frozen=True, slots=True)
class _Route:
    segments: tuple[str, ...]
    methods: frozenset[str]
    name: str
    handler: ASGIApp

    def match_path(self, path_segments: tuple[str, ...]) -> dict[str, str] | None:
        if len(path_segments) != len(self.segments):
            return None
        params: dict[str, str] = {}
        for tmpl, actual in zip(self.segments, path_segments, strict=True):
            if tmpl.startswith("{") and tmpl.endswith("}"):
                if not actual:
                    return None
                params[tmpl[1:-1]] = actual
            elif tmpl != actual:
                return None
        return params


async def _handle_lifespan(receive: Receive, send: Send) -> None:
    while True:
        message = await receive()
        msg_type = message.get("type")
        if msg_type == "lifespan.startup":
            await send({"type": "lifespan.startup.complete"})
        elif msg_type == "lifespan.shutdown":
            await send({"type": "lifespan.shutdown.complete"})
            return


async def _handle_rest_invoke(
    pipe: RequestPipeline, scope: Scope, receive: Receive, send: Send
) -> None:
    """Run one REST operation through the pipeline.

    The decoded object ID must pass the same `safe_path_segment` rules as on the client, and
    resource creation answers `201 Created`.
    """
    from ucp.server.pipeline import PipelineRequest

    raw = await read_asgi_body(receive, max_bytes=pipe.config.max_body_bytes)
    headers: dict[str, str] = scope["ucp.headers"]
    if (
        raw
        and headers.get("content-type", "").partition(";")[0].strip().lower() != "application/json"
    ):
        raise UCPError("Expected application/json", code=415)
    operation: str = scope["ucp.route_name"]
    path_params: dict[str, str] = scope["ucp.path_params"]
    payload: dict[str, Any] = {}
    if "id" in path_params:
        try:
            object_id = unquote(path_params["id"], errors="strict")
            safe_path_segment(object_id)
        except (UnicodeError, ValueError) as exc:
            raise UCPError("Malformed object ID", code=400, reason="invalid_request") from exc
        payload["id"] = object_id
    body = parse_json_body(raw)
    if key := ROUTES[operation][2]:
        payload[key] = body
    result = await pipe.handle(
        PipelineRequest(
            operation=operation,
            method=str(scope.get("method", "GET")).upper(),
            url=scope["ucp.url"],
            headers=headers,
            raw_body=raw,
            payload=payload,
            idempotency_key=headers.get("idempotency-key"),
        )
    )
    resp_headers = {"cache-control": "no-store", **result.headers}
    await send_json_response(
        send,
        result.body,
        status=201
        if operation in _CREATE_OPERATIONS and not result.replayed
        else result.status_code,
        headers=resp_headers,
        head_only=scope.get("method") == "HEAD",
    )


def _prepare_http_scope(
    scope: Scope,
    *,
    authority: str,
    default_scheme: str,
    limit: int,
    trusted_proxies: tuple[_Network, ...] = (),
) -> tuple[Scope, str, str]:
    headers = decode_asgi_headers(scope)
    host = headers.get("host", "")
    req_scheme = str(scope.get("scheme") or default_scheme).lower()
    if _from_trusted_proxy(scope, trusted_proxies):
        host = _forwarded(headers, "x-forwarded-host") or host
        proto = _forwarded(headers, "x-forwarded-proto")
        if proto is not None:
            if proto.lower() not in ("http", "https"):
                raise UCPError("Invalid X-Forwarded-Proto", code=400, reason="invalid_request")
            req_scheme = proto.lower()
    if not host or normalize_authority(host, default_scheme=default_scheme) != authority:
        raise UCPError("Unexpected Host", code=400)
    raw_cl = headers.get("content-length")
    if raw_cl is not None:
        if not raw_cl.isdecimal():
            raise UCPError("Invalid Content-Length", code=400)
        if int(raw_cl) > limit:
            raise PayloadTooLargeError()
    raw_path = scope.get("raw_path")
    path = raw_path.split(b"?", 1)[0].decode("ascii") if raw_path else str(scope.get("path", "/"))
    raw_qs = scope.get("query_string", b"")
    qs = raw_qs.decode("ascii") if isinstance(raw_qs, bytes) else str(raw_qs)
    url = f"{req_scheme}://{host}{path}" + (f"?{qs}" if qs else "")
    method = str(scope.get("method", "GET")).upper()
    prepared: Scope = dict(scope)
    prepared["path"] = path
    prepared["ucp.headers"] = headers
    prepared["ucp.url"] = url
    return prepared, method, path


class _NoRoute(Exception):
    """No route serves the request: 405 with the allowed methods, or 404 when none match."""

    def __init__(self, allowed: frozenset[str]) -> None:
        super().__init__("no route")
        self.allowed = allowed


@dataclass(frozen=True, slots=True)
class _Router:
    """Routes in order; the first whose path and method match serves the request."""

    routes: tuple[_Route, ...]

    def match(self, method: str, path: str) -> tuple[_Route, dict[str, str]]:
        """The route serving `method` on `path` and its path parameters, else `_NoRoute`."""
        segments = tuple(path.split("/"))
        allowed: set[str] = set()
        for route in self.routes:
            params = route.match_path(segments)
            if params is None:
                continue
            if method in route.methods:
                return route, params
            allowed |= route.methods
        raise _NoRoute(frozenset(allowed))


def _profile_route(pipe: RequestPipeline, endpoints: dict[str, str]) -> _Route:
    """`/.well-known/ucp`: the live profile, naming the endpoints the app serves."""

    async def profile(scope: Scope, _receive: Receive, send: Send) -> None:
        doc = await pipe.shop.profile_document(**endpoints)
        await send_json_response(
            send,
            doc,
            headers={"cache-control": "public, max-age=300"},
            head_only=scope.get("method") == "HEAD",
        )

    return _Route(("", ".well-known", "ucp"), frozenset({"GET", "HEAD"}), "profile", profile)


def _mcp_route(pipe: RequestPipeline, base: str, path: str) -> _Route:
    """The stateless MCP endpoint at `path`."""
    from ucp.transports.mcp import MCPBinding

    return _Route(tuple(path.split("/")), frozenset({"POST"}), "mcp", MCPBinding(pipe, base))


def _rest_routes(pipe: RequestPipeline, prefix: str) -> list[_Route]:
    """One route per REST operation under `prefix`."""

    async def rest(scope: Scope, receive: Receive, send: Send) -> None:
        await _handle_rest_invoke(pipe, scope, receive, send)

    return [
        _Route(
            tuple((prefix + template).split("/")),
            frozenset({"GET", "HEAD"} if method == "GET" else {method}),
            name,
            rest,
        )
        for name, (method, template, _) in ROUTES.items()
    ]


class _UCPApp:
    """The ASGI app: checks each HTTP request's authority and size, routes it, and turns any
    failure into a UCP error response."""

    def __init__(
        self,
        router: _Router,
        *,
        authority: str,
        scheme: str,
        limit: int,
        proxies: Any,
    ) -> None:
        self._router = router
        self._authority = authority
        self._scheme = scheme
        self._limit = limit
        self._proxies = proxies

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Serve lifespan and HTTP; close websockets."""
        scope_type = scope.get("type")
        if scope_type == "lifespan":
            await _handle_lifespan(receive, send)
        elif scope_type == "websocket":
            await send({"type": "websocket.close", "code": 1000})
        elif scope_type == "http":
            await self._http(scope, receive, send)

    async def _http(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Route one HTTP request; errors become UCP error bodies (500 never leaks details)."""
        head_only = str(scope.get("method", "")).upper() == "HEAD"
        try:
            prepared, method, path = _prepare_http_scope(
                scope,
                authority=self._authority,
                default_scheme=self._scheme,
                limit=self._limit,
                trusted_proxies=self._proxies,
            )
            route, params = self._router.match(method, path)
            prepared["ucp.route_name"] = route.name
            prepared["ucp.path_params"] = params
            await route.handler(prepared, receive, send)
        except _NoRoute as missing:
            if missing.allowed:
                await send_ucp_error(
                    send,
                    UCPError("Method not allowed", code=405),
                    headers={"allow": ", ".join(sorted(missing.allowed))},
                    head_only=head_only,
                )
            else:
                await send_ucp_error(send, UCPError("Not found", code=404), head_only=head_only)
        except UCPError as exc:
            await send_ucp_error(send, exc, head_only=head_only)
        except ValueError:
            await send_ucp_error(send, UCPError("Invalid request", code=400), head_only=head_only)
        except Exception:
            await send_ucp_error(
                send, UCPError("Internal server error", code=500), head_only=head_only
            )


def create_ucp_asgi_app(
    pipe: RequestPipeline,
    *,
    public_base_url: str,
    rest_prefix: str | None = None,
    mcp_path: str | None = None,
    trusted_proxies: Iterable[str] = (),
) -> ASGIApp:
    """Create a zero-dependency ASGI app serving `/.well-known/ucp`, REST, and/or MCP.

    Requests must address `public_base_url`'s authority. Behind a reverse proxy that rewrites
    `Host`, list the proxy's addresses in `trusted_proxies`: only connections from them may
    supply `X-Forwarded-Host` / `X-Forwarded-Proto` (SEC-04). The headers are ignored otherwise.
    """
    base = public_base_url.rstrip("/")
    scheme = (urlsplit(base).scheme or "https").lower()
    endpoints: dict[str, str] = {}
    routes = [_profile_route(pipe, endpoints)]
    if mcp_path is not None:
        path = "/" + mcp_path.strip("/")
        endpoints["mcp_endpoint"] = base + path
        routes.append(_mcp_route(pipe, base, path))
    if rest_prefix is not None:
        prefix = ("/" + rest_prefix.strip("/")).rstrip("/")
        endpoints["rest_endpoint"] = base + prefix
        routes += _rest_routes(pipe, prefix)
    return _UCPApp(
        _Router(tuple(routes)),
        authority=normalize_authority(base, default_scheme=scheme),
        scheme=scheme,
        limit=pipe.config.max_body_bytes,
        proxies=parse_trusted_proxies(trusted_proxies),
    )
