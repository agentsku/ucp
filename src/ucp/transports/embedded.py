"""Embedded Checkout Protocol (ECP) helpers for UCP 2026-08-25 (PROTO-15).

The protocol itself runs in the browser over `postMessage` (JSON-RPC 2.0) between the business's
embedded checkout and the platform host. This module holds the pure, I/O-free parts a Python
server or agent needs:

- business: per-checkout `config.delegate` binding, launch-parameter parsing that only accepts
  offered delegations, and the `frame-ancestors` CSP header;
- host: building the `ec_*` launch URL from `continue_url` and validating message origins;
- both: building and checking JSON-RPC envelopes (requests carry an `id`, notifications never).

Delegation negotiation is `config.delegate ⊇ ec_delegate ⊇ ec.ready delegate`.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

from ucp.core.errors import UCPError
from ucp.protocol.policy import normalize_authority

EMBEDDED_TRANSPORT = "embedded"
NOTIFICATIONS = frozenset(
    {
        "ec.start",
        "ec.complete",
        "ec.error",
        "ec.line_items.change",
        "ec.buyer.change",
        "ec.messages.change",
        "ec.totals.change",
        "ec.payment.change",
        "ec.fulfillment.change",
    }
)
"""Embedded checkout → host notifications: the host MUST NOT respond (they carry no `id`)."""
REQUESTS = frozenset({"ec.ready", "ec.auth"})
"""Core requests that expect a host response (plus every `ec.{delegation}_request`)."""

_VERSION = re.compile(r"\d{4}-\d{2}-\d{2}")
_DELEGATION = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+")
_METHOD = re.compile(r"ec\.[a-z][a-z0-9_.]*")

type ColorScheme = Literal["light", "dark"]


def delegation_method(delegation: str) -> str:
    """The request a delegated action uses: `payment.credential` -> `ec.payment.credential_request`."""
    if not _DELEGATION.fullmatch(delegation):
        raise ValueError(f"Invalid delegation identifier {delegation!r}")
    return f"ec.{delegation}_request"


def embedded_service_entry(version: str, *, delegate: Sequence[str] = ()) -> dict[str, Any]:
    """The `dev.ucp.shopping` service binding for the embedded transport.

    In `/.well-known/ucp` it declares support (no endpoint); in every checkout response it MUST
    carry `config.delegate`, the delegations allowed for that session.
    """
    for name in delegate:
        delegation_method(name)
    entry: dict[str, Any] = {
        "version": version,
        "transport": EMBEDDED_TRANSPORT,
        "spec": f"https://ucp.dev/{version}/specification/shopping/checkout/embedded/",
        "schema": f"https://ucp.dev/{version}/services/shopping/embedded.openrpc.json",
    }
    if delegate:
        entry["config"] = {"delegate": list(delegate)}
    return entry


@dataclass(frozen=True, slots=True)
class EmbeddedLaunch:
    """Validated `ec_*` launch parameters received by the business's embedded checkout."""

    version: str
    delegations: tuple[str, ...] = ()
    """Requested delegations the business accepts (confirm these in the `ec.ready` reply)."""
    auth: str | None = None
    color_scheme: ColorScheme | None = None


def launch_url(
    continue_url: str,
    *,
    version: str,
    delegate: Iterable[str] = (),
    auth: str | None = None,
    color_scheme: ColorScheme | None = None,
) -> str:
    """Host side: augment the checkout's `continue_url` with the `ec_` launch parameters.

    Delegation identifiers are validated.
    """
    if not _VERSION.fullmatch(version):
        raise ValueError("ec_version must be YYYY-MM-DD")
    parts = urlsplit(continue_url)
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError("continue_url must be an https URL")
    params = [(k, v) for k, vs in parse_qs(parts.query).items() if not k.startswith("ec_")
              for v in vs]  # fmt: skip
    params.append(("ec_version", version))
    names = list(delegate)
    for name in names:
        delegation_method(name)
    if names:
        params.append(("ec_delegate", ",".join(names)))
    if auth:
        params.append(("ec_auth", auth))
    if color_scheme:
        params.append(("ec_color_scheme", color_scheme))
    return urlunsplit(parts._replace(query=urlencode(params)))


def parse_launch(url: str, *, version: str, offered: Iterable[str] = ()) -> EmbeddedLaunch:
    """Business side: read the `ec_*` parameters of an embedded checkout launch.

    `ec_version` is required and must equal the session's version (it is fixed for the session
    lifetime). Requested delegations outside `offered` (the session's `config.delegate`) are
    dropped: the embedded checkout then handles those actions with its own UI.

    Unknown `ec_color_scheme` values are ignored.
    """
    query = parse_qs(urlsplit(url).query, keep_blank_values=True)
    if any(len(v) > 1 for k, v in query.items() if k.startswith("ec_")):
        raise UCPError("Repeated ec_ launch parameter", code=400, reason="invalid_request")
    got = {k: v[0] for k, v in query.items() if k.startswith("ec_")}
    if got.get("ec_version") != version:
        raise UCPError(
            "ec_version is missing or does not match", code=400, reason="version_unsupported"
        )
    allowed = set(offered)
    requested = [d for d in (got.get("ec_delegate") or "").split(",") if d]
    scheme = got.get("ec_color_scheme")
    return EmbeddedLaunch(
        version=version,
        delegations=tuple(dict.fromkeys(d for d in requested if d in allowed)),
        auth=got.get("ec_auth") or None,
        color_scheme=scheme if scheme in ("light", "dark") else None,
    )


def origin_matches(origin: str, continue_url: str) -> bool:
    """Host side: a `postMessage` is accepted only from the `continue_url` origin (exact
    scheme + authority, default ports normalized). Failure is an unrecoverable `security_error`."""
    try:
        o, c = urlsplit(origin), urlsplit(continue_url)
        return (
            o.scheme == c.scheme == "https"
            and not o.path.strip("/")
            and normalize_authority(origin) == normalize_authority(continue_url)
        )
    except ValueError, UCPError:
        return False


def frame_ancestors(host_origins: Iterable[str]) -> str:
    """Business side: the CSP header value that lets only trusted hosts embed the checkout."""
    origins = []
    for origin in host_origins:
        parts = urlsplit(origin)
        if parts.scheme != "https" or not parts.hostname or parts.path.strip("/") or parts.query:
            raise ValueError(f"Host origin must be a bare https origin: {origin!r}")
        origins.append(f"https://{normalize_authority(origin)}")
    if not origins:
        raise ValueError("At least one host origin is required")
    return "frame-ancestors " + " ".join(origins) + ";"


def request(method: str, params: Mapping[str, Any], *, message_id: str | int) -> dict[str, Any]:
    """A JSON-RPC request (expects a response, so it MUST carry a unique `id`)."""
    if method in NOTIFICATIONS:
        raise ValueError(f"{method} is a notification and must not carry an id")
    return {"jsonrpc": "2.0", "id": message_id, "method": method, "params": dict(params)}


def notification(method: str, params: Mapping[str, Any]) -> dict[str, Any]:
    """A JSON-RPC notification (no response, so it MUST NOT carry an `id`)."""
    if method in REQUESTS or method.endswith("_request"):
        raise ValueError(f"{method} is a request and needs an id")
    return {"jsonrpc": "2.0", "method": method, "params": dict(params)}


def check_message(message: Any) -> dict[str, Any]:
    """Validate an inbound EP envelope: JSON-RPC 2.0, an `ec.*` method, object `params`, and an
    `id` exactly when the method is a request."""
    if (
        not isinstance(message, dict)
        or message.get("jsonrpc") != "2.0"
        or not isinstance(message.get("method"), str)
        or not _METHOD.fullmatch(message["method"])
        or not isinstance(message.get("params"), dict)
    ):
        raise UCPError("Invalid embedded protocol message", code=400, reason="invalid_request")
    method, has_id = message["method"], "id" in message
    expects_reply = method in REQUESTS or method.endswith("_request")
    bad_id = has_id and (
        isinstance(message["id"], bool) or not isinstance(message["id"], (str, int))
    )
    if has_id != expects_reply or bad_id:
        raise UCPError(
            "Requests must carry an id and notifications must not",
            code=400,
            reason="invalid_request",
        )
    return message


__all__ = [
    "EMBEDDED_TRANSPORT",
    "NOTIFICATIONS",
    "REQUESTS",
    "EmbeddedLaunch",
    "check_message",
    "delegation_method",
    "embedded_service_entry",
    "frame_ancestors",
    "launch_url",
    "notification",
    "origin_matches",
    "parse_launch",
    "request",
]
