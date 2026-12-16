"""Protocol and core SDK error types."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any, Literal

type Severity = Literal[
    "recoverable", "requires_buyer_input", "requires_buyer_review", "unrecoverable"
]
"""UCP 2026-08-25 error message severities."""

SEVERITIES: frozenset[str] = frozenset(
    {"recoverable", "requires_buyer_input", "requires_buyer_review", "unrecoverable"}
)
_RETRYABLE_STATUSES = frozenset({409, 425, 429, 502, 503, 504})
_RESERVED_DETAIL_KEYS = frozenset({"messages", "status", "ucp"})
_SECRET_PATTERNS = (
    # Compact/detached JWS, JWT, SD-JWT presentations (base64url segments joined by . or ~).
    re.compile(r"[A-Za-z0-9_-]{8,}(?:[.~][A-Za-z0-9_-]*){2,}~?"),
    re.compile(r"-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----", re.DOTALL),
    # key=value / "key": "value" pairs for credential-bearing fields.
    re.compile(
        r"""(?i)(["']?(?:token|credential|authorization|password|secret|"""
        r"""checkout_mandate|merchant_authorization|signature)["']?\s*[:=]\s*)"""
        r"""(["'][^"']*["']|[^\s,;}]+)"""
    ),
)
MAX_PUBLIC_MESSAGE = 300


def redact(text: str) -> str:
    """Make an error message safe to return to a caller (SEC-20).

    Removes token-shaped values (JWS/JWT/SD-JWT, PEM keys) and the values of credential-bearing
    fields, strips control characters, and bounds the length. Messages should not contain caller
    input in the first place; this is the last line of defense on the way out.
    """
    for pattern in _SECRET_PATTERNS[:2]:
        text = pattern.sub("[redacted]", text)
    text = _SECRET_PATTERNS[2].sub(r"\1[redacted]", text)
    text = "".join(c if c.isprintable() else " " for c in text)
    return text if len(text) <= MAX_PUBLIC_MESSAGE else text[: MAX_PUBLIC_MESSAGE - 1] + "…"


class UCPError(RuntimeError):
    """Raised on UCP transport, discovery, policy, server, or protocol-level failures.

    `code` is a JSON-RPC/HTTP numeric code when available; `reason` is a UCP error code string
    such as `version_unsupported`, `signature_invalid`, `digest_mismatch`, or `mandate_required`.
    `details` holds extension blocks returned beside `messages` in the error body (for example an
    AP2 rejection receipt under `ap2`); it must never contain caller input. `severity` is the UCP
    message severity; by default retryable statuses (409/425/429/502/503/504) are `recoverable`
    and everything else `unrecoverable`. `public_message` is the redacted text sent on the wire.
    """

    def __init__(
        self,
        message: str,
        code: int | None = None,
        *,
        reason: str | None = None,
        messages: object = None,
        details: Mapping[str, Any] | None = None,
        severity: Severity | None = None,
    ) -> None:
        super().__init__(message)
        if severity is not None and severity not in SEVERITIES:
            raise ValueError(f"Unknown UCP severity {severity!r}")
        if details is not None and _RESERVED_DETAIL_KEYS & details.keys():
            raise ValueError("Error details must not override the error envelope")
        self.details: dict[str, Any] = dict(details or {})
        code = code if type(code) is int else None
        self.code = code
        self.messages = messages
        self.http_status = code if code and 100 <= code < 600 else None
        self.rpc_code = code if code is not None and code < 0 else None
        self.reason = reason
        self.severity: Severity = severity or (
            "recoverable" if self.http_status in _RETRYABLE_STATUSES else "unrecoverable"
        )

    @property
    def public_message(self) -> str:
        """The caller-safe (redacted, bounded) message."""
        return redact(str(self))


class SignatureError(UCPError):
    """RFC 9421 verification failure; `reason` holds the UCP error code."""


class ConflictError(UCPError):
    """HTTP 409 conflict (e.g. idempotency key reuse with different body, or CAS mismatch)."""

    def __init__(self, message: str, *, reason: str = "conflict") -> None:
        super().__init__(message, code=409, reason=reason)


class StoreUnavailableError(UCPError):
    """HTTP 503 fail-closed error when idempotency or state storage is unavailable."""

    def __init__(
        self, message: str = "Required storage is unavailable", *, reason: str = "store_unavailable"
    ) -> None:
        super().__init__(message, code=503, reason=reason)


class PayloadTooLargeError(UCPError):
    """HTTP 413 error when a request body exceeds configured size limits."""

    def __init__(self, message: str = "Request body exceeds maximum size") -> None:
        super().__init__(message, code=413, reason="payload_too_large")


class RateLimitError(UCPError):
    """HTTP 429 error when a caller exceeds rate limits."""

    def __init__(self, message: str = "Rate limit exceeded") -> None:
        super().__init__(message, code=429, reason="rate_limited")


class AuthorizationError(UCPError):
    """HTTP 403 error when a caller lacks access to an operation or resource."""

    def __init__(self, message: str, *, reason: str = "forbidden") -> None:
        super().__init__(message, code=403, reason=reason)


class CircuitOpenError(UCPError):
    """HTTP 503 error raised when an outbound circuit breaker is open."""

    def __init__(self, message: str = "Outbound circuit breaker is open") -> None:
        super().__init__(message, code=503, reason="circuit_open")


class IllegalTransitionError(ValueError):
    """Raised on an illegal checkout status transition."""
