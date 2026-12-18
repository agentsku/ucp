"""Core domain primitives: Money, errors, IDs, clock, RequestContext, envelopes."""

from ucp.core.clock import Clock, FakeClock, SystemClock
from ucp.core.context import RequestContext
from ucp.core.errors import (
    AuthorizationError,
    CircuitOpenError,
    ConflictError,
    IllegalTransitionError,
    PayloadTooLargeError,
    RateLimitError,
    Severity,
    SignatureError,
    StoreUnavailableError,
    UCPError,
    redact,
)
from ucp.core.ids import new_id, new_idempotency_key, new_trace_id, sha256_bytes
from ucp.core.money import Money, minor_unit_exponent, normalize_currency, validate_currency
from ucp.core.paths import safe_path_segment
from ucp.core.types import UNSET, Page, UCPMessage, UCPPolicy, UCPResponse, freeze_mapping

__all__ = [
    "UNSET",
    "AuthorizationError",
    "CircuitOpenError",
    "Clock",
    "ConflictError",
    "FakeClock",
    "IllegalTransitionError",
    "Money",
    "Page",
    "PayloadTooLargeError",
    "RateLimitError",
    "RequestContext",
    "Severity",
    "SignatureError",
    "StoreUnavailableError",
    "SystemClock",
    "UCPError",
    "UCPMessage",
    "UCPPolicy",
    "UCPResponse",
    "freeze_mapping",
    "minor_unit_exponent",
    "new_id",
    "new_idempotency_key",
    "new_trace_id",
    "normalize_currency",
    "redact",
    "safe_path_segment",
    "sha256_bytes",
    "validate_currency",
]
