"""Deterministic/unique ID generation and raw-body hashing helpers."""

from __future__ import annotations

import hashlib
import uuid


def new_id(prefix: str = "") -> str:
    """Generate a unique opaque identifier, optionally prefixed."""
    raw = uuid.uuid4().hex
    return f"{prefix}{raw}" if prefix else raw


def new_trace_id() -> str:
    """Generate a trace ID propagated from transport to payment provider."""
    return str(uuid.uuid4())


def new_idempotency_key() -> str:
    """Generate a UUIDv4 idempotency key."""
    return str(uuid.uuid4())


def sha256_bytes(data: bytes) -> bytes:
    """Compute SHA-256 digest of raw request bytes."""
    return hashlib.sha256(data).digest()
