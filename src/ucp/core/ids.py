"""Unique identifiers for requests."""

from __future__ import annotations

import uuid


def new_trace_id() -> str:
    """A fresh request id, sent as `Request-Id` and as the JSON-RPC id."""
    return str(uuid.uuid4())


def new_idempotency_key() -> str:
    """A fresh idempotency key for a state-changing request."""
    return str(uuid.uuid4())
