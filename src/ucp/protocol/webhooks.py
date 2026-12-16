"""UCP Order webhooks: RFC 9421 HTTP Message Signatures over the full order snapshot."""

from __future__ import annotations

import time
import uuid
from collections.abc import Collection, Mapping
from datetime import UTC, datetime
from typing import Any

from ucp.core.errors import UCPError
from ucp.jose import Signer, json_strict
from ucp.protocol.models import OrderWebhookEvent
from ucp.protocol.signatures import agent_header, header_map, sign_request, verify_request
from ucp.protocol.versions import parse_order

WEBHOOK_REQUIRED_COMPONENTS = (
    "@method",
    "@authority",
    "@path",
    "webhook-id",
    "webhook-timestamp",
    "content-digest",
    "content-type",
)


def _webhook_base_headers(
    *,
    webhook_id: str | None,
    timestamp: int | None,
    agent_profile_url: str | None,
) -> tuple[int, dict[str, str]]:
    ts = timestamp if timestamp is not None else int(time.time())
    headers = {
        "Content-Type": "application/json",
        "Webhook-Id": webhook_id or str(uuid.uuid4()),
        "Webhook-Timestamp": str(ts),
    }
    if agent_profile_url is not None:
        headers["UCP-Agent"] = agent_header(agent_profile_url)
    return ts, headers


async def sign_order_webhook(
    *,
    url: str,
    body: bytes,
    signer: Signer,
    webhook_id: str | None = None,
    timestamp: int | None = None,
    agent_profile_url: str | None = None,
) -> dict[str, str]:
    """Build the full header set a business sends with an order webhook (business side)."""
    ts, headers = _webhook_base_headers(
        webhook_id=webhook_id, timestamp=timestamp, agent_profile_url=agent_profile_url
    )
    headers |= await sign_request(
        method="POST", url=url, headers=headers, body=body, signer=signer, created=ts
    )
    return headers


def _validate_webhook_metadata(
    all_headers: dict[str, str], *, current: float, max_skew_seconds: int | None
) -> tuple[str, int]:
    webhook_id = all_headers.get("webhook-id", "").strip()
    raw_ts = all_headers.get("webhook-timestamp", "").strip()
    if not webhook_id or not raw_ts.isdigit() or len(raw_ts) > 12:
        raise UCPError("Webhook requires Webhook-Id and a unix Webhook-Timestamp header")
    ts = int(raw_ts)
    if max_skew_seconds is not None and abs(current - ts) > max_skew_seconds:
        raise UCPError("Webhook-Timestamp is outside the allowed window", reason="stale_webhook")
    return webhook_id, ts


def _parse_webhook_payload(body: bytes) -> tuple[dict[str, Any], dict[str, Any]]:
    try:
        payload = json_strict(body)
    except ValueError as exc:
        raise UCPError("Webhook body is not valid JSON") from exc
    if not isinstance(payload, dict):
        raise UCPError("Webhook body must be a JSON order object")
    raw_order = payload.get("order") if isinstance(payload.get("order"), dict) else payload
    if not raw_order.get("id"):
        raise UCPError("Webhook order is missing 'id'")
    return payload, raw_order


def verify_order_webhook(
    *,
    url: object,
    headers: Mapping[str, str],
    body: bytes,
    signing_keys: Collection[Mapping[str, Any]],
    merchant_host: str,
    method: str = "POST",
    max_skew_seconds: int | None = 300,
    now: float | None = None,
) -> OrderWebhookEvent:
    """Verify a UCP order webhook (RFC 9421 + Content-Digest) and parse the order snapshot.

    `signing_keys` are the business profile's `keys`. UCP does not define a timestamp window;
    `max_skew_seconds` (None disables) bounds `Webhook-Timestamp` to limit replays.
    """
    all_headers = header_map(headers)
    current = time.time() if now is None else now
    webhook_id, ts = _validate_webhook_metadata(
        all_headers, current=current, max_skew_seconds=max_skew_seconds
    )
    verify_request(
        method=method,
        url=url,
        headers=all_headers,
        body=body,
        keys=signing_keys,
        required_components=WEBHOOK_REQUIRED_COMPONENTS,
        now=current,
        max_age=max_skew_seconds,
    )
    payload, raw_order = _parse_webhook_payload(body)
    order = parse_order(raw_order, merchant_host=merchant_host)
    issued_at = payload.get("created_time")
    return OrderWebhookEvent(
        event_id=str(payload.get("event_id") or webhook_id),
        event_type=str(payload.get("event_type") or payload.get("type") or "order.updated"),
        merchant_host=merchant_host,
        order=order,
        issued_at=str(issued_at) if issued_at else datetime.fromtimestamp(ts, UTC).isoformat(),
    )
